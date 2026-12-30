use std::{
    borrow::Cow,
    cell::{OnceCell, RefCell},
    collections::BTreeSet,
    fmt,
    net::IpAddr,
    num::{NonZeroU32, NonZeroUsize},
    path::PathBuf,
    str::FromStr,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Context as _, anyhow};
use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use axum::{
    Router,
    extract::{Request as AxumRequest, State},
    response::{IntoResponse, Response as AxumResponse},
    routing::post,
};
use bytes::Bytes;
use candid::Principal;
use clap::Args;
use futures::future::BoxFuture;
use governor::{
    Quota, RateLimiter,
    clock::{Clock, DefaultClock},
    state::{InMemoryState, NotKeyed},
};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version,
    header::{COOKIE, HOST, RETRY_AFTER},
};
use itertools::Itertools;
use regex::Regex;
use serde::Deserialize;
use serde_with::{DeserializeFromStr, DisplayFromStr, serde_as};
use tokio::{fs, select, time::interval};
use tokio_util::sync::CancellationToken;
use tower::{Layer, Service};
use tracing::warn;
use url::Url;

use crate::{
    geoip::CountryCode,
    http::{
        Error,
        client::Client,
        extract_authority, extract_host,
        headers::X_FORWARDED_HOST,
        is_valid_request_target,
        middleware::{
            RemoteAddr,
            rate_limiter::{
                BoundedStateStore, GovRateLimiter, IP_AGGREGATES, MAX_KEYS, ip_rate_limit_key,
                sweep_if_due,
            },
        },
    },
    ic::CanisterId,
    parse_duration,
    tasks::Run,
};

/// WAF CLI
#[derive(Args)]
pub struct WafCli {
    /// Enables the WAF.
    /// Requires one of sources to be defined.
    #[clap(env, long, requires = "waf_input")]
    pub waf_enable: bool,

    /// Enables the WAF API endpoint.
    /// Conflicts with `waf_url` and `waf_file`.
    #[clap(env, long, group = "waf_input")]
    pub waf_api: bool,

    /// URL where to fetch WAF rules, in JSON or YAML.
    /// Conflicts with `waf_api` and `waf_file`.
    #[clap(env, long, group = "waf_input")]
    pub waf_url: Option<Url>,

    /// File from which to load WAF rules, in JSON or YAML.
    /// Conflicts with `waf_api` and `waf_url`.
    #[clap(env, long, group = "waf_input")]
    pub waf_file: Option<PathBuf>,

    /// Interval at which to fetch the rules from the file or URL.
    #[clap(env, long, value_parser = parse_duration, default_value = "10s")]
    pub waf_interval: Duration,

    /// Whether to pass requests unfiltered while no ruleset has been loaded yet, instead of
    /// rejecting them with `503 Service Unavailable`. That is the case after start-up until
    /// the first ruleset is loaded from the file or URL, or posted to the API.
    ///
    /// By default they're rejected when loading from the file or URL, and passed with the API:
    /// its update endpoint can be behind the WAF itself, and then rejecting would block
    /// posting the first ruleset. Set to `false` if it's not.
    #[clap(env, long, num_args = 0..=1, default_missing_value = "true")]
    pub waf_fail_open: Option<bool>,
}

/// Matches HTTP status codes or ranges
#[derive(Debug, Clone, Copy, Eq, PartialEq, DeserializeFromStr)]
pub struct StatusRange {
    from: u16,
    to: Option<u16>,
}

impl StatusRange {
    /// Check status code against the range
    pub const fn evaluate(&self, v: StatusCode) -> bool {
        let code = v.as_u16();

        if let Some(to) = self.to {
            return code >= self.from && code <= to;
        }

        code == self.from
    }
}

impl FromStr for StatusRange {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut it = s.split('-');
        let (from, to) = (it.next().unwrap(), it.next());
        let from: u16 = from
            .trim()
            .parse()
            .context("unable to parse status range start")?;

        if !(100..=599).contains(&from) {
            return Err(anyhow!("Status code can be between 100 and 599, not {from}").into());
        }

        let to = if let Some(v) = to {
            let v = v
                .trim()
                .parse()
                .context("unable to parse status range end")?;

            if !(100..=599).contains(&v) {
                return Err(anyhow!("Status code can be between 100 and 599, not {v}").into());
            }

            if v <= from {
                return Err(anyhow!(
                    "End of the range should be greater than start ({v} > {from})"
                )
                .into());
            }

            Some(v)
        } else {
            None
        };

        Ok(Self { from, to })
    }
}

/// Matches headers: the regex against each value of the header with the name.
///
/// A header can be repeated, and the router or a backend could act on any of its values.
/// So like for the spellings of the host & path (see `Target`), the rules that block or
/// rate-limit apply if any of the values matches, and the rules that exempt from the later
/// rules only if all of them do. A missing header doesn't match. Values that aren't visible
/// ASCII only count for the rules that block or rate-limit, see `matches_value`.
///
/// HTTP/2 clients can split `cookie` into a header per cookie, which is the same as the
/// values joined with `; ` (RFC 9113 section 8.2.3). So the values of `cookie` are also
/// matched joined like that, and the rules that exempt need that to match instead of each one.
#[serde_as]
#[derive(Debug, Clone, Deserialize)]
pub struct HeaderMatcher {
    #[serde_as(as = "DisplayFromStr")]
    pub name: HeaderName,
    #[serde_as(as = "DisplayFromStr")]
    #[serde(alias = "value")]
    pub regex: Regex,
}

impl PartialEq for HeaderMatcher {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.regex.as_str() == other.regex.as_str()
    }
}
impl Eq for HeaderMatcher {}

impl Ord for HeaderMatcher {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.name.as_str().cmp(other.name.as_str())
    }
}
impl PartialOrd for HeaderMatcher {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl HeaderMatcher {
    /// Check if the header name/value matches
    pub fn evaluate(&self, name: &HeaderName, value: &HeaderValue) -> bool {
        self.matches(name, value) != Match::No
    }

    /// Check if any value of the header matches (see `matches_headermap`).
    /// That's what the rules that block or rate-limit use.
    pub fn evaluate_headermap(&self, map: &HeaderMap) -> bool {
        self.matches_headermap(map) != Match::No
    }

    fn matches(&self, name: &HeaderName, value: &HeaderValue) -> Match {
        if name != self.name {
            return Match::No;
        }

        self.matches_value(value)
    }

    /// Header values can contain any bytes except control characters, so they're not
    /// always valid strings. They used to be skipped then, so adding a single byte >= 0x80
    /// to the value made the rule not match. Now they're decoded lossily (invalid UTF-8
    /// sequences become U+FFFD), but that only counts for the rules that block or rate-limit:
    /// otherwise e.g. any garbage would satisfy `.+` and get the request exempted.
    fn matches_value(&self, value: &HeaderValue) -> Match {
        match value.to_str() {
            Ok(v) if self.regex.is_match(v) => Match::Full,
            Ok(_) => Match::No,
            Err(_)
                if self
                    .regex
                    .is_match(&String::from_utf8_lossy(value.as_bytes())) =>
            {
                Match::Partial
            }
            Err(_) => Match::No,
        }
    }

    /// Matches each value of the header (see `matches_value`): fully if all of them match
    /// fully, partially if any of them matches. Like the spellings (see `Match::spellings`)
    /// with each value required, except for `cookie` (see `HeaderMatcher`): the values joined
    /// are required, and each one on its own is one of the other spellings.
    fn matches_headermap(&self, map: &HeaderMap) -> Match {
        let values = map.get_all(&self.name);
        let (mut any, mut all) = (Match::No, Match::Full);
        for v in &values {
            let matched = self.matches_value(v);
            any = any.max(matched);
            all = all.min(matched);
        }

        if self.name == COOKIE && values.iter().nth(1).is_some() {
            let joined = values
                .iter()
                .map(HeaderValue::as_bytes)
                .collect::<Vec<_>>()
                .join(&b"; "[..]);
            // Can't fail, since the values are valid
            let matched =
                HeaderValue::from_bytes(&joined).map_or(Match::No, |v| self.matches_value(&v));
            any = any.max(matched);
            all = matched;
        }

        match (any, all) {
            // None of the values match, or there are none
            (Match::No, _) => Match::No,
            (_, Match::Full) => Match::Full,
            _ => Match::Partial,
        }
    }
}

/// Returns `true` if the byte is an RFC 3986 unreserved character
const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Decodes percent-encoded unreserved characters, which are equivalent to their encoded
/// form (RFC 3986 section 6.2.2.2), and uppercases the hex digits of the remaining
/// percent-encodings (section 6.2.2.1).
fn decode_unreserved(path: &str) -> Cow<'_, str> {
    if !path.contains('%') {
        return Cow::Borrowed(path);
    }

    let hex = |b: u8| (b as char).to_digit(16).map(|x| x as u8);
    let b = path.as_bytes();
    let mut out = Vec::with_capacity(b.len());

    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            let v = (hi << 4) | lo;
            if is_unreserved(v) {
                out.push(v);
            } else {
                out.extend_from_slice(&[
                    b'%',
                    b[i + 1].to_ascii_uppercase(),
                    b[i + 2].to_ascii_uppercase(),
                ]);
            }

            i += 3;
            continue;
        }

        out.push(b[i]);
        i += 1;
    }

    // Only ASCII sequences were replaced with ASCII, so this is still valid UTF-8
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// Normalizes the URI path for matching, so that the different spellings of a path that the
/// routers & backends treat as the same are matched the same way:
/// - Percent-encoded unreserved characters are decoded (e.g. `%61` -> `a`), the hex digits of
///   the remaining percent-encodings are uppercased (e.g. `%2f` -> `%2F`)
/// - Repeated slashes are merged into one
/// - Dot-segments (`.` and `..`) are resolved
///
/// Non-absolute paths (like `*`) are returned as-is.
pub fn normalize_path(path: &str) -> Cow<'_, str> {
    if !path.starts_with('/')
        || !(path.contains('%')
            || path.contains("//")
            || path.split('/').any(|x| x == "." || x == ".."))
    {
        return Cow::Borrowed(path);
    }

    // Decode first so that encoded dots (`%2E`) are resolved as dot-segments too
    let decoded = decode_unreserved(path);

    // Resolve the dot-segments like RFC 3986 section 5.2.4 does it: empty segments are kept
    // at this point, so that `..` removes an empty segment (`/a//../b` -> `/a/b`)
    let mut segments = Vec::new();
    let mut trailing_slash = false;
    for seg in decoded[1..].split('/') {
        trailing_slash = true;

        match seg {
            "." => {}
            ".." => {
                segments.pop();
            }
            v => {
                segments.push(v);
                trailing_slash = false;
            }
        }
    }

    let mut resolved = String::with_capacity(decoded.len());
    resolved.push('/');
    resolved.push_str(&segments.join("/"));
    if trailing_slash {
        resolved.push('/');
    }

    // Then merge the repeated slashes
    let mut out = String::with_capacity(resolved.len());
    for c in resolved.chars() {
        if !(c == '/' && out.ends_with('/')) {
            out.push(c);
        }
    }

    Cow::Owned(out)
}

/// Returns `true` if the path has dot-segments (`.` or `..`) in any spelling.
///
/// That's any spelling a router or a backend could resolve: also when they're percent-encoded,
/// or when the slashes around them are (`%2F`), or when they're separated by backslashes.
/// Also when they're percent-encoded twice (`%252E`), since the decoded path is normalized
/// too when matching, which decodes it once more (see `Target::paths`).
/// Such paths can't be matched unambiguously, since the different consumers resolve them
/// differently, or not at all.
pub fn has_dot_segments(path: &str) -> bool {
    let has = |x: &[u8]| {
        x.split(|x| *x == b'/' || *x == b'\\')
            .any(|x| x == b"." || x == b"..")
    };

    let path = path.as_bytes();
    if !path.contains(&b'%') {
        // Nothing to decode
        return path.contains(&b'.') && has(path);
    }

    let decoded = percent_decode(path);
    has(&decoded) || (decoded.contains(&b'%') && has(&percent_decode(&decoded)))
}

/// Decodes all the percent-encoded bytes, leaves the malformed escapes as they are
fn percent_decode(b: &[u8]) -> Vec<u8> {
    percent_decode_except(b, &[])
}

/// Same as `percent_decode`, but leaves the escapes of the given bytes encoded, with the hex
/// digits uppercased: so they're spelled the same however the client spelled them (`%3d` and
/// `%3D` are the same byte), while the data isn't decoded any further.
fn percent_decode_except(b: &[u8], keep: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(b.len());
    percent_decode_into(&mut decoded, b, keep);
    decoded
}

/// Same as `percent_decode_except`, but appends to the given buffer
fn percent_decode_into(decoded: &mut Vec<u8>, b: &[u8], keep: &[u8]) {
    let hex = |b: u8| (b as char).to_digit(16).map(|x| x as u8);

    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            let v = (hi << 4) | lo;
            if keep.contains(&v) {
                decoded.extend_from_slice(&[
                    b'%',
                    b[i + 1].to_ascii_uppercase(),
                    b[i + 2].to_ascii_uppercase(),
                ]);
            } else {
                decoded.push(v);
            }

            i += 3;
            continue;
        }

        decoded.push(b[i]);
        i += 1;
    }
}

/// Decodes the query like the form parsers see it: they split it into the fields on `&`,
/// each field into the name & value on the first `=`, and decode those. So the encoded `&` and
/// `=` in the names and the encoded `&` in the values are left encoded (as `%26` and `%3D`,
/// see `percent_decode_except`), since they'd be taken for separators otherwise, while an `=`
/// in a value is unambiguous.
fn form_decode(query: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(query.len());

    for (i, field) in query.split(|x| *x == b'&').enumerate() {
        if i > 0 {
            decoded.push(b'&');
        }

        let (name, value) = field
            .iter()
            .position(|x| *x == b'=')
            .map_or((field, None), |i| (&field[..i], Some(&field[i + 1..])));

        percent_decode_into(&mut decoded, name, b"&=");
        if let Some(v) = value {
            decoded.push(b'=');
            percent_decode_into(&mut decoded, v, b"&");
        }
    }

    decoded
}

/// Returns `true` if any of the given bytes is percent-encoded in the value
fn has_encoded(v: &[u8], bytes: &[u8]) -> bool {
    let hex = |b: u8| (b as char).to_digit(16).map(|x| x as u8);
    v.windows(3).any(|x| match (x[0], hex(x[1]), hex(x[2])) {
        (b'%', Some(hi), Some(lo)) => bytes.contains(&((hi << 4) | lo)),
        _ => false,
    })
}

/// Canonicalizes the host (without the port) like the domain resolution does it:
/// lowercase, no trailing dot.
fn canonicalize_host(host: &str) -> Cow<'_, str> {
    let host = host.strip_suffix('.').unwrap_or(host);

    if host.bytes().any(|x| x.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

/// Extracts the host from the request and canonicalizes it.
///
/// The host is extracted exactly like the routing does it (see `extract_authority`)
/// and canonicalized like the domain resolution does it: lowercase, no port, no trailing dot.
/// Returns an empty string if no host can be extracted.
pub fn canonical_host<T>(req: &Request<T>) -> Cow<'_, str> {
    canonicalize_host(extract_authority(req).unwrap_or_default())
}

/// Returns the host the way the WAF matched it before `canonical_host`:
/// the `Host` header (with the port) with HTTP/1, the URI host with HTTP/2 and later.
fn legacy_host<T>(req: &Request<T>) -> &str {
    match req.version() {
        Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11 => req
            .headers()
            .get(HOST)
            .and_then(|x| x.to_str().ok())
            .unwrap_or_default(),
        _ => req.uri().host().unwrap_or_default(),
    }
}

/// Maximum number of the hosts a request can name (see `named_hosts`) if any rule matches
/// on the host. More is unusual and would make matching expensive, so it's rejected.
const MAX_NAMED_HOSTS: usize = 16;

/// Maximum bytes in the spellings of the request's path & query that the rules could match
/// (see `Ruleset::exceeds_spelling_budget`), more is rejected rather than matched in fewer
/// spellings. Fits any URI up to 7 KiB however it's encoded, and any URI without `%` and `+`
/// (`http` takes up to 64 KiB), while a short encoded one can't make matching expensive.
const MAX_SPELLING_BYTES: usize = 512 * 1024;

/// Maximum bytes that the rules match in all, in the spellings of the query beyond the query
/// as received (the only one that the WAF matched before these), alone and with each path
/// (see `Ruleset::exceeds_spelling_budget`): each rule matches them anew, so more rules
/// leave room for fewer. More is rejected. That's about as much as a thousand rules match in
/// an 8 KiB URI without encodings, which these spellings don't change. E.g. a 2 KiB query
/// with `%` and `+` (but no encoded `&` and `=`) passes a thousand rules on the path, and a
/// 7 KiB URI however it's encoded about ninety.
const MAX_EXTRA_MATCHING_BYTES: usize = 32 * 1024 * 1024;

/// Returns the hosts that the request names, as received: the elements of each
/// `X-Forwarded-Host` value, each `Host` value and the URI authority.
///
/// The lists are split before decoding, so that an undecodable element doesn't hide the others.
fn named_hosts<T>(req: &Request<T>) -> impl Iterator<Item = &str> {
    let values = move |name| {
        req.headers()
            .get_all(name)
            .into_iter()
            .map(HeaderValue::as_bytes)
    };

    values(X_FORWARDED_HOST)
        .flat_map(|x| x.split(|b| *b == b','))
        .chain(values(HOST))
        .filter_map(|x| str::from_utf8(x).ok())
        .map(str::trim)
        .chain(
            req.uri()
                .authority()
                .and_then(|x| x.as_str().rsplit('@').next()),
        )
}

/// Returns the port of `host:port` or `[ipv6]:port`
fn authority_port(v: &str) -> Option<&str> {
    if v.starts_with('[') {
        v.split_once(']')?.1.strip_prefix(':')
    } else {
        v.split_once(':').map(|x| x.1)
    }
}

/// Sorts and removes the duplicates
fn dedup<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort_unstable();
    v.dedup();
    v
}

/// The spellings of a value (host or path) that a regex is matched against, see `Target`
struct Spellings<'a> {
    /// Have to match for the rules that exempt from the later rules
    required: Vec<Cow<'a, str>>,
    /// Can also match for the rules that block or rate-limit
    other: Vec<Cow<'a, str>>,
}

/// The spellings of the request's host & path that the matchers are matched against.
///
/// The canonical spellings are the ones the request is routed by (see `canonical_host`),
/// or that the routers & backends treat as the same (see `normalize_path`).
/// The legacy ones are what the WAF matched before these: the `Host` header or the URI host,
/// and the path with the query. Both are needed since the router and the backends get the
/// request as received, and the existing rulesets were written for the legacy spellings.
/// Also the other hosts that the request names, and the decoded path & query, since a proxy
/// forwards them as received, and the backends behind it could use or decode them.
///
/// The rules that block or rate-limit apply if any spelling matches, the rules that exempt
/// from the later rules only if all of the required ones do. So compared to matching only
/// the legacy spellings, no rule restricts less or exempts more, and the other spellings
/// close the bypasses through the different spellings of the same host or path.
///
/// Computed lazily and once per request, so that the rules share them. The paths with the
/// query are put together one at a time while matching, see `match_paths_with_query`.
struct Target<'a, T> {
    req: &'a Request<T>,
    hosts: OnceCell<Spellings<'a>>,
    paths: OnceCell<Spellings<'a>>,
    queries: OnceCell<Spellings<'a>>,
    /// Each of `paths` with each of `queries`, as many as were needed so far
    paths_with_query: RefCell<Vec<String>>,
}

/// Upper bound of the number of `Target::paths` of the path
fn max_paths(path: &str) -> usize {
    if path.contains('%') { 4 } else { 2 }
}

/// Upper bound of the number of `Target::queries` of the query
fn max_queries(query: &str) -> usize {
    // Each decoded as is and normalized
    let decoded = if has_encoded(query.as_bytes(), b"&=") {
        6
    } else {
        2
    };

    1 + usize::from(query.contains('%')) * (1 + decoded)
        + usize::from(query.contains('+')) * decoded
}

impl<'a, T> Target<'a, T> {
    const fn new(req: &'a Request<T>) -> Self {
        Self {
            req,
            hosts: OnceCell::new(),
            paths: OnceCell::new(),
            queries: OnceCell::new(),
            paths_with_query: RefCell::new(Vec::new()),
        }
    }

    /// Required: the host the request is routed by (canonical), the legacy host,
    /// and each host the request names (canonical, see `named_hosts`).
    /// Other: each host the request names as received, and canonical with the port.
    /// The port doesn't change which host it is, so exemptions don't depend on it.
    fn hosts(&self) -> &Spellings<'a> {
        self.hosts.get_or_init(|| {
            let req = self.req;
            let mut required = vec![canonical_host(req), Cow::Borrowed(legacy_host(req))];
            let mut other = vec![];

            for v in named_hosts(req) {
                other.push(Cow::Borrowed(v));

                let Some(host) = extract_host(v) else {
                    continue;
                };
                let host = canonicalize_host(host);

                if let Some(port) = authority_port(v) {
                    other.push(Cow::Owned(if v.starts_with('[') {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    }));
                }

                required.push(host);
            }

            Spellings {
                required: dedup(required),
                other: dedup(other),
            }
        })
    }

    /// Normalized path, path as received, the decoded path as is and normalized.
    /// All of them are required: the router uses the path as received, and the backends could
    /// decode or normalize it.
    fn paths(&self) -> &Spellings<'a> {
        self.paths.get_or_init(|| {
            let path = self.req.uri().path();
            let mut required = vec![normalize_path(path), Cow::Borrowed(path)];

            if path.contains('%') {
                let decoded =
                    String::from_utf8_lossy(&percent_decode(path.as_bytes())).into_owned();
                required.push(Cow::Owned(normalize_path(&decoded).into_owned()));
                required.push(Cow::Owned(decoded));
            }

            Spellings {
                required: dedup(required),
                other: vec![],
            }
        })
    }

    /// Query (empty if there's none) as received, and decoded: fully, like the form parsers see
    /// it (see `form_decode`), and all but the encoded separators (`&` and `=`), the last two
    /// only if there are any, and with the separators that are left encoded spelled in
    /// uppercase (see `percent_decode_except`). The latter keeps an encoded `=` in a value,
    /// which the form parsers decode, for the rules that expect it encoded (like `k=[^=&]*&`).
    /// The decoded ones also with `+` as a space, like the form parsers do it. Each of them as
    /// is and normalized
    /// (see `decode_unreserved`), like `paths` does it: so the hex case doesn't matter, and
    /// encoded twice is decoded for the unreserved characters. All of them are required:
    /// the backends could decode the query in any of these ways.
    fn queries(&self) -> &Spellings<'a> {
        const SEPARATORS: &[u8] = b"&=";

        self.queries.get_or_init(|| {
            let query = self.req.uri().query().unwrap_or_default();
            let mut required = vec![Cow::Borrowed(query)];
            let has_separators = has_encoded(query.as_bytes(), SEPARATORS);

            if let Cow::Owned(v) = decode_unreserved(query) {
                required.push(Cow::Owned(v));
            }

            // Decoded as is and normalized
            let mut push_decoded = |v: &str| {
                let v = v.as_bytes();
                let decoded = [
                    Some(percent_decode(v)),
                    has_separators.then(|| form_decode(v)),
                    has_separators.then(|| percent_decode_except(v, SEPARATORS)),
                ];

                for v in decoded.into_iter().flatten() {
                    let v = String::from_utf8_lossy(&v).into_owned();
                    if let Cow::Owned(x) = decode_unreserved(&v) {
                        required.push(Cow::Owned(x));
                    }
                    required.push(Cow::Owned(v));
                }
            };

            if query.contains('%') {
                push_decoded(query);
            }

            // Replaced before decoding, since an encoded `+` (`%2B`) isn't a space
            if query.contains('+') {
                push_decoded(&query.replace('+', " "));
            }

            Spellings {
                required: dedup(required),
                other: vec![],
            }
        })
    }

    /// Matches the regex like `Match::spellings` against the required spellings that are
    /// each of `paths`, and each of them with each of `queries` if there's a query.
    /// Only until the outcome is known, since there can be as many as the paths times the
    /// queries. The ones with the query are put together on first use and kept for the other
    /// rules: so each is built at most once per request, however many rules there are, and
    /// they're bounded by `MAX_SPELLING_BYTES` in all.
    fn match_paths_with_query(&self, re: &Regex) -> Match {
        let paths = &self.paths().required;
        let queries: &[Cow<'_, str>] = if self.req.uri().query().is_some() {
            &self.queries().required
        } else {
            &[]
        };
        let mut built = self.paths_with_query.borrow_mut();
        let (mut any, mut all) = (false, true);

        for (i, path) in paths.iter().enumerate() {
            for j in 0..=queries.len() {
                let matched = if j == 0 {
                    re.is_match(path)
                } else {
                    // They're matched in the same order each time, so if this one isn't
                    // built yet, it's the next one
                    let k = i * queries.len() + j - 1;
                    if k == built.len() {
                        built.push(format!("{path}?{}", queries[j - 1]));
                    }
                    re.is_match(&built[k])
                };

                any |= matched;
                all &= matched;

                // Some match and some don't, which can't change
                if any && !all {
                    return Match::Partial;
                }
            }
        }

        if all { Match::Full } else { Match::No }
    }
}

/// How a request matches a matcher, see `Target`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Match {
    /// Doesn't match
    No,
    /// Matches in some of the spellings: enough for the rules that block or rate-limit
    Partial,
    /// Matches in all of the spellings: needed for the rules that exempt from the later rules
    Full,
}

impl Match {
    /// Matches the regex against the spellings
    fn spellings(re: &Regex, spellings: &Spellings<'_>) -> Self {
        let (mut any, mut all) = (false, true);
        for v in &spellings.required {
            let matched = re.is_match(v);
            any |= matched;
            all &= matched;
        }

        if all {
            Self::Full
        } else if any || spellings.other.iter().any(|x| re.is_match(x)) {
            Self::Partial
        } else {
            Self::No
        }
    }
}

/// Matches against HTTP requests
#[serde_as]
#[derive(Debug, Clone, Deserialize)]
pub struct RequestMatcher {
    /// Matched against the host that the request is routed by (see `extract_authority`),
    /// lowercased and without the port and the trailing dot, and the other hosts that the
    /// request names in the same way. And against the `Host` header (with the port) with
    /// HTTP/1, or the URI host with HTTP/2, see `Target` for how these combine.
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub host: Option<Regex>,
    /// Matched against the normalized path (see `normalize_path`), the path as received
    /// and the fully decoded path (e.g. with `%2F` decoded to `/`), as is and normalized.
    /// Unless there's a `query` matcher, also against each of these with each spelling of
    /// the query (see `query`), see `Target` for how these combine. E.g. `^/health$` doesn't
    /// exempt `/health?x`: add a `query` matcher to match the path alone, like `^$` (no query)
    /// or `.*` (any). Write the query part of such a rule like for `query`.
    /// Requests whose target isn't an absolute path (see `is_valid_request_target`)
    /// are rejected if any rule matches on the path or the host, and the ones with too many
    /// bytes in all the spellings (see `MAX_SPELLING_BYTES`) if any matches on the path or query,
    /// or too many for all the rules to match (see `MAX_EXTRA_MATCHING_BYTES`).
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub path: Option<Regex>,
    /// Matched against the query string without the leading `?`: as received, fully decoded
    /// (e.g. `%3D` to `=`), decoded like the form parsers see it (the encoded `&` and `=` that
    /// they take for data are left as they are), and decoded except all the encoded `&` and `=`.
    /// Each as is and normalized like the path, and the decoded ones also with `+` as a space.
    /// See `Target` for how these combine. Requests without a query are matched as an empty
    /// string.
    ///
    /// Write the rules for the query as the form parsers see it, like `id=x%26y&debug=1=2`:
    /// the names & values decoded, with an `=` in a value as is, and an `&` in a name or value
    /// (or an `=` in a name) as `%26` (`%3D`), uppercase however the client spelled it.
    /// A rule that expects some fields encoded and others decoded (e.g. `%3D` in one value
    /// and `=` in another) can't be matched consistently, since a client can encode each
    /// field either way.
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub query: Option<Regex>,
    #[serde_as(as = "Option<Vec<DisplayFromStr>>")]
    pub methods: Option<Vec<Method>>,
    /// Each has to match, see `HeaderMatcher` for how the repeated headers are matched
    pub headers: Option<Vec<HeaderMatcher>>,
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub country_code: Option<Regex>,
    /// Matches if the request is routed to one of these canisters: the `CanisterId` in the
    /// request extensions, which the service has to put there before the WAF. Without it the
    /// rule doesn't match, and neither does it with an empty list.
    ///
    /// The IDs are read as principals when the ruleset is loaded, so a mistyped one is refused
    /// (they have a checksum), and compared as such: how the request spells the canister
    /// doesn't matter. It's the one canister that the service routes the request to, so unlike
    /// the host or the path there are no other spellings of it (see `Target`), and a match
    /// counts for the rules that exempt from the later rules too.
    #[serde_as(as = "Option<BTreeSet<DisplayFromStr>>")]
    pub canister_ids: Option<BTreeSet<Principal>>,
}

impl PartialEq for RequestMatcher {
    fn eq(&self, other: &Self) -> bool {
        self.methods == other.methods
        // Sort header matchers before comparison
            && self
                .headers
                .as_ref()
                .map(|x| x.clone().into_iter().sorted().collect::<Vec<_>>())
                == other
                    .headers
                    .as_ref()
                    .map(|x| x.clone().into_iter().sorted().collect::<Vec<_>>())
            && self.host.as_ref().map(|x| x.as_str()) == other.host.as_ref().map(|x| x.as_str())
            && self.path.as_ref().map(|x| x.as_str()) == other.path.as_ref().map(|x| x.as_str())
            && self.query.as_ref().map(|x| x.as_str()) == other.query.as_ref().map(|x| x.as_str())
            && self.country_code.as_ref().map(|x| x.as_str()) == other.country_code.as_ref().map(|x| x.as_str())
            && self.canister_ids == other.canister_ids
    }
}
impl Eq for RequestMatcher {}

impl RequestMatcher {
    /// Check if the request matches in any of the spellings (see `Target`).
    /// That's what the rules that block or rate-limit use.
    pub fn evaluate<T>(&self, req: &Request<T>) -> bool {
        self.matches(&Target::new(req)) != Match::No
    }

    /// Check if the request matches in all of the spellings (see `Target`).
    ///
    /// That's what the rules that exempt from the later rules use: otherwise the router or
    /// a backend could get a spelling that the rule isn't meant for, e.g. `/admin//health`
    /// routed to `/admin/{*rest}` while normalized to an exempted `/admin/health`.
    pub fn evaluate_strict<T>(&self, req: &Request<T>) -> bool {
        self.matches(&Target::new(req)) == Match::Full
    }

    fn matches<T>(&self, target: &Target<'_, T>) -> Match {
        let req = target.req;
        let mut result = Match::Full;

        // Check if the canister matches. It's the cheapest check and usually the most
        // selective one, so the rules for a canister skip the rest for the other canisters.
        if let Some(v) = &self.canister_ids {
            // Same as for the country code below: no canister in the request fails the match
            let Some(canister_id) = req.extensions().get::<CanisterId>() else {
                return Match::No;
            };

            if !v.contains(&canister_id.0) {
                return Match::No;
            }
        }

        // Check if host matches
        if let Some(v) = &self.host {
            result = result.min(Match::spellings(v, target.hosts()));
            if result == Match::No {
                return result;
            }
        }

        // Check if path matches
        if let Some(v) = &self.path {
            let matched = if self.query.is_none() {
                target.match_paths_with_query(v)
            } else {
                Match::spellings(v, target.paths())
            };
            result = result.min(matched);
            if result == Match::No {
                return result;
            }
        }

        // Check if query matches
        if let Some(v) = &self.query {
            result = result.min(Match::spellings(v, target.queries()));
            if result == Match::No {
                return result;
            }
        }

        // Check if country code matches
        if let Some(v) = &self.country_code {
            // If country code matching is requested,
            // but no CountryCode is in the request - then we fail the match
            let Some(country_code) = req.extensions().get::<CountryCode>() else {
                return Match::No;
            };

            if !v.is_match(country_code) {
                return Match::No;
            }
        }

        // Check if any methods match
        if let Some(v) = &self.methods
            && !v.iter().contains(req.method())
        {
            return Match::No;
        }

        // Check that all of header rules match
        for rule in self.headers.iter().flatten() {
            result = result.min(rule.matches_headermap(req.headers()));
            if result == Match::No {
                return result;
            }
        }

        // Empty rule matches anything
        result
    }
}

/// Matches against HTTP responses
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ResponseMatcher {
    /// Each has to match, see `HeaderMatcher` for how the repeated headers are matched
    pub headers: Option<Vec<HeaderMatcher>>,
    pub status: Option<Vec<StatusRange>>,
}

impl ResponseMatcher {
    /// Check if the response matches
    pub fn evaluate<T>(&self, req: &Response<T>) -> bool {
        self.matches(req) != Match::No
    }

    fn matches<T>(&self, req: &Response<T>) -> Match {
        // Check status codes
        if let Some(v) = &self.status
            && !v.iter().any(|x| x.evaluate(req.status()))
        {
            return Match::No;
        }

        // Check that all of header rules match
        self.headers
            .iter()
            .flatten()
            .fold(Match::Full, |acc, rule| {
                acc.min(rule.matches_headermap(req.headers()))
            })
    }
}

/// Decision on the rate limit
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum RateLimitDecision {
    Pass,
    Throttle(Duration),
}

/// Per-client rate limiter used by the `per_ip` rate limits.
///
/// IPv6 clients are keyed by their network prefix (see `ip_rate_limit_key`), so that rotating
/// the address within it does not give a client a fresh quota. The number of tracked keys is
/// bounded, and the buckets that have refilled are swept periodically, so that the memory
/// usage does not grow with the number of distinct addresses seen. While the limit is reached,
/// untracked clients are metered by their network (see `IP_AGGREGATES`).
pub struct PerIpLimiter<C: Clock = DefaultClock> {
    limiter: Arc<GovRateLimiter<IpAddr, C>>,
    last_cleanup: ArcSwap<C::Instant>,
    max_keys: usize,
}

impl PerIpLimiter {
    /// Create a new limiter with the given quota
    pub fn new(quota: Quota) -> Self {
        Self::with_clock(quota, DefaultClock::default(), MAX_KEYS)
    }

    /// Create a new limiter with the given quota that tracks at most `max_keys` clients,
    /// and as many of each of their networks
    pub fn with_max_keys(quota: Quota, max_keys: NonZeroUsize) -> Self {
        Self::with_clock(quota, DefaultClock::default(), max_keys.get())
    }
}

impl<C: Clock + Send + Sync + 'static> PerIpLimiter<C> {
    fn with_clock(quota: Quota, clock: C, max_keys: usize) -> Self {
        let limiter = Arc::new(GovRateLimiter::new(
            quota,
            BoundedStateStore::new(max_keys, IP_AGGREGATES),
            clock,
        ));
        let last_cleanup = ArcSwap::new(limiter.clock().now().into());

        Self {
            limiter,
            last_cleanup,
            max_keys,
        }
    }

    /// Checks a request from the given IP against the quota.
    /// Returns the time to wait if the quota is exceeded.
    pub fn check(&self, ip: IpAddr) -> Result<(), Duration> {
        self.sweep();

        self.limiter
            .check_key(&ip_rate_limit_key(ip))
            .map_err(|e| e.wait_time_from(self.limiter.clock().now()))
    }

    /// Releases the state of the clients whose quota has been fully replenished,
    /// if it's time to (see `sweep_if_due`). Done on each check, and periodically by `WafLayer`.
    pub fn sweep(&self) {
        sweep_if_due(&self.limiter, &self.last_cleanup, self.max_keys);
    }

    /// Returns the number of currently tracked keys
    pub fn len(&self) -> usize {
        self.limiter.len()
    }

    /// Returns `true` if no keys are tracked
    pub fn is_empty(&self) -> bool {
        self.limiter.is_empty()
    }
}

impl<C: Clock> fmt::Debug for PerIpLimiter<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PerIpLimiter")
            .field("max_keys", &self.max_keys)
            .finish_non_exhaustive()
    }
}

/// Type of the rate limiting applied
#[derive(Debug)]
pub enum RateLimitType {
    Global(Quota, RateLimiter<NotKeyed, InMemoryState, DefaultClock>),
    PerIp(Quota, PerIpLimiter),
}

impl FromStr for RateLimitType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let Some((typ, limit)) = s.split_once(':') else {
            return Err(anyhow!("expecting limit in 'type:rate' format").into());
        };

        // An optional `:max_keys` suffix sets the number of keys a `per_ip` limit tracks
        let (limit, max_keys) = match limit.split_once(':') {
            Some((limit, v)) => {
                let v = v
                    .parse::<NonZeroUsize>()
                    .context("unable to parse max keys as a positive number")?;
                (limit, Some(v))
            }
            None => (limit, None),
        };

        let Some((rate, dur)) = limit.split_once("/") else {
            return Err(anyhow!("expecting rate in 'rate/duration' format").into());
        };

        let rate = rate.parse::<u32>().context("unable to parse rate as u32")?;
        let dur = parse_duration(dur).context("unable to parse duration")?;

        if rate == 0 {
            return Err(anyhow!("rate must be > 0").into());
        }

        if dur == Duration::ZERO {
            return Err(anyhow!("duration cannot be zero").into());
        }

        // We already checked that rate is > 0
        let replenish_period = dur / rate;
        if replenish_period.is_zero() {
            return Err(anyhow!("rate is too high for the given duration").into());
        }

        let quota = Quota::with_period(replenish_period)
            .unwrap()
            .allow_burst(NonZeroU32::new(rate).unwrap());

        Ok(match (typ, max_keys) {
            ("global", None) => Self::Global(quota, RateLimiter::direct(quota)),
            ("per_ip", v) => Self::PerIp(
                quota,
                v.map_or_else(
                    || PerIpLimiter::new(quota),
                    |v| PerIpLimiter::with_max_keys(quota, v),
                ),
            ),
            ("global", Some(_)) => {
                return Err(anyhow!("max keys only applies to per_ip limits").into());
            }
            _ => return Err(anyhow!("unknown rate limiter type {typ}").into()),
        })
    }
}

impl PartialEq for RateLimitType {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Global(q1, _), Self::Global(q2, _)) => q1 == q2,
            (Self::PerIp(q1, l1), Self::PerIp(q2, l2)) => q1 == q2 && l1.max_keys == l2.max_keys,
            _ => false,
        }
    }
}
impl Eq for RateLimitType {}

impl RateLimitType {
    /// Evaluate the request against the rate limit
    pub fn allowed<B>(&self, req: &Request<B>) -> RateLimitDecision {
        let r = match self {
            Self::Global(_, v) => v.check().map_err(|e| e.wait_time_from(v.clock().now())),
            Self::PerIp(_, v) => {
                // Allow if we fail to extract IP.
                // It shouldn't happen ever under normal workload
                // and it's probably better to allow the request in this case.
                let Some(ip) = req.extensions().get::<RemoteAddr>() else {
                    return RateLimitDecision::Pass;
                };

                v.check(ip.0)
            }
        };

        match r {
            Ok(()) => RateLimitDecision::Pass,
            Err(dur) => RateLimitDecision::Throttle(dur),
        }
    }
}

/// Action that applies to the requests
#[derive(Debug, PartialEq, Eq)]
pub enum RequestAction {
    Pass,
    Block(StatusCode),
    RateLimit(RateLimitType),
}

impl FromStr for RequestAction {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "pass" {
            return Ok(Self::Pass);
        }

        let mut it = s.split(':');
        let (pfx, sfx) = (it.next().unwrap(), it.next());
        if pfx == "block" {
            let code = if let Some(code) = sfx {
                StatusCode::from_str(code).context("unable to parse status code")?
            } else {
                StatusCode::FORBIDDEN
            };

            return Ok(Self::Block(code));
        }

        if pfx == "limit" {
            let Some((_, v)) = s.split_once(':') else {
                return Err(anyhow!("expecting limit definition after ':'").into());
            };

            return Ok(Self::RateLimit(RateLimitType::from_str(v)?));
        }

        Err(anyhow!("unsupported action format").into())
    }
}

/// Action that applies to the responses
#[derive(Debug, PartialEq, Eq)]
pub enum ResponseAction {
    Pass,
    Block(StatusCode),
}

impl FromStr for ResponseAction {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "pass" {
            return Ok(Self::Pass);
        }

        let mut it = s.split(':');
        let (pfx, sfx) = (it.next().unwrap(), it.next());
        if pfx == "block" {
            let code = if let Some(code) = sfx {
                StatusCode::from_str(code).context("unable to parse status code")?
            } else {
                StatusCode::FORBIDDEN
            };

            return Ok(Self::Block(code));
        }

        Err(anyhow!("unsupported action format").into())
    }
}

/// Outcome of the rule evaluation
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Pass,
    Block(StatusCode),
    Throttle(Duration),
}

impl IntoResponse for Decision {
    fn into_response(self) -> AxumResponse {
        match self {
            Self::Pass => StatusCode::OK.into_response(),
            Self::Block(v) => (v, "Blocked for policy reasons").into_response(),
            Self::Throttle(v) => (
                StatusCode::TOO_MANY_REQUESTS,
                [(
                    RETRY_AFTER,
                    HeaderValue::from_str(&(v.as_secs() + 1).to_string()).unwrap(),
                )],
                "Request was rate-limited, consult Retry-After header for a number of seconds after which it can be retried",
            )
                .into_response(),
        }
    }
}

/// Request rule
#[serde_as]
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct RequestRule {
    #[serde(alias = "match")]
    pub matcher: RequestMatcher,
    #[serde_as(as = "DisplayFromStr")]
    pub action: RequestAction,
}

impl RequestRule {
    pub fn evaluate<B>(&self, req: &Request<B>) -> Option<Decision> {
        self.evaluate_target(&Target::new(req))
    }

    fn evaluate_target<B>(&self, target: &Target<'_, B>) -> Option<Decision> {
        let matched = self.matcher.matches(target);
        if matched == Match::No {
            return None;
        }

        match &self.action {
            // Exempts from the later rules, so it has to match in all spellings
            RequestAction::Pass => (matched == Match::Full).then_some(Decision::Pass),
            RequestAction::Block(v) => Some(Decision::Block(*v)),
            RequestAction::RateLimit(v) => match v.allowed(target.req) {
                RateLimitDecision::Throttle(v) => Some(Decision::Throttle(v)),
                // Allowed requests aren't checked against the later rules,
                // so the same applies as for the passing rules
                RateLimitDecision::Pass => (matched == Match::Full).then_some(Decision::Pass),
            },
        }
    }
}

/// Response rule
#[serde_as]
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct ResponseRule {
    #[serde(alias = "match_req")]
    pub matcher_req: Option<RequestMatcher>,
    #[serde(alias = "match_resp")]
    pub matcher: ResponseMatcher,
    #[serde_as(as = "DisplayFromStr")]
    pub action: ResponseAction,
}

impl ResponseRule {
    pub fn evaluate<B1, B2>(&self, req: &Request<B1>, resp: &Response<B2>) -> Option<Decision> {
        self.evaluate_target(&Target::new(req), resp)
    }

    fn evaluate_target<B1, B2>(
        &self,
        target: &Target<'_, B1>,
        resp: &Response<B2>,
    ) -> Option<Decision> {
        // Same as for the request rules: exempting needs a match in all spellings
        let required = match self.action {
            ResponseAction::Pass => Match::Full,
            ResponseAction::Block(_) => Match::Partial,
        };

        if let Some(v) = &self.matcher_req
            && v.matches(target) < required
        {
            return None;
        }

        if self.matcher.matches(resp) < required {
            return None;
        }

        Some(match &self.action {
            ResponseAction::Pass => Decision::Pass,
            ResponseAction::Block(v) => Decision::Block(*v),
        })
    }
}

/// Ruleset
#[derive(Debug, PartialEq, Eq, Deserialize, Default)]
// So that e.g. an error response like `{"error": "unavailable"}` isn't taken for an empty ruleset
#[serde(deny_unknown_fields)]
pub struct Ruleset {
    pub requests: Option<Vec<RequestRule>>,
    pub responses: Option<Vec<ResponseRule>>,
}

impl Ruleset {
    fn is_empty(&self) -> bool {
        (self.requests.is_none() || self.requests.as_ref().map(|x| x.is_empty()) == Some(true))
            && (self.responses.is_none()
                || self.responses.as_ref().map(|x| x.is_empty()) == Some(true))
    }

    /// Request matchers of all the rules
    fn request_matchers(&self) -> impl Iterator<Item = &RequestMatcher> {
        self.requests.iter().flatten().map(|x| &x.matcher).chain(
            self.responses
                .iter()
                .flatten()
                .filter_map(|x| x.matcher_req.as_ref()),
        )
    }

    /// Releases the state of the per-IP rate limiters that is no longer needed, if it's due
    fn sweep_limiters(&self) {
        for v in self.requests.iter().flatten() {
            if let RequestAction::RateLimit(RateLimitType::PerIp(_, v)) = &v.action {
                v.sweep();
            }
        }
    }

    /// Returns `true` if any of the rules matches on the path
    fn has_path_rules(&self) -> bool {
        self.request_matchers().any(|x| x.path.is_some())
    }

    /// Returns `true` if any of the rules matches on the host
    fn has_host_rules(&self) -> bool {
        self.request_matchers().any(|x| x.host.is_some())
    }

    /// Returns `true` if the spellings of the request's path & query (see `Target`) that a rule
    /// could match have more than `MAX_SPELLING_BYTES`, if any of the rules matches on them.
    /// Or if the rules would match more than `MAX_EXTRA_MATCHING_BYTES` in the spellings of
    /// the query other than the one as received, each rule in all of those it matches on.
    /// Estimated from above without computing them: each spelling has at most as many bytes
    /// as the path or the query as received.
    fn exceeds_spelling_budget<B>(&self, req: &Request<B>) -> bool {
        let (path, query) = (req.uri().path(), req.uri().query());
        let (n_paths, n_queries) = (max_paths(path), query.map_or(1, max_queries));
        let with_query =
            |n_queries| query.map_or(0, |x| n_paths * n_queries * (path.len() + 1 + x.len()));

        // The rules on the path with a query matcher, on the query, and on the path without one,
        // which is matched with each query too (see `RequestMatcher::matches`)
        let paths = n_paths * path.len();
        let queries = n_queries * query.map_or(0, str::len);
        let paths_with_query = paths + with_query(n_queries);

        // Then it doesn't matter which of them the rules match, or how many rules there are:
        // the query is only matched as received
        if paths + queries + paths_with_query <= MAX_SPELLING_BYTES && n_queries == 1 {
            return false;
        }

        let (mut path_rules, mut query_rules, mut path_with_query_rules) = (0usize, 0usize, 0usize);
        for v in self.request_matchers() {
            path_rules += usize::from(v.path.is_some() && v.query.is_some());
            query_rules += usize::from(v.query.is_some());
            path_with_query_rules += usize::from(v.path.is_some() && v.query.is_none());
        }

        let any = |rules: usize| usize::from(rules > 0);
        let spellings = any(path_rules) * paths
            + any(query_rules) * queries
            + any(path_with_query_rules) * paths_with_query;

        // The other spellings of the query, alone and with each path
        let extra_queries = (n_queries - 1) * query.map_or(0, str::len);
        let extra_matching = query_rules
            .saturating_mul(extra_queries)
            .saturating_add(path_with_query_rules.saturating_mul(with_query(n_queries - 1)));

        spellings > MAX_SPELLING_BYTES || extra_matching > MAX_EXTRA_MATCHING_BYTES
    }

    /// Evaluate given request against ruleset
    fn evaluate_request<B>(&self, req: &Request<B>) -> Decision {
        // Paths with dot-segments can't be matched unambiguously: the router and the backends
        // get the original path and may resolve them differently, or not at all.
        // So reject them if any rule depends on the path.
        if has_dot_segments(req.uri().path()) && self.has_path_rules() {
            return Decision::Block(StatusCode::BAD_REQUEST);
        }

        // Neither can the targets that aren't absolute paths (see `is_valid_request_target`):
        // e.g. `*` with `GET`, or an HTTP/2 `:path` of `http://other-host/admin` that a backend
        // could take for an absolute URI, with a host & path that none of the spellings has.
        if !is_valid_request_target(req) && (self.has_path_rules() || self.has_host_rules()) {
            return Decision::Block(StatusCode::BAD_REQUEST);
        }

        // Each of these is matched, see `Target`
        if named_hosts(req).nth(MAX_NAMED_HOSTS).is_some() && self.has_host_rules() {
            return Decision::Block(StatusCode::BAD_REQUEST);
        }

        // Each of these too, so too many bytes in them are rejected
        if self.exceeds_spelling_budget(req) {
            return Decision::Block(StatusCode::URI_TOO_LONG);
        }

        let Some(v) = &self.requests else {
            return Decision::Pass;
        };

        let target = Target::new(req);
        v.iter()
            .find_map(|x| x.evaluate_target(&target))
            .unwrap_or(Decision::Pass)
    }

    /// Evaluate given request parts & response against ruleset
    fn evaluate_response<B1, B2>(&self, req: &Request<B1>, resp: &Response<B2>) -> Decision {
        let Some(v) = &self.responses else {
            return Decision::Pass;
        };

        let target = Target::new(req);
        v.iter()
            .find_map(|x| x.evaluate_target(&target, resp))
            .unwrap_or(Decision::Pass)
    }
}

/// Web Application Firewall
#[derive(Debug, Clone)]
pub struct Waf<S> {
    /// `None` until the first ruleset is loaded
    ruleset: Arc<ArcSwapOption<Ruleset>>,
    fail_open: bool,
    inner: S,
}

/// Implement Tower Service for Waf
impl<S> Service<AxumRequest> for Waf<S>
where
    S: Service<AxumRequest, Response = AxumResponse> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: AxumRequest) -> Self::Future {
        // Until the first ruleset is loaded we can't filter anything,
        // so fail closed unless explicitly configured otherwise.
        let Some(ruleset) = self.ruleset.load_full() else {
            if self.fail_open {
                return Box::pin(self.inner.call(request));
            }

            return Box::pin(async {
                Ok((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "WAF ruleset is not loaded yet",
                )
                    .into_response())
            });
        };

        // Fast-path
        if ruleset.is_empty() {
            let fut = self.inner.call(request);
            return Box::pin(fut);
        }

        // Evaluate the request
        let decision = ruleset.evaluate_request(&request);
        if decision != Decision::Pass {
            return Box::pin(async move { Ok(decision.into_response()) });
        }

        // Clone the parts for later evaluation
        let (parts, body) = request.into_parts();
        let parts_clone = parts.clone();
        let request = AxumRequest::from_parts(parts, body);

        let future = self.inner.call(request);
        Box::pin(async move {
            let response: AxumResponse = future.await?;

            // Evaluate the response
            let req = Request::from_parts(parts_clone, ());
            let decision = ruleset.evaluate_response(&req, &response);
            if decision != Decision::Pass {
                return Ok(decision.into_response());
            }

            Ok(response)
        })
    }
}

/// Parses a ruleset from JSON or, if that fails, from YAML.
///
/// In YAML every value is read as the text it's written as, e.g. `200`, `NO` and `true` aren't a
/// number or a boolean (but `!!binary` text where a list is expected is decoded, so e.g.
/// `headers: !!binary ''` is an empty list). Required values (`match`, `regex`, `name`, `action`)
/// can't be empty or null (e.g. `key:`, `~` or `null`): write `match: {}` for a matcher without
/// conditions, and quote text, e.g. `regex: ""`. Optional values that are empty or null are left
/// out, and so are values that are only an anchor, e.g. `query: &x=1`: quote values that start
/// with `&`.
/// Input without a document (empty, or only comments) is an empty ruleset, but an empty document
/// (`---`), or one that is only a tag or an anchor, is refused: write `{}`. Merge keys (`<<`) are
/// refused, and so are U+0085, U+2028 and U+2029, see `refuse_unicode_line_breaks`.
fn parse_ruleset(data: &[u8]) -> Result<Ruleset, Error> {
    let ruleset: Ruleset = serde_json::from_slice(data)
        .context("unable to parse ruleset as JSON")
        .or_else(|_| -> anyhow::Result<Ruleset> {
            refuse_unicode_line_breaks(data)?;
            Ok(serde_saphyr::from_slice_with_options(data, yaml_options())?)
        })
        .context("unable to parse ruleset as YAML")?;

    Ok(ruleset)
}

/// Refuses U+0085 (NEL), U+2028 and U+2029 anywhere in a YAML ruleset. serde_yaml_ng (YAML 1.1)
/// read them as line breaks in most places, and serde-saphyr (YAML 1.2) reads them as text. So a
/// key after one on the same line could silently become part of a comment or of another key,
/// leaving out a matcher. In values they can be written as `\N`, `\L` and `\P` in double quotes,
/// or as `\x{85}`, `\x{2028}` and `\x{2029}` in a regex.
fn refuse_unicode_line_breaks(data: &[u8]) -> anyhow::Result<()> {
    // serde-saphyr refuses input that isn't UTF-8
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let Some((pos, c)) = text
        .char_indices()
        .find(|&(_, c)| matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}'))
    else {
        return Ok(());
    };

    // Lines and columns as in serde-saphyr's errors: from 1, with `\r\n` as one line break, and
    // without byte order marks at the start of a line, which serde-saphyr skips before a
    // document's first content (it counts them at the start of a later line of a quoted or plain
    // value, so there the column is lower by one for each)
    let before = &text[..pos];
    let line = before.matches('\n').count() + before.matches('\r').count()
        - before.matches("\r\n").count()
        + 1;
    let line_start = before.rfind(['\n', '\r']).map_or(0, |i| i + 1);
    let column = before[line_start..]
        .trim_start_matches('\u{feff}')
        .chars()
        .count()
        + 1;
    let escape = match c {
        '\u{85}' => "\\N",
        '\u{2028}' => "\\L",
        _ => "\\P",
    };

    Err(anyhow!(
        "U+{:04X} isn't allowed, as YAML 1.1 reads it as a line break and YAML 1.2 as text: \
         write a line break, or {escape} in double quotes, at line {line}, column {column}",
        u32::from(c)
    ))
}

/// Options for reading rulesets from YAML.
/// Not `null_as_string`: it would read `regex:` as an empty regex, which matches any value, and
/// `match:` as a matcher that matches everything.
/// The budget limits the nesting to 64 levels, and the size to 250,000 nodes and 64 MiB of text,
/// counting what aliases repeat, and to 50,000 aliases and 50,000 anchors. Its other defaults
/// apply too, e.g. anchors can hold at most 1,000,000 events in all, counting the events of an
/// anchor inside another again.
fn yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        // Single-line errors without an excerpt of the ruleset: they're logged and returned by
        // the API
        with_snippet: false,
        // Pass repeated keys on to the rules, which ignore unknown fields and refuse repeated
        // ones, as with serde_yaml_ng
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::PassThrough,
        // serde_yaml_ng ignored `<<`, so merging would silently change what existing rules match
        merge_keys: serde_saphyr::MergeKeyPolicy::Error,
        // The default budget, but without its alias/anchor ratio check, which refuses 100 or
        // more aliases if that's more than 10 per anchor, e.g. a list of headers that 100 other
        // rules refer to. The node limit bounds what aliases expand to.
        budget: serde_saphyr::budget! { enforce_alias_anchor_ratio: false },
        // Comments aren't kept. Keeping them would refuse more than 32 comment lines in a row
        // right after a key or a `-` whose value starts on a later line, e.g. before the first
        // rule.
        emit_comments: false,
        // `!!binary` on text is ignored, as with serde_yaml_ng, so the text isn't decoded. Where a
        // list is expected, `!!binary` text is still decoded.
        ignore_binary_tag_for_string: true,
    }
}

/// Trait to fetch ruleset
#[async_trait]
trait FetchesRuleset: Send + Sync {
    async fn fetch_rules(&self) -> Result<Ruleset, Error>;
}

/// Fetches ruleset from the file
struct RulesetFetcherFile {
    path: PathBuf,
}

#[async_trait]
impl FetchesRuleset for RulesetFetcherFile {
    async fn fetch_rules(&self) -> Result<Ruleset, Error> {
        let data = fs::read(&self.path)
            .await
            .context("unable to read ruleset from file")?;

        parse_ruleset(&data)
    }
}

/// Fetches ruleset from the URL
struct RulesetFetcherUrl {
    http_client: Arc<dyn Client>,
    url: Url,
}

#[async_trait]
impl FetchesRuleset for RulesetFetcherUrl {
    async fn fetch_rules(&self) -> Result<Ruleset, Error> {
        let req = reqwest::Request::new(Method::GET, self.url.clone());
        let resp = self
            .http_client
            .execute(req)
            .await
            .context("unable to execute request")?;

        // Don't try to parse error responses: their body could parse as an empty ruleset
        if !resp.status().is_success() {
            return Err(anyhow!("unexpected response status: {}", resp.status()).into());
        }

        let data = resp.bytes().await.context("unable to get response body")?;

        parse_ruleset(&data)
    }
}

/// Waf layer usable as an Axum middleware
#[derive(Clone, derive_new::new)]
pub struct WafLayer {
    /// `None` until the first ruleset is loaded
    ruleset: Arc<ArcSwapOption<Ruleset>>,
    fetcher: Option<Arc<dyn FetchesRuleset>>,
    interval: Duration,
    /// Whether to pass the requests unfiltered while no ruleset is loaded
    fail_open: bool,
}

impl<S> Layer<S> for WafLayer {
    type Service = Waf<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Waf {
            ruleset: self.ruleset.clone(),
            fail_open: self.fail_open,
            inner,
        }
    }
}

/// API handler to update the ruleset.
/// Supports JSON and YAML, see `parse_ruleset`.
async fn api_handler(State(state): State<WafLayer>, body: Bytes) -> AxumResponse {
    let ruleset = match parse_ruleset(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("Unable to parse ruleset: {e:#}"),
            )
                .into_response();
        }
    };

    if state.set_ruleset(ruleset) {
        warn!("WAF: Ruleset updated over API");
        "Ruleset updated\n"
    } else {
        "Ruleset is the same, not updated\n"
    }
    .into_response()
}

/// Create an API router for nesting
pub fn create_router<S: Send + Sync + Clone + 'static>(layer: WafLayer) -> Router<S> {
    Router::new().route("/update", post(api_handler).with_state(layer))
}

impl WafLayer {
    /// Create a new layer from provided CLI and optional HTTP client
    pub fn new_from_cli(cli: &WafCli, http_client: Option<Arc<dyn Client>>) -> Result<Self, Error> {
        let fetcher = if let Some(v) = &cli.waf_url {
            let Some(http_client) = http_client else {
                return Err(anyhow!("URL source requires HTTP client").into());
            };

            Some(Arc::new(RulesetFetcherUrl {
                http_client,
                url: v.clone(),
            }) as Arc<dyn FetchesRuleset>)
        } else {
            cli.waf_file.as_ref().map(|v| {
                Arc::new(RulesetFetcherFile { path: v.clone() }) as Arc<dyn FetchesRuleset>
            })
        };

        // See `WafCli::waf_fail_open`
        let fail_open = cli.waf_fail_open.unwrap_or_else(|| fetcher.is_none());
        if fail_open && cli.waf_fail_open.is_none() {
            warn!(
                "WAF: requests are passed unfiltered until a ruleset is posted to the API, \
                set --waf-fail-open=false to reject them if the API isn't behind the WAF"
            );
        }

        Ok(Self {
            // No ruleset until the first one is loaded
            ruleset: Arc::new(ArcSwapOption::empty()),
            fetcher,
            interval: cli.waf_interval,
            fail_open,
        })
    }

    /// Updates the ruleset, but only if the new ruleset is different.
    /// Returns `true` if the ruleset was changed.
    pub fn set_ruleset(&self, new: Ruleset) -> bool {
        // Check if the new ruleset is different
        if self.ruleset.load().as_deref() == Some(&new) {
            return false;
        }

        self.ruleset.store(Some(Arc::new(new)));
        true
    }

    /// Returns `true` if a ruleset was loaded.
    /// Until then the requests are rejected, or passed unfiltered if `fail_open` is set.
    /// Can be used e.g. to report the readiness.
    pub fn is_loaded(&self) -> bool {
        self.ruleset.load().is_some()
    }

    /// Fetches the ruleset from the configured file or URL and applies it.
    /// Returns `true` if the ruleset was changed.
    ///
    /// It can be used to load the ruleset before starting to serve requests,
    /// and to fail the start-up if that fails.
    pub async fn load_ruleset(&self) -> Result<bool, Error> {
        let Some(fetcher) = &self.fetcher else {
            return Err(anyhow!("no file or URL to load the ruleset from").into());
        };

        let ruleset = fetcher.fetch_rules().await?;
        Ok(self.set_ruleset(ruleset))
    }

    async fn update_ruleset(&self) {
        if self.fetcher.is_none() {
            return;
        }

        match self.load_ruleset().await {
            Ok(true) => warn!("WAF: Ruleset was updated"),
            Ok(false) => {}
            Err(e) if self.is_loaded() => {
                warn!("WAF: unable to fetch ruleset, keeping the current one: {e:#}");
            }
            Err(e) => {
                let action = if self.fail_open {
                    "passed unfiltered"
                } else {
                    "rejected"
                };

                warn!(
                    "WAF: unable to fetch ruleset, no ruleset is loaded yet so requests are {action}: {e:#}"
                );
            }
        }
    }
}

#[async_trait]
impl Run for WafLayer {
    async fn run(&self, token: CancellationToken) -> Result<(), anyhow::Error> {
        let mut interval = interval(self.interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            select! {
                () = token.cancelled() => return Ok(()),
                _ = interval.tick() => {
                    self.update_ruleset().await;

                    // Otherwise the limiters only release their state on the matching requests
                    if let Some(v) = self.ruleset.load_full() {
                        v.sweep_limiters();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod test {
    #![allow(clippy::trivial_regex)]

    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Router, body::Body};
    use governor::clock::FakeRelativeClock;
    use http::Version;
    use serde_json::json;

    use crate::{
        hname,
        http::client::{Client, MockClient},
        hval, principal, regex,
    };

    use super::*;

    const CANISTER_A: &str = "ryjl3-tyaaa-aaaaa-aaaba-cai";
    const CANISTER_B: &str = "qoctq-giaaa-aaaaa-aaaea-cai";

    #[test]
    fn test_status_range() {
        assert_eq!(
            StatusRange::from_str("100 -   200").unwrap(),
            StatusRange {
                from: 100,
                to: Some(200)
            }
        );

        assert_eq!(
            StatusRange::from_str("100").unwrap(),
            StatusRange {
                from: 100,
                to: None
            }
        );

        assert!(StatusRange::from_str("").is_err());
        assert!(StatusRange::from_str("+").is_err());
        assert!(StatusRange::from_str("-").is_err());
        assert!(StatusRange::from_str("99").is_err());
        assert!(StatusRange::from_str("99-600").is_err());
        assert!(StatusRange::from_str("99-").is_err());
        assert!(StatusRange::from_str("-500").is_err());
        assert!(StatusRange::from_str("101-600").is_err());
        assert!(StatusRange::from_str("199-100").is_err());
        // `to` segment present but not a number
        assert!(StatusRange::from_str("100-abc").is_err());
        // Equal boundaries should be rejected, not just `to < from`
        assert!(StatusRange::from_str("300-300").is_err());

        let range = StatusRange::from_str("200-499").unwrap();

        assert!(range.evaluate(StatusCode::OK));
        assert!(range.evaluate(StatusCode::ACCEPTED));
        assert!(range.evaluate(StatusCode::PERMANENT_REDIRECT));
        assert!(range.evaluate(StatusCode::NOT_FOUND));
        assert!(!range.evaluate(StatusCode::CONTINUE));
        assert!(!range.evaluate(StatusCode::INTERNAL_SERVER_ERROR));
        assert!(!range.evaluate(StatusCode::SERVICE_UNAVAILABLE));

        let range = StatusRange::from_str("200").unwrap();
        assert!(range.evaluate(StatusCode::OK));
        assert!(!range.evaluate(StatusCode::ACCEPTED));
    }

    #[test]
    fn test_parse_ruleset_formats() {
        // Valid JSON should parse directly, without needing the YAML fallback
        let json = json!({ "requests": [] }).to_string();
        assert!(parse_ruleset(json.as_bytes()).is_ok());

        // Valid YAML is picked up by the fallback
        assert!(parse_ruleset(b"requests: []\n").is_ok());

        // Invalid as both JSON and YAML representations of a Ruleset
        assert!(parse_ruleset(b"{not valid as either format").is_err());
    }

    /// Asserts that parsing the ruleset fails with an error that contains `expected`
    #[track_caller]
    fn assert_parse_ruleset_err(data: &str, expected: &str) {
        let e = format!("{:#}", parse_ruleset(data.as_bytes()).unwrap_err());
        assert!(
            e.contains(expected),
            "{expected:?} isn't in {e:?}, for {data:?}"
        );
    }

    #[test]
    fn test_parse_ruleset_yaml_scalars() {
        // Every value is the text it's written as, even where YAML could read a number or a
        // boolean
        for value in [
            "NO", "yes", "true", "1_000", "010", "0x1F", "1e3", ".inf", "12:30",
        ] {
            let matcher = format!("path: {value}\n    country_code: {value}");
            let yaml = format!("requests:\n- match:\n    {matcher}\n  action: block\n");
            let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
            assert_eq!(rules[0].matcher.path.as_ref().unwrap().as_str(), value);
            assert_eq!(
                rules[0].matcher.country_code.as_ref().unwrap().as_str(),
                value
            );
        }

        let yaml = "requests:\n- match:\n    methods: [GET, OPTIONS]\n  action: block\n";
        let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
        assert_eq!(
            rules[0].matcher.methods,
            Some(vec![Method::GET, Method::OPTIONS])
        );

        // Status codes and ranges, plain or quoted
        let yaml = concat!(
            "responses:\n",
            "- match_resp:\n",
            "    status: [200, 400-499, \"404\", '500']\n",
            "  action: block\n",
        );
        let rules = parse_ruleset(yaml.as_bytes()).unwrap().responses.unwrap();
        assert_eq!(
            rules[0].matcher.status,
            Some(vec![
                StatusRange {
                    from: 200,
                    to: None
                },
                StatusRange {
                    from: 400,
                    to: Some(499)
                },
                StatusRange {
                    from: 404,
                    to: None
                },
                StatusRange {
                    from: 500,
                    to: None
                },
            ])
        );

        // JSON with numbers where strings are expected is read by the YAML fallback
        let json = json!({"responses": [{"match_resp": {"status": [404]}, "action": "block"}]});
        let rules = parse_ruleset(json.to_string().as_bytes())
            .unwrap()
            .responses
            .unwrap();
        assert_eq!(
            rules[0].matcher.status,
            Some(vec![StatusRange {
                from: 404,
                to: None
            }])
        );

        // A `|` or `>` block scalar on the last line ends with a line feed even without a line
        // break after it, as the YAML test suite expects. serde_yaml_ng left it out, so a regex
        // there no longer matches. With `|-` or `>-` both read the same.
        for (style, expected) in [
            (">", "^/admin/\n"),
            ("|", "^/admin/\n"),
            ("|-", "^/admin/"),
            (">-", "^/admin/"),
        ] {
            let yaml =
                format!("requests:\n- action: block\n  match:\n    path: {style}\n      ^/admin/");
            let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
            assert_eq!(
                rules[0].matcher.path.as_ref().unwrap().as_str(),
                expected,
                "{style}"
            );
        }

        // An escaped surrogate pair is one character. serde_yaml_ng refused it.
        let yaml = "requests:\n- match:\n    path: \"^/\\ud83d\\ude00$\"\n  action: block\n";
        let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
        assert_eq!(
            rules[0].matcher.path.as_ref().unwrap().as_str(),
            "^/\u{1f600}$"
        );

        // In fields that are ignored, which aren't read as text, floats that aren't finite are
        // refused. In text fields they're text, see above.
        for note in [".inf", "-.Inf", ".nan", "1e999"] {
            assert_parse_ruleset_err(
                &format!("requests:\n- match: {{}}\n  action: block\n  note: {note}\n"),
                "non-finite float",
            );
        }
    }

    #[test]
    fn test_parse_ruleset_yaml_empty() {
        // No document: an empty ruleset, as before. That includes an empty file or response body
        for yaml in [
            "",
            "\n",
            "  \n\n",
            "# only a comment\n",
            "\u{feff}# comment\n",
        ] {
            assert!(
                parse_ruleset(yaml.as_bytes()).unwrap().is_empty(),
                "{yaml:?}"
            );
        }

        // These have no document either. serde_yaml_ng refused them.
        for yaml in ["...\n", "# comment\n...\n", "\t\n"] {
            assert!(
                parse_ruleset(yaml.as_bytes()).unwrap().is_empty(),
                "{yaml:?}"
            );
        }

        // An empty document, or one that is only a tag or an anchor, is refused. It used to be an
        // empty ruleset. And a null, as before
        for yaml in [
            "---\n",
            "---\n...\n",
            "# comment\n---\n",
            "--- !foo\n",
            "!!str\n",
            "--- &a\n",
            "~\n",
            "null\n",
            "--- ~\n",
        ] {
            assert_parse_ruleset_err(yaml, "expected mapping start");
        }
        assert_parse_ruleset_err("--- !!map\n", "unsupported tag `!!map`");

        // An empty ruleset has to be explicit
        for yaml in [
            "{}",
            "--- {}\n",
            "requests: []\n",
            "requests:\nresponses: ~\n",
        ] {
            assert!(
                parse_ruleset(yaml.as_bytes()).unwrap().is_empty(),
                "{yaml:?}"
            );
        }
    }

    #[test]
    fn test_parse_ruleset_yaml_nulls() {
        let rule = |matcher: &str| format!("requests:\n- match:\n    {matcher}\n  action: block\n");

        // Required values can't be empty or null. They used to be the text: e.g. an empty
        // `regex:` matched any value of the header, so a `pass` rule exempted any request with it
        for matcher in [
            "headers:\n    - name: x-foo\n      regex:",
            "headers:\n    - name: x-foo\n      regex: # TODO",
            "headers:\n    - name: x-foo\n      regex: ~",
            "headers:\n    - name: x-foo\n      regex: null",
            "headers:\n    - name: x-foo\n      value: NULL",
            "headers:\n    - name: null\n      regex: .+",
            "methods: [GET, null]",
        ] {
            assert_parse_ruleset_err(&rule(matcher), "cannot deserialize null into string");
        }

        // Quoted, they're strings
        let yaml = rule("headers:\n    - name: x-foo\n      regex: \"\"");
        let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
        assert_eq!(
            rules[0].matcher.headers.as_ref().unwrap()[0].regex.as_str(),
            ""
        );

        // JSON falls back to YAML, so the same goes for its nulls
        let json = json!({"requests": [{
            "match": {"headers": [{"name": "x-foo", "regex": null}]},
            "action": "block"
        }]});
        assert_parse_ruleset_err(&json.to_string(), "cannot deserialize null into string");

        // Nor can a matcher. An empty one used to match everything, e.g. when the keys under it
        // weren't indented, and were then ignored
        for yaml in [
            "requests:\n- match:\n  action: block\n",
            "requests:\n- match:\n  path: ^/admin$\n  action: pass\n",
            "requests:\n- match: ~\n  action: block\n",
            "responses:\n- match_resp:\n  action: block\n",
        ] {
            assert_parse_ruleset_err(yaml, "expected mapping start");
        }

        // Optional values can be empty or null, which leaves them out, as before
        let yaml = concat!(
            "requests:\n",
            "- match:\n",
            "    host:\n",
            "    path: ~\n",
            "    query: null\n",
            "    methods:\n",
            "    headers:\n",
            "    country_code: # none\n",
            "  action: block\n",
            "responses:\n",
            "- match_req:\n",
            "  match_resp:\n",
            "    headers: ~\n",
            "    status:\n",
            "  action: block\n",
        );
        let expected = json!({
            "requests": [{"match": {}, "action": "block"}],
            "responses": [{"match_resp": {}, "action": "block"}],
        });
        assert_eq!(
            parse_ruleset(yaml.as_bytes()).unwrap(),
            parse_ruleset(expected.to_string().as_bytes()).unwrap()
        );

        // So is `!!null` without a value, which serde_yaml_ng refused, and `!!null` on a null in
        // quotes or in a `|-` or `>-` block scalar, or on an empty `|` or `>`, e.g. `''`, which
        // serde_yaml_ng read as the text in text fields and refused elsewhere
        let empty = json!({"requests": [{"match": {}, "action": "block"}]}).to_string();
        let empty = parse_ruleset(empty.as_bytes()).unwrap();
        for matcher in [
            "path: !!null",
            "methods: !!null",
            "path: !!null ''",
            "path: !!null \"~\"",
            "query: !!null 'null'",
            "country_code: !!null \"NULL\"",
            "methods: !!null ''",
            "headers: !!null 'Null'",
            "path: !!null |-\n      null",
            "host: !!null >-\n      ~",
            "headers: !!null |-\n      NULL",
            "methods: !!null |",
            "path: !!null >",
        ] {
            assert_eq!(
                parse_ruleset(rule(matcher).as_bytes()).unwrap(),
                empty,
                "{matcher}"
            );
        }
        // Also for the request matcher of a response rule, and for the lists of rules
        let yaml = "responses:\n- match_req: !!null ''\n  match_resp: {}\n  action: block\n";
        let rules = parse_ruleset(yaml.as_bytes()).unwrap().responses.unwrap();
        assert!(rules[0].matcher_req.is_none());
        for yaml in [
            "requests: !!null ''\nresponses: !!null\n",
            "requests: !!null |-\n  ~\nresponses: !!null \"Null\"\n",
        ] {
            let ruleset = parse_ruleset(yaml.as_bytes()).unwrap();
            assert!(ruleset.requests.is_none(), "{yaml}");
            assert!(ruleset.responses.is_none(), "{yaml}");
        }

        // But `!!null` on other text, or in a required value, is refused. serde_yaml_ng read it
        // as the text there, apart from plain text in optional fields.
        for yaml in [
            rule("path: !!null \"^/a\""),
            // In a `|` or `>` block scalar, text ends with a line feed, so it isn't a null
            rule("path: !!null |\n      null"),
            rule("query: !!null >\n      Null"),
            rule("headers:\n    - name: x-foo\n      regex: !!null ''"),
            rule("headers:\n    - name: x-foo\n      regex: !!null x"),
            "responses:\n- match_resp:\n    status: [!!null 200]\n  action: block\n".to_string(),
        ] {
            assert_parse_ruleset_err(&yaml, "cannot deserialize null into string");
        }

        // So are values that are only an anchor. serde_yaml_ng refused this one, as it only took
        // ASCII letters, digits, `-` and `_` in anchor names. Quoted, it's text.
        for (query, expected) in [("&debug=1", None), ("'&debug=1'", Some("&debug=1"))] {
            let rules = parse_ruleset(rule(&format!("query: {query}")).as_bytes())
                .unwrap()
                .requests
                .unwrap();
            assert_eq!(
                rules[0].matcher.query.as_ref().map(|v| v.as_str()),
                expected,
                "{query}"
            );
        }

        // An empty list is kept, and then the rule never matches, as before
        let req = Request::builder().uri("/").body(()).unwrap();
        let ruleset =
            parse_ruleset(b"requests:\n- match:\n    methods: []\n  action: block\n").unwrap();
        assert_eq!(
            ruleset.requests.as_ref().unwrap()[0].matcher.methods,
            Some(vec![])
        );
        assert_eq!(ruleset.evaluate_request(&req), Decision::Pass);

        let ruleset =
            parse_ruleset(b"requests:\n- match:\n    methods:\n  action: block\n").unwrap();
        assert_eq!(ruleset.requests.as_ref().unwrap()[0].matcher.methods, None);
        assert_eq!(
            ruleset.evaluate_request(&req),
            Decision::Block(StatusCode::FORBIDDEN)
        );

        let ruleset =
            parse_ruleset(b"responses:\n- match_resp:\n    status: []\n  action: block\n").unwrap();
        assert_eq!(
            ruleset.responses.as_ref().unwrap()[0].matcher.status,
            Some(vec![])
        );
        assert_eq!(
            ruleset.evaluate_response(&req, &Response::new(())),
            Decision::Pass
        );
    }

    #[test]
    fn test_parse_ruleset_yaml_keys() {
        // Repeated fields are refused, as before
        for yaml in [
            "requests:\n- match:\n    path: ^/a$\n    path: ^/b$\n  action: block\n",
            "requests:\n- match: {}\n  matcher: {}\n  action: block\n",
            "requests:\n- match: {}\n  action: pass\n  action: block\n",
            "requests: []\nrequests: []\n",
        ] {
            assert_parse_ruleset_err(yaml, "duplicate field");
        }

        // Unknown fields are ignored in the rules, even repeated, as before. They're refused at
        // the top level, see `test_ruleset_fetcher_url_error_status`
        let yaml = concat!(
            "requests:\n",
            "- match:\n",
            "    path: ^/admin\n",
            "    note: a\n",
            "    note: b\n",
            "  action: block\n",
            "  description: blocks the admin pages\n",
        );
        let expected = json!({"requests": [{"match": {"path": "^/admin"}, "action": "block"}]});
        assert_eq!(
            parse_ruleset(yaml.as_bytes()).unwrap(),
            parse_ruleset(expected.to_string().as_bytes()).unwrap()
        );

        // A null key is refused, even where unknown keys are ignored
        assert_parse_ruleset_err(
            "requests:\n- match:\n    path: ^/a\n    ~: x\n  action: block\n",
            "cannot deserialize null into string",
        );

        // In a flow mapping, these keys are unknown and so ignored. As in YAML 1.2, a `?` without
        // a space after it is part of the key: serde_yaml_ng read it as `methods`. And a key split
        // over two lines is joined with a space: serde_yaml_ng refused it.
        for matcher in [
            "{path: ^/a, ?methods: [GET]}",
            "{path: ^/a, meth\n    ods: [GET]}",
        ] {
            let yaml = format!("requests:\n- match: {matcher}\n  action: block\n");
            let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
            assert_eq!(rules[0].matcher.path.as_ref().unwrap().as_str(), "^/a");
            assert_eq!(rules[0].matcher.methods, None, "{matcher:?}");
        }
    }

    #[test]
    fn test_parse_ruleset_yaml_documents() {
        // A single document
        for yaml in ["requests: []\n---\nresponses: []\n", "--- {}\n--- {}\n"] {
            assert_parse_ruleset_err(yaml, "multiple YAML documents");
        }

        // Byte order marks before the first content are skipped, also after blank or comment
        // lines, before a directive or `---`, and several in a row. serde_yaml_ng refused all of
        // these: it counted one as a column, so `requests:` was out of line with `- match:`, and
        // `---` or `%` didn't start the line, and it read one right after another as text.
        for yaml in [
            "\u{feff}requests:\n- match: {}\n  action: block\n",
            "\u{feff}---\nrequests:\n- match: {}\n  action: block\n",
            "# comment\n\u{feff}requests:\n- match: {}\n  action: block\n",
            "\n\u{feff}requests:\n- match: {}\n  action: block\n",
            "\u{feff}%YAML 1.2\n---\nrequests:\n- match: {}\n  action: block\n",
            "\u{feff}\u{feff}requests:\n- match: {}\n  action: block\n",
            "\u{feff}\u{feff}\u{feff}requests:\n- match: {}\n  action: block\n",
        ] {
            assert!(
                !parse_ruleset(yaml.as_bytes()).unwrap().is_empty(),
                "{yaml:?}"
            );
        }
        // One inside the document is refused, at the start of a line, or of an unquoted key or
        // value. serde_yaml_ng counted it as a column, or kept it in the key or the value: a
        // field whose key started with one was ignored.
        for yaml in [
            "---\n\u{feff}requests: []\n",
            "requests:\n- match:\n    \u{feff}path: ^/a$\n  action: block\n",
            "requests:\n- match: {methods: [GET], \u{feff}path: ^/a$}\n  action: block\n",
            "requests:\n- match:\n    path: \u{feff}^/a$\n  action: block\n",
        ] {
            assert_parse_ruleset_err(yaml, "a BOM must not appear inside a document");
        }

        // YAML 1.3 is read as YAML 1.2. serde_yaml_ng refused it.
        assert!(parse_ruleset(b"%YAML 1.3\n---\nrequests: []\n").is_ok());

        // UTF-8 only
        let e =
            parse_ruleset(b"requests:\n- match:\n    path: \xff\n  action: block\n").unwrap_err();
        assert!(format!("{e:#}").contains("not valid UTF-8"), "{e:#}");

        // Any number of comments in a row, also right after a key or a `-` whose value starts on
        // a later line, where serde-saphyr refuses more than 32 unless `emit_comments` is off
        let comments = "# comment\n".repeat(40);
        for yaml in [
            format!("requests:\n{comments}- match: {{}}\n  action: block\n"),
            format!("requests:\n-\n{comments}  match: {{}}\n  action: block\n"),
            format!("requests:\n- match:\n{comments}    path: ^/a\n  action: block\n"),
            format!("requests:\n- match:\n    path:\n{comments}      ^/a\n  action: block\n"),
        ] {
            let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
            assert_eq!(rules.len(), 1, "{yaml}");
        }
    }

    #[test]
    fn test_parse_ruleset_yaml_unicode_line_breaks() {
        // U+0085 (NEL), U+2028 and U+2029 are refused anywhere in YAML, with where they are.
        // serde_yaml_ng read them as line breaks, but kept U+2028 and U+2029 in quotes, where a
        // value went on after them, e.g. in the middle of a flow-style value, and at the end of a
        // `|` or `>` block scalar without `-`, after text on its last line or with `+`.
        // serde-saphyr reads them as text, so e.g. a key after one in a comment would be dropped.
        for (c, name, escape) in [
            ('\u{85}', "U+0085", "\\N"),
            ('\u{2028}', "U+2028", "\\L"),
            ('\u{2029}', "U+2029", "\\P"),
        ] {
            for (yaml, position) in [
                // In a comment, before a key
                (
                    format!(
                        "requests:\n- match:\n    path: ^/a # x{c}    methods: [GET]\n  action: block\n"
                    ),
                    "line 3, column 18",
                ),
                // After a `,` in a flow mapping, before a key
                (
                    format!(
                        "requests:\n- match: {{path: ^/a,{c}methods: [GET]}}\n  action: block\n"
                    ),
                    "line 2, column 21",
                ),
                // In a quoted value
                (
                    format!("requests:\n- match:\n    path: \"^/a{c}b$\"\n  action: block\n"),
                    "line 3, column 15",
                ),
                // At the end of a comment, after a byte order mark, other line breaks and
                // characters of more than one byte
                (
                    format!("\u{feff}requests: [] # é😀{c}\r\n"),
                    "line 1, column 18",
                ),
                (
                    format!("requests:\r\n- match: {{}}\r  action: block\r\n  # {c}\n"),
                    "line 4, column 5",
                ),
            ] {
                let e = format!("{:#}", parse_ruleset(yaml.as_bytes()).unwrap_err());
                assert_eq!(
                    e,
                    format!(
                        "unable to parse ruleset as YAML: {name} isn't allowed, as YAML 1.1 reads \
                         it as a line break and YAML 1.2 as text: write a line break, or {escape} \
                         in double quotes, at {position}"
                    )
                );
            }
        }

        // In values they can be escaped, in double quotes or in a regex
        let path = |p: &str| format!("requests:\n- match:\n    path: {p}\n  action: block\n");
        for (yaml, expected) in [
            (path("\"^/a\\N\\L\\Pb$\""), "^/a\u{85}\u{2028}\u{2029}b$"),
            (path("^/a\\x{2028}b$"), "^/a\\x{2028}b$"),
        ] {
            let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
            assert_eq!(rules[0].matcher.path.as_ref().unwrap().as_str(), expected);
        }

        // JSON that serde_json reads is read first, so there they're allowed as before. JSON that
        // it refuses, e.g. with numbers in `status`, is read as YAML, where they're refused.
        let json = json!({"requests": [{"match": {"path": "^/a\u{2028}b$"}, "action": "block"}]});
        let json = json.to_string();
        assert!(json.contains('\u{2028}'));
        let rules = parse_ruleset(json.as_bytes()).unwrap().requests.unwrap();
        assert_eq!(
            rules[0].matcher.path.as_ref().unwrap().as_str(),
            "^/a\u{2028}b$"
        );
        let json = json!({"responses": [{
            "match_resp": {"status": [500], "headers": [{"name": "x-a", "regex": "a\u{2028}b"}]},
            "action": "block"
        }]});
        assert_parse_ruleset_err(&json.to_string(), "U+2028 isn't allowed");
    }

    #[test]
    fn test_parse_ruleset_yaml_tags_and_anchors() {
        // Aliases are expanded
        let yaml = concat!(
            "requests:\n",
            "- match:\n",
            "    headers: &evil\n",
            "      - name: x-evil\n",
            "        regex: ^1$\n",
            "  action: block\n",
            "- match:\n",
            "    path: ^/admin\n",
            "    headers: *evil\n",
            "  action: block:451\n",
        );
        let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
        assert!(rules[1].matcher.headers.is_some());
        assert_eq!(rules[1].matcher.headers, rules[0].matcher.headers);

        // An anchor can be used more than 100 times
        let yaml = concat!(
            "requests:\n",
            "- match:\n",
            "    headers: &bots\n",
            "      - name: user-agent\n",
            "        regex: bot\n",
            "  action: block\n",
        )
        .to_string()
            + &"- match:\n    path: ^/a\n    headers: *bots\n  action: block\n".repeat(150);
        let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
        assert_eq!(rules.len(), 151);
        assert_eq!(rules[150].matcher.headers, rules[0].matcher.headers);

        // But the nodes that aliases repeat count towards the limit of 250,000 nodes
        let mut yaml = String::from(
            "requests:\n- match: {}\n  action: block\n  a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n",
        );
        for i in 1..=5 {
            let aliases = vec![format!("*a{}", i - 1); 10].join(", ");
            yaml += &format!("  a{i}: &a{i} [{aliases}]\n");
        }
        assert_parse_ruleset_err(&yaml, "budget breached: Nodes");

        // And at most 50,000 aliases, 50,000 anchors and 64 MiB of text, counting what aliases
        // repeat
        let methods =
            |list: &str| format!("requests:\n- match:\n    methods: [{list}]\n  action: block\n");
        let aliases = format!("&m GET{}", ", *m".repeat(50_000));
        assert!(parse_ruleset(methods(&aliases).as_bytes()).is_ok());
        assert_parse_ruleset_err(&methods(&(aliases + ", *m")), "budget breached: Aliases");
        let anchors = (0..50_001).map(|i| format!("&a{i} GET")).join(", ");
        assert_parse_ruleset_err(&methods(&anchors), "budget breached: Anchors");
        let yaml = format!(
            "requests:\n- match: {{}}\n  action: block\n  note: &big {}\n  more: [{}]\n",
            "x".repeat(1024 * 1024),
            ["*big"; 64].join(", ")
        );
        assert_parse_ruleset_err(&yaml, "budget breached: ScalarBytes");
        // The budget's other defaults apply too, e.g. anchors hold at most 1,000,000 events in
        // all, counting the events of an anchor inside another again
        let mut note = format!("[{}]", ["x"; 50_000].join(", "));
        for i in 0..20 {
            note = format!("&a{i} [{note}]");
        }
        assert_parse_ruleset_err(
            &format!("requests:\n- match: {{}}\n  action: block\n  note: {note}\n"),
            "budget breached: RecordedAnchorEvents",
        );

        // Merge keys are refused: they used to be ignored, so the 2nd rule blocked every POST
        let yaml = concat!(
            "requests:\n",
            "- match: &admin\n",
            "    path: ^/admin\n",
            "  action: pass\n",
            "- match:\n",
            "    <<: *admin\n",
            "    methods: [POST]\n",
            "  action: block\n",
        );
        assert_parse_ruleset_err(yaml, "merge keys are not allowed");

        let rule = |path: &str| format!("requests:\n- match:\n    path: {path}\n  action: pass\n");

        // Anchor names can have other characters, e.g. `.`, `:` or letters that aren't ASCII.
        // serde_yaml_ng refused `.` and `è`, and ended the name at `:`, which made `:b ^/health$`
        // the regex, one that never matches.
        for path in ["&a.b ^/health$", "&a:b ^/health$", "&règle ^/health$"] {
            let rules = parse_ruleset(rule(path).as_bytes())
                .unwrap()
                .requests
                .unwrap();
            assert_eq!(
                rules[0].matcher.path.as_ref().unwrap().as_str(),
                "^/health$",
                "{path}"
            );
        }
        // So with nothing after such a name the value is empty, and the matcher is left out.
        // serde_yaml_ng read `&a:b` as the regex `:b`.
        let rules = parse_ruleset(rule("&a:b").as_bytes())
            .unwrap()
            .requests
            .unwrap();
        assert!(rules[0].matcher.path.is_none());

        // A tag doesn't leave out a matcher that has a value. A local tag keeps the value, as
        // before (`!time`, `!degrees` and `!radians` are refused, see below), and the null tag
        // is refused for one
        let rules = parse_ruleset(rule("!null ^/health$").as_bytes())
            .unwrap()
            .requests
            .unwrap();
        assert_eq!(
            rules[0].matcher.path.as_ref().unwrap().as_str(),
            "^/health$"
        );
        assert_parse_ruleset_err(
            &rule("!!null ^/health$"),
            "cannot deserialize null into string",
        );

        // A local tag or `!!binary` without a value, or with `~`, `null`, `Null` or `NULL`, is
        // refused. It used to be an empty regex, or that text.
        for path in [
            "!important",
            "!foo ~",
            "!foo null",
            "!foo Null",
            "!!binary",
            "!!binary ~",
            "!!binary NULL",
        ] {
            assert_parse_ruleset_err(&rule(path), "cannot deserialize null into string");
        }
        // With a null spelling, also as a header name or in `methods`
        for yaml in [
            "requests:\n- match:\n    headers: [{name: !foo ~, regex: a}]\n  action: pass\n",
            "requests:\n- match:\n    methods: [GET, !foo Null]\n  action: pass\n",
        ] {
            assert_parse_ruleset_err(yaml, "cannot deserialize null into string");
        }
        // So is a tag without a value on a list or a matcher, apart from `!!binary` on a list and
        // `!!null` on an optional one. It used to be an empty list, e.g. `headers` without a
        // condition, or a matcher that matched everything.
        for (yaml, expected) in [
            (
                "requests:\n- match:\n    headers: !important\n  action: pass\n",
                "expected sequence start",
            ),
            (
                "requests:\n- match:\n    methods: !!str\n  action: block\n",
                "expected sequence start",
            ),
            (
                "requests:\n- match: !important\n  action: pass\n",
                "expected mapping start",
            ),
            (
                "responses:\n- match_req: !!binary\n  match_resp: {}\n  action: pass\n",
                "expected mapping start",
            ),
        ] {
            assert_parse_ruleset_err(yaml, expected);
        }

        // `!!binary` and other tags are ignored on text, as before
        for tag in ["!!binary", "!!str", "!!set", "!!foo", "!foo"] {
            for value in ["Xi9oZWFsdGgk", "^/health$"] {
                let rules = parse_ruleset(rule(&format!("{tag} {value}")).as_bytes())
                    .unwrap()
                    .requests
                    .unwrap();
                assert_eq!(
                    rules[0].matcher.path.as_ref().unwrap().as_str(),
                    value,
                    "{tag}"
                );
            }
        }
        // But on a list, `!!binary` with a quoted or block value that is empty or only spaces,
        // tabs, line feeds, carriage returns or form feeds is an empty list, which serde_yaml_ng
        // refused. Without a value it was an empty list there already, apart from right before
        // the `}` that ends a flow mapping, which serde_yaml_ng refused too.
        for yaml in [
            "requests:\n- match:\n    headers: !!binary ''\n    methods: !!binary \"\"\n  action: block\n",
            "requests:\n- match:\n    headers: !!binary ' '\n    methods: !!binary |\n  action: block\n",
            "requests:\n- match:\n    headers: !!binary\n    methods: !!binary\n  action: block\n",
            "requests:\n- match: {headers: !!binary, methods: !!binary}\n  action: block\n",
        ] {
            let rules = parse_ruleset(yaml.as_bytes()).unwrap().requests.unwrap();
            assert_eq!(rules[0].matcher.headers, Some(vec![]), "{yaml}");
            assert_eq!(rules[0].matcher.methods, Some(vec![]), "{yaml}");
        }
        let ruleset =
            parse_ruleset(b"requests: !!binary ''\nresponses: !!binary \"\\t\\f\\r\\n \"\n")
                .unwrap();
        assert!(ruleset.requests.unwrap().is_empty());
        assert!(ruleset.responses.unwrap().is_empty());
        // Other whitespace, e.g. a vertical tab, isn't removed, so the value isn't valid base64
        assert_parse_ruleset_err("requests: !!binary \"\\v\"\n", "invalid !!binary base64");
        // Other tags that load without a value do so right before `}` too, which serde_yaml_ng
        // refused: `!` or `!!str` on a regex, and `!!null` on an optional field
        let flow = |m: &str| format!("requests:\n- match: {{path: ^/a, {m}}}\n  action: pass\n");
        for m in ["host: !!str", "host: !"] {
            let rules = parse_ruleset(flow(m).as_bytes()).unwrap().requests.unwrap();
            assert_eq!(rules[0].matcher.host.as_ref().unwrap().as_str(), "", "{m}");
        }
        let rules = parse_ruleset(flow("query: !!null").as_bytes())
            .unwrap()
            .requests
            .unwrap();
        assert!(rules[0].matcher.query.is_none());
        assert!(rules[0].matcher.path.is_some());

        // A tag can have `#`, which serde_yaml_ng refused. It's read like other unknown tags, and
        // `!include#frag` like `!include`, so here the tag is ignored. But a `!` after the `!`,
        // `!!` or `!name!` that a tag starts with is refused. serde_yaml_ng read such a tag like
        // other unknown tags.
        for path in ["!include#frag ^/health$", "!foo#bar ^/health$"] {
            let rules = parse_ruleset(rule(path).as_bytes())
                .unwrap()
                .requests
                .unwrap();
            assert_eq!(
                rules[0].matcher.path.as_ref().unwrap().as_str(),
                "^/health$",
                "{path}"
            );
        }
        // On a sequence, `!include#frag` is refused, like `!include`
        assert_parse_ruleset_err(
            "requests:\n- match:\n    methods: !include#frag [GET]\n  action: block\n",
            "!include currently only supports the scalar form",
        );
        for path in ["!!str! ^/health$", "!a.b!c ^/health$"] {
            assert_parse_ruleset_err(
                &rule(path),
                "did not find expected whitespace or line break",
            );
        }

        // A tag on the wrong kind of node is refused anywhere, also in fields that are ignored: a
        // tag for scalars on a sequence (`[...]` or `- ` items) or a mapping, `!!seq` on a mapping
        // and `!!map` on a sequence. The tag used to be ignored.
        for (yaml, tag) in [
            (
                "requests:\n- match:\n    methods: !!str [GET]\n  action: block\n",
                "!!str",
            ),
            (
                "requests:\n- match: !!null {path: ^/a}\n  action: block\n",
                "!!null",
            ),
            (
                "requests:\n- match: !!seq {path: ^/a}\n  action: block\n",
                "!!seq",
            ),
            (
                "requests:\n- match:\n    methods: !!map [GET]\n  action: block\n",
                "!!map",
            ),
            (
                "requests:\n- match: {}\n  action: block\n  note: !!int [1]\n",
                "!!int",
            ),
            (
                "requests: !!binary\n- match: {}\n  action: block\n",
                "!!binary",
            ),
            (
                "requests:\n- match:\n    methods: !time [GET]\n  action: block\n",
                "!time",
            ),
        ] {
            assert_parse_ruleset_err(yaml, &format!("unsupported tag `{tag}`"));
        }

        // `!!int`, `!!float`, `!!bool`, `!!timestamp`, `!!seq` and `!!map` are refused for text,
        // and so are serde-saphyr's `!!time`, `!!degrees` and `!!radians`, and the local tags
        // `!time`, `!degrees` and `!radians`, which it reads as those. They used to be ignored.
        for tag in [
            "!!int",
            "!!float",
            "!!bool",
            "!!timestamp",
            "!!time",
            "!!degrees",
            "!!radians",
            "!time",
            "!degrees",
            "!radians",
        ] {
            assert_parse_ruleset_err(
                &rule(&format!("{tag} 200")),
                "cannot deserialize tagged scalar into string",
            );
        }
        for tag in ["!!seq", "!!map"] {
            assert_parse_ruleset_err(
                &rule(&format!("{tag} 200")),
                &format!("unsupported tag `{tag}`"),
            );
        }
        assert_parse_ruleset_err(
            "responses:\n- match_resp:\n    status: [!!int 200]\n  action: block\n",
            "cannot deserialize tagged scalar into string",
        );
        // In fields that are ignored, core tags have to fit the value, and `!!timestamp`,
        // `!!time`, `!!degrees`, `!!radians`, `!time`, `!degrees` and `!radians` are refused
        // whatever the value. They used to be ignored.
        let note = |v: &str| format!("requests:\n- match: {{}}\n  action: block\n  note: {v}\n");
        assert!(parse_ruleset(note("!!int 200").as_bytes()).is_ok());
        for (v, expected) in [
            ("!!int x", "invalid u128"),
            (
                "!!timestamp 2001-12-14",
                "cannot deserialize tagged scalar into string",
            ),
            ("!!time 1.5", "invalid floating point"),
            ("!!degrees 1.5", "invalid floating point"),
            ("!!radians 0.5", "invalid floating point"),
            ("!time 1.5", "invalid floating point"),
            ("!degrees 1.5", "invalid floating point"),
            ("!radians 0.5", "invalid floating point"),
        ] {
            assert_parse_ruleset_err(&note(v), expected);
        }
        // A tag without a value right before the `]` or `}` that ends a flow sequence or mapping
        // loads here, which serde_yaml_ng refused. In a list that is read, it's still refused.
        for v in ["[a, !foo]", "{a: !foo}"] {
            assert!(parse_ruleset(note(v).as_bytes()).is_ok(), "{v}");
        }
        assert_parse_ruleset_err(
            "requests:\n- match:\n    methods: [GET, !foo]\n  action: block\n",
            "cannot deserialize null into string",
        );
        // And tags other than `!!str` and `!` on the names of fields are refused. They used to
        // be ignored.
        let tagged =
            |tag: &str| format!("requests:\n- match:\n    {tag} path: ^/a\n  action: pass\n");
        for tag in ["!foo", "!!int", "!!null"] {
            assert_parse_ruleset_err(
                &tagged(tag),
                &format!("tag `{tag}` on a struct field name is not allowed"),
            );
        }
        for tag in ["!!str", "!"] {
            let rules = parse_ruleset(tagged(tag).as_bytes())
                .unwrap()
                .requests
                .unwrap();
            assert_eq!(
                rules[0].matcher.path.as_ref().unwrap().as_str(),
                "^/a",
                "{tag}"
            );
        }
    }

    #[test]
    fn test_parse_ruleset_errors() {
        // On a single line, with where the problem is, and without an excerpt of the ruleset
        for (yaml, expected) in [
            (
                concat!(
                    "requests:\n- match:\n    headers:\n",
                    "    - name: x-foo\n      regex:\n  action: block\n",
                ),
                "cannot deserialize null into string",
            ),
            (
                "requests:\n- match: {}\n  action: foo\n",
                "unsupported action format",
            ),
            // The regex error has several lines
            (
                "requests:\n- match:\n    path: ^/a(\n  action: block\n",
                "unclosed group",
            ),
            (
                "requests:\n- match:\n    path: ^/a # \u{2028}\n  action: block\n",
                "U+2028 isn't allowed",
            ),
        ] {
            let e = format!("{:#}", parse_ruleset(yaml.as_bytes()).unwrap_err());
            assert!(e.starts_with("unable to parse ruleset as YAML: "), "{e}");
            assert!(e.contains(expected), "{e}");
            assert!(e.contains(" at line "), "{e}");
            assert!(!e.contains('\n'), "{e}");
        }

        // At most 64 levels of nesting, which leaves 61 in a field of a rule
        let nested = |levels: usize| {
            format!(
                "requests:\n- match: {{}}\n  action: block\n  note: {}{}\n",
                "[".repeat(levels),
                "]".repeat(levels)
            )
        };
        assert!(parse_ruleset(nested(61).as_bytes()).is_ok());
        assert_parse_ruleset_err(&nested(62), "budget breached: Depth");
        // Far deeper nesting is refused early by the parser (serde_yaml_ng took quadratic time)
        assert_parse_ruleset_err(&nested(10_000), "recursion limit exceeded");
    }

    #[test]
    fn test_request_matcher_deserialize() {
        let rule = json!({
            "methods": ["GET", "OPTIONS"],
            "headers": [
                {
                    "name": "foo",
                    "regex": "^bar.*$"
                },
                {
                    "name": "dead",
                    "regex": "^beef.*$"
                }
            ],
            "host": "^lala",
            "path": "^/foo",
            "country_code": "^(CH|DE)$",
            "canister_ids": [CANISTER_B, CANISTER_A],
        })
        .to_string();

        let rule: RequestMatcher = serde_json::from_str(&rule).unwrap();
        assert_eq!(
            rule,
            RequestMatcher {
                methods: Some(vec![Method::GET, Method::OPTIONS]),
                headers: Some(vec![
                    HeaderMatcher {
                        name: hname!("foo"),
                        regex: regex!("^bar.*$"),
                    },
                    HeaderMatcher {
                        name: hname!("dead"),
                        regex: regex!("^beef.*$"),
                    }
                ]),
                host: Some(regex!("^lala")),
                path: Some(regex!("^/foo")),
                query: None,
                country_code: Some(regex!("^(CH|DE)$")),
                canister_ids: Some(BTreeSet::from([
                    principal!(CANISTER_A),
                    principal!(CANISTER_B)
                ])),
            }
        );
    }

    #[test]
    fn test_request_matcher_empty() {
        // A matcher with every field unset matches any request
        let rule = RequestMatcher {
            host: None,
            path: None,
            query: None,
            methods: None,
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        let req = Request::builder()
            .method(Method::TRACE)
            .uri("https://anything.example/whatever")
            .body("")
            .unwrap();
        assert!(rule.evaluate(&req));
    }

    #[test]
    fn test_request_matcher_host() {
        let rule = RequestMatcher {
            host: Some(regex!("^lala")),
            path: None,
            query: None,
            methods: None,
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        // HTTP/2+: host comes from the URI authority
        let req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://lala/foo")
            .body("")
            .unwrap();
        assert!(rule.evaluate(&req));

        let req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://other/foo")
            .body("")
            .unwrap();
        assert!(!rule.evaluate(&req));

        for http_ver in [
            Version::HTTP_09,
            Version::HTTP_10,
            Version::HTTP_11,
            Version::HTTP_2,
            Version::HTTP_3,
        ] {
            // Origin-form: host comes from the `Host` header
            let req = Request::builder()
                .version(http_ver)
                .header("host", "lala")
                .uri("/foo")
                .body("")
                .unwrap();
            assert!(rule.evaluate(&req));

            // The URI authority (absolute-form or `:authority`) takes precedence
            // over the `Host` header in routing. But a proxy forwards the `Host` header too,
            // so the blocking rules apply to it as well, while the exempting ones need both
            // to match.
            let req = Request::builder()
                .version(http_ver)
                .header("host", "lala")
                .uri("https://other/foo")
                .body("")
                .unwrap();
            assert!(rule.evaluate(&req), "{http_ver:?}");
            assert!(!rule.evaluate_strict(&req), "{http_ver:?}");

            let req = Request::builder()
                .version(http_ver)
                .header("host", "other")
                .uri("https://lala/foo")
                .body("")
                .unwrap();
            assert!(rule.evaluate(&req), "{http_ver:?}");
            assert!(!rule.evaluate_strict(&req), "{http_ver:?}");

            // `X-Forwarded-Host` takes precedence over both, like in routing
            let req = Request::builder()
                .version(http_ver)
                .header("host", "other")
                .header("x-forwarded-host", "lala")
                .uri("https://other/foo")
                .body("")
                .unwrap();
            assert!(rule.evaluate(&req));

            // No host at all -> resolves to an empty string, fails to match
            let req = Request::builder()
                .version(http_ver)
                .uri("/foo")
                .body("")
                .unwrap();
            assert!(!rule.evaluate(&req));
        }
    }

    #[test]
    fn test_request_matcher_host_canonicalized() {
        let rule = RequestMatcher {
            host: Some(regex!(r"^foo\.example\.com$")),
            path: None,
            query: None,
            methods: None,
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        let hosts = [
            "foo.example.com",
            "FOO.Example.COM",
            "foo.example.com.",
            "foo.example.com:443",
            "Foo.Example.Com.:8443",
        ];

        for host in hosts {
            for http_ver in [Version::HTTP_10, Version::HTTP_11] {
                let req = Request::builder()
                    .version(http_ver)
                    .header("host", host)
                    .uri("/foo")
                    .body("")
                    .unwrap();
                assert!(rule.evaluate(&req), "{http_ver:?} Host: {host}");

                let req = Request::builder()
                    .version(http_ver)
                    .uri(format!("http://{host}/foo"))
                    .body("")
                    .unwrap();
                assert!(rule.evaluate(&req), "{http_ver:?} absolute-form: {host}");
            }

            for http_ver in [Version::HTTP_2, Version::HTTP_3] {
                let req = Request::builder()
                    .version(http_ver)
                    .uri(format!("https://{host}/foo"))
                    .body("")
                    .unwrap();
                assert!(rule.evaluate(&req), "{http_ver:?} :authority: {host}");

                // No `:authority`, only the `Host` header
                let req = Request::builder()
                    .version(http_ver)
                    .header("host", host)
                    .uri("/foo")
                    .body("")
                    .unwrap();
                assert!(rule.evaluate(&req), "{http_ver:?} Host: {host}");
            }

            let req = Request::builder()
                .header("x-forwarded-host", host)
                .uri("/foo")
                .body("")
                .unwrap();
            assert!(rule.evaluate(&req), "X-Forwarded-Host: {host}");
        }

        // Other hosts still don't match
        for host in [
            "bar.example.com",
            "foo.example.com.evil",
            "xfoo.example.com",
        ] {
            let req = Request::builder()
                .header("host", host)
                .uri("/foo")
                .body("")
                .unwrap();
            assert!(!rule.evaluate(&req), "{host}");
        }
    }

    #[test]
    fn test_request_matcher_path() {
        let rule = RequestMatcher {
            host: None,
            path: Some(regex!("^/foo")),
            query: None,
            methods: None,
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        let req = Request::builder().uri("https://lala/foo").body("").unwrap();
        assert!(rule.evaluate(&req));

        let req = Request::builder()
            .uri("https://lala/foo/bar")
            .body("")
            .unwrap();
        assert!(rule.evaluate(&req));

        let req = Request::builder().uri("https://lala/bar").body("").unwrap();
        assert!(!rule.evaluate(&req));
    }

    #[test]
    fn test_request_matcher_path_ignores_query() {
        // End-anchored rule still matches when a query is appended
        let rule = RequestMatcher {
            host: None,
            path: Some(regex!("^/api/v2/canister/[^/]+/call$")),
            query: None,
            methods: None,
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        for uri in [
            "/api/v2/canister/aaaaa-aa/call",
            "/api/v2/canister/aaaaa-aa/call?",
            "/api/v2/canister/aaaaa-aa/call?foo=bar",
            "/api/v2/canister/aaaaa-aa/call?/call",
        ] {
            let req = Request::builder().uri(uri).body("").unwrap();
            assert!(rule.evaluate(&req), "{uri}");
        }

        // Text placed only in the query can't satisfy an exemption: the path with the query
        // is matched as before, but an exemption needs the path alone to match too
        let rule = RequestMatcher {
            host: None,
            path: Some(regex!(r"\.js$")),
            query: None,
            methods: None,
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        let req = Request::builder().uri("/static/app.js").body("").unwrap();
        assert!(rule.evaluate(&req));
        assert!(rule.evaluate_strict(&req));

        for uri in ["/admin?x=.js", "/admin?.js"] {
            let req = Request::builder().uri(uri).body("").unwrap();
            assert!(rule.evaluate(&req), "{uri}");
            assert!(!rule.evaluate_strict(&req), "{uri}");
        }
    }

    #[test]
    fn test_request_matcher_path_normalized() {
        let rule = RequestMatcher {
            host: None,
            path: Some(regex!("^/api/v2/canister/[^/]+/call$")),
            query: None,
            methods: None,
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        // Every spelling of the same path matches
        for uri in [
            "/api/v2/canister/aaaaa-aa/call",
            "/%61pi/v2/canister/aaaaa-aa/call",
            "/api/v2/%63%61%6E%69%73%74%65%72/aaaaa-aa/call",
            "/api/v2/canister/aaaaa-aa/c%61ll",
            "/api/v2/canister/aaaaa-aa/c%61ll?foo",
            "/api/v2/canister/%61%61%61%61%61%2D%61%61/call",
            "//api/v2/canister/aaaaa-aa/call",
            "/api//v2///canister/aaaaa-aa/call",
            "/api/./v2/canister/aaaaa-aa/call",
            "/api/v2/foo/../canister/aaaaa-aa/call",
            "/api/v2/foo/%2E%2E/canister/aaaaa-aa/call",
            "/api/v2/foo/%2e./canister/aaaaa-aa/call",
            "/../api/v2/canister/aaaaa-aa/call",
            "/api/v2/canister/aaaaa-aa//../call",
        ] {
            let req = Request::builder().uri(uri).body("").unwrap();
            assert!(rule.evaluate(&req), "{uri}");
        }

        // Different paths don't
        for uri in [
            "/api/v2/canister/aaaaa-aa/call/",
            "/api/v2/canister/aaaaa-aa/call/..",
            "/api/v2/canister/aaaaa-aa/query",
            "/api/v3/canister/aaaaa-aa/call",
        ] {
            let req = Request::builder().uri(uri).body("").unwrap();
            assert!(!rule.evaluate(&req), "{uri}");
        }

        // Different for the router, but the same for a backend that decodes the separators:
        // matches for blocking, but not for exempting
        let req = Request::builder()
            .uri("/api/v2/canister/aaaaa-aa%2Fcall")
            .body("")
            .unwrap();
        assert!(rule.evaluate(&req));
        assert!(!rule.evaluate_strict(&req));
    }

    #[test]
    fn test_normalize_path() {
        for (input, expected) in [
            ("/", "/"),
            ("*", "*"),
            ("", ""),
            ("/foo", "/foo"),
            ("/foo/", "/foo/"),
            ("/foo/bar", "/foo/bar"),
            // Repeated slashes
            ("//", "/"),
            ("//foo", "/foo"),
            ("/foo//bar", "/foo/bar"),
            ("/foo/bar//", "/foo/bar/"),
            // Dot-segments
            ("/.", "/"),
            ("/..", "/"),
            ("/./foo", "/foo"),
            ("/../foo", "/foo"),
            ("/foo/.", "/foo/"),
            ("/foo/..", "/"),
            ("/foo/bar/..", "/foo/"),
            ("/foo/bar/../baz", "/foo/baz"),
            ("/foo/./bar/../../baz", "/baz"),
            ("/foo/..bar/.baz", "/foo/..bar/.baz"),
            // `..` removes an empty segment, like in RFC 3986
            ("/admin//../public", "/admin/public"),
            ("/foo/bar//..", "/foo/bar/"),
            ("/foo//./../bar", "/foo/bar"),
            ("/foo/..//bar", "/bar"),
            // Percent-encodings
            ("/%66%6f%6F", "/foo"),
            ("/%41%5A%61%7A%30%39%2D%2E%5F%7E", "/AZaz09-._~"),
            ("/foo%2fbar", "/foo%2Fbar"),
            ("/foo%2Fbar", "/foo%2Fbar"),
            ("/foo%20bar", "/foo%20bar"),
            ("/foo%252Fbar", "/foo%252Fbar"),
            ("/foo%e2%82%acbar", "/foo%E2%82%ACbar"),
            ("/%2e%2E/foo", "/foo"),
            ("/foo/%2e", "/foo/"),
            // Malformed percent-encodings are kept as-is
            ("/foo%", "/foo%"),
            ("/foo%2", "/foo%2"),
            ("/foo%zz", "/foo%zz"),
            ("/foo%%41", "/foo%A"),
        ] {
            assert_eq!(normalize_path(input), expected, "{input}");
        }
    }

    #[test]
    fn test_has_dot_segments() {
        for path in [
            "/.",
            "/..",
            "/./foo",
            "/foo/../bar",
            "/foo/..",
            "/foo/.",
            "/foo/%2e%2E/bar",
            "/foo/%2e./bar",
            "/foo/.%2E",
            // Encoded slashes
            "/foo/..%2Fbar",
            "/foo%2F..%2Fbar",
            "/foo%2f.",
            // Backslashes
            "/foo\\..\\bar",
            "/foo/%5C..%5Cbar",
            // Encoded twice
            "/public/%252e%252e/home",
            "/foo/%252E/bar",
            "/foo/.%252e",
            "/foo%252F..%252Fbar",
            "/foo/%25%32e/bar",
        ] {
            assert!(has_dot_segments(path), "{path}");
        }

        for path in [
            "/",
            "*",
            "/foo",
            "/foo/bar.js",
            "/foo/.well-known/bar",
            "/foo/..bar/baz..",
            "/foo/...",
            "/foo/%2E%2E%2E",
            "/foo%2Fbar",
            "/foo%",
            "/foo%2",
            "/foo/%2525/bar",
            "/foo/%252e%252e%252e",
        ] {
            assert!(!has_dot_segments(path), "{path}");
        }
    }

    #[test]
    fn test_ruleset_rejects_dot_segments() {
        // Dot-segments are rejected if any rule matches on the path
        for ruleset in [
            json!({ "requests": [{ "match": { "path": "^/admin" }, "action": "block" }] }),
            json!({
                "responses": [{
                    "match_req": { "path": "^/admin" },
                    "match_resp": { "status": ["500"] },
                    "action": "block"
                }]
            }),
        ] {
            let ruleset: Ruleset = serde_json::from_value(ruleset).unwrap();

            for uri in [
                "/admin/../public",
                "/public/../admin",
                "/admin/%2e%2e/public",
                "/public/..%2Fadmin",
                "/./admin",
                // The decoded path normalizes to `/admin`
                "/public/%252e%252e/admin",
            ] {
                let req = Request::builder().uri(uri).body("").unwrap();
                assert_eq!(
                    ruleset.evaluate_request(&req),
                    Decision::Block(StatusCode::BAD_REQUEST),
                    "{uri}"
                );
            }

            let req = Request::builder().uri("/public/x").body("").unwrap();
            assert_eq!(ruleset.evaluate_request(&req), Decision::Pass);
        }

        // Also when the rule doesn't match any of the spellings
        let ruleset: Ruleset = serde_json::from_value(
            json!({ "requests": [{ "match": { "path": "^/admin$" }, "action": "block" }] }),
        )
        .unwrap();

        let req = Request::builder()
            .uri("/public/%252e%252e/home")
            .body("")
            .unwrap();
        assert_eq!(
            ruleset.evaluate_request(&req),
            Decision::Block(StatusCode::BAD_REQUEST)
        );

        // Without path rules they're evaluated as usual
        let ruleset: Ruleset = serde_json::from_value(
            json!({ "requests": [{ "match": { "methods": ["POST"] }, "action": "block" }] }),
        )
        .unwrap();

        let req = Request::builder().uri("/admin/../public").body("").unwrap();
        assert_eq!(ruleset.evaluate_request(&req), Decision::Pass);
    }

    /// Builds the URI like hyper does it from an HTTP/2 `:path`: with the `:scheme` and the
    /// `:authority`, or alone if there's no `:authority`
    fn h2_uri(path: &str, authority: Option<&str>) -> http::Uri {
        let mut parts = http::uri::Parts::default();
        if let Some(v) = authority {
            parts.scheme = Some(http::uri::Scheme::HTTPS);
            parts.authority = Some(v.parse().unwrap());
        }
        parts.path_and_query = Some(path.parse().unwrap());
        http::Uri::from_parts(parts).unwrap()
    }

    fn request_with_target(version: Version, method: Method, uri: http::Uri) -> Request<()> {
        Request::builder()
            .version(version)
            .method(method)
            .uri(uri)
            .header(HOST, "public.example.com")
            .body(())
            .unwrap()
    }

    /// The request targets other than absolute paths that hyper serves
    fn non_origin_form_targets() -> Vec<(Version, Method, http::Uri)> {
        vec![
            (Version::HTTP_11, Method::GET, http::Uri::from_static("*")),
            (Version::HTTP_11, Method::POST, http::Uri::from_static("*")),
            // Authority-form
            (
                Version::HTTP_11,
                Method::GET,
                http::Uri::from_static("admin.example.com:443"),
            ),
            (
                Version::HTTP_11,
                Method::GET,
                http::Uri::from_static("admin"),
            ),
            (
                Version::HTTP_2,
                Method::GET,
                h2_uri("*", Some("public.example.com")),
            ),
            (Version::HTTP_2, Method::POST, h2_uri("*", None)),
            // Empty path, also with an extended `CONNECT` (it has a `:path`)
            (Version::HTTP_2, Method::GET, h2_uri("#admin", None)),
            (Version::HTTP_2, Method::CONNECT, h2_uri("#admin", None)),
            // Only a query, that `http` reports with the path `/`
            (
                Version::HTTP_2,
                Method::GET,
                h2_uri("?admin", Some("public.example.com")),
            ),
            (Version::HTTP_11, Method::GET, h2_uri("?admin", None)),
        ]
    }

    #[test]
    fn test_ruleset_rejects_non_origin_form() {
        // Targets other than absolute paths are rejected if any rule matches on the path
        // or the host
        for ruleset in [
            json!({ "requests": [{ "match": { "path": "^/admin" }, "action": "block" }] }),
            json!({ "requests": [{ "match": { "path": "^/$" }, "action": "block" }] }),
            json!({
                "requests": [{ "match": { "host": "^admin\\.example\\.com$" }, "action": "block" }]
            }),
            json!({
                "responses": [{
                    "match_req": { "path": "^/admin" },
                    "match_resp": { "status": ["500"] },
                    "action": "block"
                }]
            }),
        ] {
            let ruleset: Ruleset = serde_json::from_value(ruleset).unwrap();

            for (version, method, uri) in non_origin_form_targets() {
                let req = request_with_target(version, method.clone(), uri.clone());
                assert_eq!(
                    ruleset.evaluate_request(&req),
                    Decision::Block(StatusCode::BAD_REQUEST),
                    "{version:?} {method} {uri}"
                );
            }

            for (version, method, uri) in [
                (
                    Version::HTTP_11,
                    Method::GET,
                    http::Uri::from_static("/public"),
                ),
                (
                    Version::HTTP_2,
                    Method::GET,
                    h2_uri("/public", Some("public.example.com")),
                ),
                // The asterisk-form is for `OPTIONS`
                (
                    Version::HTTP_11,
                    Method::OPTIONS,
                    http::Uri::from_static("*"),
                ),
                (
                    Version::HTTP_2,
                    Method::OPTIONS,
                    h2_uri("*", Some("public.example.com")),
                ),
                // The authority-form is for `CONNECT`
                (
                    Version::HTTP_11,
                    Method::CONNECT,
                    http::Uri::from_static("public.example.com:443"),
                ),
                (
                    Version::HTTP_2,
                    Method::CONNECT,
                    http::Uri::from_static("public.example.com:443"),
                ),
            ] {
                let req = request_with_target(version, method.clone(), uri.clone());
                assert_eq!(
                    ruleset.evaluate_request(&req),
                    Decision::Pass,
                    "{version:?} {method} {uri}"
                );
            }
        }

        // `CONNECT` is matched on the host it names
        let ruleset: Ruleset = serde_json::from_value(json!({
            "requests": [{ "match": { "host": "^admin\\.example\\.com$" }, "action": "block" }]
        }))
        .unwrap();
        for version in [Version::HTTP_11, Version::HTTP_2] {
            let req = request_with_target(
                version,
                Method::CONNECT,
                http::Uri::from_static("admin.example.com:443"),
            );
            assert_eq!(
                ruleset.evaluate_request(&req),
                Decision::Block(StatusCode::FORBIDDEN),
                "{version:?}"
            );
        }

        // Without path or host rules they're evaluated as usual
        let ruleset: Ruleset = serde_json::from_value(
            json!({ "requests": [{ "match": { "methods": ["PUT"] }, "action": "block" }] }),
        )
        .unwrap();
        for (version, method, uri) in non_origin_form_targets() {
            let req = request_with_target(version, method.clone(), uri.clone());
            assert_eq!(
                ruleset.evaluate_request(&req),
                Decision::Pass,
                "{version:?} {method} {uri}"
            );
        }
    }

    #[tokio::test]
    async fn test_waf_non_origin_form_with_router() {
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(
                parse_ruleset(b"requests:\n- match:\n    path: ^/admin(/|$)\n  action: block\n")
                    .unwrap(),
            )),
            None,
            Duration::ZERO,
            false,
        );

        let hits = Arc::new(AtomicUsize::new(0));
        let hits2 = hits.clone();
        let mut router = Router::new()
            .fallback(move || {
                hits2.fetch_add(1, Ordering::SeqCst);
                async { "handler" }
            })
            .layer(layer);

        let mut cases = vec![
            (
                Version::HTTP_11,
                Method::GET,
                http::Uri::from_static("/public"),
                StatusCode::OK,
            ),
            (
                Version::HTTP_2,
                Method::GET,
                h2_uri("/public", Some("public.example.com")),
                StatusCode::OK,
            ),
            (
                Version::HTTP_2,
                Method::GET,
                h2_uri("/admin", Some("public.example.com")),
                StatusCode::FORBIDDEN,
            ),
        ];
        for (version, method, uri) in non_origin_form_targets() {
            cases.push((version, method, uri, StatusCode::BAD_REQUEST));
        }

        for (version, method, uri, status) in cases {
            let (parts, ()) =
                request_with_target(version, method.clone(), uri.clone()).into_parts();
            let req = Request::from_parts(parts, Body::empty());
            let resp = router.call(req).await.unwrap();
            assert_eq!(resp.status(), status, "{version:?} {method} {uri}");
        }

        // Only `/public` got through
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_waf_path_rules_with_router() {
        use axum::routing::get;

        // The router gets the original path, so the WAF must not let through the paths that
        // it resolves to something else than the router does
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(
                parse_ruleset(b"requests:\n- match:\n    path: ^/admin(/|$)\n  action: block\n")
                    .unwrap(),
            )),
            None,
            Duration::ZERO,
            false,
        );

        let mut router = Router::new()
            .route("/admin/{*rest}", get(|| async { "admin" }))
            .route("/public/{*rest}", get(|| async { "public" }))
            .layer(layer);

        for (uri, status) in [
            ("/public/x", StatusCode::OK),
            ("/admin/x", StatusCode::FORBIDDEN),
            ("//admin/x", StatusCode::FORBIDDEN),
            ("/%61dmin/x", StatusCode::FORBIDDEN),
            ("/admin/x?/public", StatusCode::FORBIDDEN),
            // Would be routed to the admin handler, while resolving to a public path
            ("/admin/../public/x", StatusCode::BAD_REQUEST),
            ("/admin/%2e%2e/public/x", StatusCode::BAD_REQUEST),
            ("/admin//../public/x", StatusCode::BAD_REQUEST),
            ("/public/..%2F..%2Fadmin/x", StatusCode::BAD_REQUEST),
        ] {
            let req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let resp = router.call(req).await.unwrap();
            assert_eq!(resp.status(), status, "{uri}");
        }
    }

    #[tokio::test]
    async fn test_waf_exemptions_with_router() {
        use axum::routing::get;

        // Exempted paths have to match as received too: the router routes `/admin//health`
        // to the protected handler, not to the exempted one
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(
                parse_ruleset(
                    b"requests:
- match:
    path: ^/admin/health$
  action: pass
- match:
    path: ^/admin/status$
  action: limit:global:2/1h
- match:
    path: ^/admin(/|$)
  action: block
",
                )
                .unwrap(),
            )),
            None,
            Duration::ZERO,
            false,
        );

        let mut router = Router::new()
            .route("/admin/health", get(|| async { "health" }))
            .route("/admin/status", get(|| async { "status" }))
            .route("/admin/{*rest}", get(|| async { "admin" }))
            .layer(layer);

        for (uri, status) in [
            ("/admin/health", StatusCode::OK),
            ("/admin/x", StatusCode::FORBIDDEN),
            ("/admin//health", StatusCode::FORBIDDEN),
            ("//admin/health", StatusCode::FORBIDDEN),
            ("/admin/%68ealth", StatusCode::FORBIDDEN),
            // Allowed by the limit, so exempted
            ("/admin/status", StatusCode::OK),
            // Counted by the limit, but not exempted
            ("/admin//status", StatusCode::FORBIDDEN),
            // Limit is exceeded
            ("/admin/status", StatusCode::TOO_MANY_REQUESTS),
            ("/admin//status", StatusCode::TOO_MANY_REQUESTS),
        ] {
            let req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let resp = router.call(req).await.unwrap();
            assert_eq!(resp.status(), status, "{uri}");
        }
    }

    #[test]
    fn test_response_exemptions_strict() {
        let ruleset = parse_ruleset(
            b"responses:
- match_req:
    path: ^/admin/health$
  match_resp: {}
  action: pass
- match_req:
    path: ^/admin(/|$)
  match_resp: {}
  action: block
",
        )
        .unwrap();

        let resp = Response::new(());
        for (uri, decision) in [
            ("/admin/health", Decision::Pass),
            ("/admin//health", Decision::Block(StatusCode::FORBIDDEN)),
            ("/admin/%68ealth", Decision::Block(StatusCode::FORBIDDEN)),
            ("/admin/x", Decision::Block(StatusCode::FORBIDDEN)),
        ] {
            let req = Request::builder().uri(uri).body(()).unwrap();
            assert_eq!(ruleset.evaluate_response(&req, &resp), decision, "{uri}");
        }
    }

    #[test]
    fn test_legacy_spellings() {
        // (rule, URI, headers, HTTP version, whether it applies)
        let cases = [
            // Blocking rules apply where they did before: the path with the query, the Host header
            (
                "path: ^/login\\?admin=1$",
                "/login?admin=1",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "path: ^/login\\?admin=1$",
                "/login",
                vec![],
                Version::HTTP_11,
                false,
            ),
            (
                "path: ^/admin[/?]",
                "/admin?x=1",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "path: ^/admin(?:\\?debug)?/secret$",
                "/admin?debug/secret",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "path: ^/%61dmin$",
                "/%61dmin",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^example\\.com:443$",
                "/",
                vec![("host", "example.com:443")],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^Example\\.com$",
                "/",
                vec![("host", "Example.com")],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^Example\\.com$",
                "/",
                vec![("host", "example.com")],
                Version::HTTP_11,
                false,
            ),
            // And in the canonical spellings too
            (
                "path: ^/admin$",
                "/admin?x=1",
                vec![],
                Version::HTTP_11,
                true,
            ),
            ("path: ^/admin$", "//admin", vec![], Version::HTTP_11, true),
            ("path: ^/admin$", "/%61dmin", vec![], Version::HTTP_11, true),
            (
                "path: ^/admin/.+$",
                "/admin//",
                vec![],
                Version::HTTP_11,
                true,
            ),
            // Only the path as received matches
            (
                "path: ^/admin/[^?]+$",
                "/admin//?x=1",
                vec![],
                Version::HTTP_11,
                true,
            ),
            // With a query matcher there's no path with the query, but the path as received
            (
                "path: ^/admin/.+$\n    query: .*",
                "/admin//?x=1",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^admin\\.example\\.com$",
                "/",
                vec![("host", "ADMIN.example.com.:443")],
                Version::HTTP_11,
                true,
            ),
            // Routed by X-Forwarded-Host, while a backend could use the Host header
            (
                "host: ^admin\\.example\\.com$",
                "/",
                vec![
                    ("host", "public.example.com"),
                    ("x-forwarded-host", "admin.example.com"),
                ],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^admin\\.example\\.com$",
                "/",
                vec![
                    ("host", "admin.example.com"),
                    ("x-forwarded-host", "public.example.com"),
                ],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^admin\\.example\\.com$",
                "https://Admin.example.com/",
                vec![],
                Version::HTTP_2,
                true,
            ),
            (
                "host: ^admin\\.example\\.com$",
                "/",
                vec![("host", "public.example.com")],
                Version::HTTP_11,
                false,
            ),
            // Other hosts the request names, canonicalized: a proxy forwards them as received
            (
                "host: ^admin\\.example\\.com$",
                "/",
                vec![
                    ("host", "ADMIN.example.com:443"),
                    ("x-forwarded-host", "public.example.com"),
                ],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^admin\\.example\\.com$",
                "http://admin.example.com/",
                vec![("x-forwarded-host", "public.example.com")],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^admin\\.example\\.com$",
                "/",
                vec![("x-forwarded-host", "public.example.com, Admin.example.com")],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^admin\\.example\\.com$",
                "/",
                vec![
                    ("x-forwarded-host", "public.example.com"),
                    ("x-forwarded-host", "admin.example.com"),
                ],
                Version::HTTP_11,
                true,
            ),
            // Encoded separators, which a backend could decode
            (
                "path: ^/admin(/|$)",
                "/admin%2Fsecret",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "path: ^/admin/secret$",
                "/admin%2F%2Fsecret",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "path: ^/admin(/|$)",
                "/public%2Fadmin",
                vec![],
                Version::HTTP_11,
                false,
            ),
            // Each named host as received
            (
                "host: ^Admin\\.example\\.com$",
                "/",
                vec![
                    ("host", "public.example.com"),
                    ("x-forwarded-host", "Admin.example.com"),
                ],
                Version::HTTP_11,
                true,
            ),
            // Port-qualified: each named host as received, and canonical with the port
            (
                "host: ^admin\\.example\\.com:443$",
                "/",
                vec![
                    ("host", "public.example.com:443"),
                    ("x-forwarded-host", "admin.example.com:443"),
                ],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^admin\\.example\\.com:443$",
                "/",
                vec![("host", "ADMIN.EXAMPLE.COM.:443")],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^\\[::1\\]:443$",
                "/",
                vec![("host", "[::1]:443")],
                Version::HTTP_11,
                true,
            ),
            // The query paired with the normalized and decoded paths too
            (
                "path: ^/login\\?admin=1$",
                "/%6cogin?admin=1",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "path: ^/login\\?admin=1$",
                "/%6Cogin%3Fadmin=1",
                vec![],
                Version::HTTP_11,
                true,
            ),
            // The decoded path as is, not only normalized
            (
                "path: ^/admin/.+$",
                "/admin%2F%2F",
                vec![],
                Version::HTTP_11,
                true,
            ),
        ];

        for (matcher, uri, headers, version, applies) in &cases {
            let mut req = Request::builder().uri(*uri).version(*version);
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            let req = req.body(()).unwrap();

            let yaml = format!("requests:\n- match:\n    {matcher}\n  action: block\n");
            let ruleset = parse_ruleset(yaml.as_bytes()).unwrap();
            assert_eq!(
                ruleset.evaluate_request(&req),
                if *applies {
                    Decision::Block(StatusCode::FORBIDDEN)
                } else {
                    Decision::Pass
                },
                "{matcher} {uri} {headers:?}"
            );
        }

        // Exempting rules apply only where they did before, and in the canonical spellings
        let cases = [
            ("path: ^/health$", "/health", vec![], Version::HTTP_11, true),
            (
                "path: ^/health$",
                "/health?x",
                vec![],
                Version::HTTP_11,
                false,
            ),
            (
                "path: ^/health$",
                "//health",
                vec![],
                Version::HTTP_11,
                false,
            ),
            (
                "path: ^/health$",
                "/%68ealth",
                vec![],
                Version::HTTP_11,
                false,
            ),
            // Opting into matching the path alone
            (
                "path: ^/health$\n    query: .*",
                "/health?x",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "path: ^/health$\n    query: ^$",
                "/health?x",
                vec![],
                Version::HTTP_11,
                false,
            ),
            (
                "path: ^/health$\n    query: .*",
                "//health?x",
                vec![],
                Version::HTTP_11,
                false,
            ),
            (
                "path: ^/admin(?:\\?safe=1)?$",
                "/admin",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "path: ^/admin(?:\\?safe=1)?$",
                "/admin?safe=1",
                vec![],
                Version::HTTP_11,
                true,
            ),
            (
                "path: ^/admin(?:\\?safe=1)?$",
                "/admin?unsafe=1",
                vec![],
                Version::HTTP_11,
                false,
            ),
            (
                "path: \\.js$",
                "/admin?x=.js",
                vec![],
                Version::HTTP_11,
                false,
            ),
            (
                "host: ^public\\.example\\.com$",
                "/",
                vec![("host", "public.example.com")],
                Version::HTTP_11,
                true,
            ),
            (
                "host: ^public\\.example\\.com$",
                "/",
                vec![("host", "public.example.com:443")],
                Version::HTTP_11,
                false,
            ),
            (
                "host: ^public\\.example\\.com$",
                "/",
                vec![("host", "PUBLIC.example.com")],
                Version::HTTP_11,
                false,
            ),
            (
                "host: ^public\\.example\\.com$",
                "https://public.example.com/",
                vec![],
                Version::HTTP_2,
                true,
            ),
            (
                "host: ^public\\.example\\.com$",
                "/",
                vec![
                    ("host", "admin.example.com"),
                    ("x-forwarded-host", "public.example.com"),
                ],
                Version::HTTP_11,
                false,
            ),
            (
                "host: ^public\\.example\\.com$",
                "/",
                vec![
                    ("host", "public.example.com"),
                    ("x-forwarded-host", "admin.example.com"),
                ],
                Version::HTTP_11,
                false,
            ),
            // Every host the request names has to match
            (
                "host: ^public\\.example\\.com$",
                "/",
                vec![
                    ("host", "public.example.com"),
                    ("x-forwarded-host", "public.example.com"),
                    ("x-forwarded-host", "admin.example.com"),
                ],
                Version::HTTP_11,
                false,
            ),
            // Decoded too
            (
                "path: ^/public/[^/]+$",
                "/public/a%2Fb",
                vec![],
                Version::HTTP_11,
                false,
            ),
            (
                "path: ^/public/",
                "/public/a%2Fb",
                vec![],
                Version::HTTP_11,
                true,
            ),
            // The port doesn't change which host it is
            (
                "host: ^public\\.example\\.com$",
                "https://public.example.com:8443/",
                vec![],
                Version::HTTP_2,
                true,
            ),
            // The query paired with the decoded path has to match too
            (
                "path: ^/a(?:\\?b=1)?$",
                "/%61?b=1",
                vec![],
                Version::HTTP_11,
                false,
            ),
        ];

        for (matcher, uri, headers, version, applies) in &cases {
            let mut req = Request::builder().uri(*uri).version(*version);
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            let req = req.body(()).unwrap();

            // An exemption followed by a catch-all block
            let yaml = format!(
                "requests:\n- match:\n    {matcher}\n  action: pass\n- match: {{}}\n  action: block\n"
            );
            let ruleset = parse_ruleset(yaml.as_bytes()).unwrap();
            assert_eq!(
                ruleset.evaluate_request(&req),
                if *applies {
                    Decision::Pass
                } else {
                    Decision::Block(StatusCode::FORBIDDEN)
                },
                "{matcher} {uri} {headers:?}"
            );
        }
    }

    #[test]
    fn test_forwarded_host_undecodable_element() {
        let rule = RequestMatcher {
            host: Some(regex!(r"^admin\.example\.com$")),
            path: None,
            query: None,
            methods: None,
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        // The router can't decode the value and uses the Host header,
        // while a backend could pick the first element
        let req = Request::builder()
            .uri("/")
            .header("host", "public.example.com")
            .header(
                "x-forwarded-host",
                HeaderValue::from_bytes(b"admin.example.com, \xff").unwrap(),
            )
            .body(())
            .unwrap();
        assert!(rule.evaluate(&req));
        assert!(!rule.evaluate_strict(&req));
    }

    #[test]
    fn test_header_lossy_exemptions() {
        // Undecodable values match lossily for blocking, but don't get exempted
        let ruleset = parse_ruleset(
            b"requests:
- match:
    headers:
    - name: x-trusted
      regex: .+
  action: pass
- match:
    headers:
    - name: x-evil
      regex: ^evil
  action: block:451
- match: {}
  action: block
",
        )
        .unwrap();

        for (name, value, decision) in [
            ("x-trusted", &b"yes"[..], Decision::Pass),
            ("x-trusted", b"\xff", Decision::Block(StatusCode::FORBIDDEN)),
            (
                "x-trusted",
                b"yes\xff",
                Decision::Block(StatusCode::FORBIDDEN),
            ),
            (
                "x-evil",
                b"evil\xff",
                Decision::Block(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS),
            ),
        ] {
            let req = Request::builder()
                .uri("/")
                .header(name, HeaderValue::from_bytes(value).unwrap())
                .body(())
                .unwrap();
            assert_eq!(
                ruleset.evaluate_request(&req),
                decision,
                "{name}: {value:?}"
            );
        }

        // Response exemptions too
        let ruleset = parse_ruleset(
            b"responses:
- match_resp:
    headers:
    - name: x-cache
      regex: .+
  action: pass
- match_resp: {}
  action: block
",
        )
        .unwrap();

        let req = Request::builder().uri("/").body(()).unwrap();
        for (value, decision) in [
            (&b"hit"[..], Decision::Pass),
            (b"\xff", Decision::Block(StatusCode::FORBIDDEN)),
        ] {
            let resp = Response::builder()
                .header("x-cache", HeaderValue::from_bytes(value).unwrap())
                .body(())
                .unwrap();
            assert_eq!(
                ruleset.evaluate_response(&req, &resp),
                decision,
                "{value:?}"
            );
        }
    }

    /// Header map with the values of the header in this order
    fn repeated_headers(name: &'static str, values: &[&[u8]]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for v in values {
            map.append(name, HeaderValue::from_bytes(v).unwrap());
        }
        map
    }

    fn request_with_headers(headers: HeaderMap) -> Request<()> {
        let mut req = Request::builder().uri("/").body(()).unwrap();
        *req.headers_mut() = headers;
        req
    }

    fn response_with_headers(headers: HeaderMap) -> Response<()> {
        let mut resp = Response::new(());
        *resp.headers_mut() = headers;
        resp
    }

    #[test]
    fn test_header_matcher_repeated() {
        let m = HeaderMatcher {
            name: hname!("foo"),
            regex: regex!("^bar"),
        };

        for (values, expected) in [
            (&[][..], Match::No),
            // A single value is matched as before
            (&[&b"bar"[..]][..], Match::Full),
            (&[b"nope"], Match::No),
            (&[b"bar\xff"], Match::Partial),
            // A repeated one fully only if every value matches fully
            (&[b"bar", b"barfuss"], Match::Full),
            (&[b"bar", b"nope"], Match::Partial),
            (&[b"nope", b"bar"], Match::Partial),
            (&[b"bar", b"bar\xff"], Match::Partial),
            (&[b"bar\xff", b"bar"], Match::Partial),
            (&[b"bar", b"\xff"], Match::Partial),
            (&[b"\xff", b"bar"], Match::Partial),
            (&[b"nope", b"bar", b"bar"], Match::Partial),
            (&[b"bar", b"bar", b"nope"], Match::Partial),
            (&[b"nope", b"nope"], Match::No),
            (&[b"nope", b"\xff"], Match::No),
        ] {
            let mut map = repeated_headers("foo", values);
            map.append(hname!("other"), hval!("bar"));
            assert_eq!(m.matches_headermap(&map), expected, "{values:?}");
            assert_eq!(
                m.evaluate_headermap(&map),
                expected != Match::No,
                "{values:?}"
            );
        }
    }

    #[test]
    fn test_header_repeated_exemptions() {
        // A repeated header exempts only if each of its values does: the router or a backend
        // could act on any of them
        for (values, exempted) in [
            (&[&b"yes"[..]][..], true),
            (&[b"yes", b"yes"], true),
            (&[b"yes", b"no"], false),
            (&[b"no", b"yes"], false),
            (&[b"yes", b"yes\xff"], false),
            (&[b"yes\xff", b"yes"], false),
            (&[b"no", b"yes", b"yes"], false),
            (&[b"no"], false),
            (&[], false),
        ] {
            let headers = repeated_headers("x-trusted", values);
            let req = request_with_headers(headers.clone());
            let expected = if exempted {
                Decision::Pass
            } else {
                Decision::Block(StatusCode::FORBIDDEN)
            };

            // An exemption followed by a catch-all block, and an allowed rate limit likewise
            for action in ["pass", "limit:global:1000/1h"] {
                let yaml = format!(
                    "requests:\n- match:\n    headers:\n    - name: x-trusted\n      regex: ^yes\n  action: {action}\n- match: {{}}\n  action: block\n"
                );
                let ruleset = parse_ruleset(yaml.as_bytes()).unwrap();
                assert_eq!(
                    ruleset.evaluate_request(&req),
                    expected,
                    "{action} {values:?}"
                );
            }

            // Response exemptions on the request headers
            let ruleset = parse_ruleset(
                b"responses:
- match_req:
    headers:
    - name: x-trusted
      regex: ^yes
  match_resp: {}
  action: pass
- match_resp: {}
  action: block
",
            )
            .unwrap();
            assert_eq!(
                ruleset.evaluate_response(&req, &Response::new(())),
                expected,
                "response, request headers {values:?}"
            );

            // ... and on the response headers
            let ruleset = parse_ruleset(
                b"responses:
- match_resp:
    headers:
    - name: x-trusted
      regex: ^yes
  action: pass
- match_resp: {}
  action: block
",
            )
            .unwrap();
            let req = Request::builder().uri("/").body(()).unwrap();
            assert_eq!(
                ruleset.evaluate_response(&req, &response_with_headers(headers)),
                expected,
                "response {values:?}"
            );
        }
    }

    #[test]
    fn test_header_repeated_restrictions() {
        // Blocking rules apply if any value of a repeated header matches
        let ruleset = parse_ruleset(
            b"requests:
- match:
    headers:
    - name: x-evil
      regex: ^evil
  action: block:451
responses:
- match_resp:
    headers:
    - name: x-evil
      regex: ^evil
  action: block:502
",
        )
        .unwrap();

        for (values, blocked) in [
            (&[&b"evil"[..]][..], true),
            (&[b"evil", b"ok"], true),
            (&[b"ok", b"evil"], true),
            (&[b"ok", b"evil\xff"], true),
            (&[b"evil\xff", b"ok"], true),
            (&[b"ok"], false),
            (&[b"ok", b"ok"], false),
            (&[], false),
        ] {
            let req = request_with_headers(repeated_headers("x-evil", values));
            assert_eq!(
                ruleset.evaluate_request(&req),
                if blocked {
                    Decision::Block(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS)
                } else {
                    Decision::Pass
                },
                "request {values:?}"
            );

            let resp = response_with_headers(repeated_headers("x-evil", values));
            assert_eq!(
                ruleset.evaluate_response(&req, &resp),
                if blocked {
                    Decision::Block(StatusCode::BAD_GATEWAY)
                } else {
                    Decision::Pass
                },
                "response {values:?}"
            );
        }

        // Rate limits count each request in which any value matches, but exempt only the ones
        // in which all of them do
        let ruleset = parse_ruleset(
            b"requests:
- match:
    headers:
    - name: x-client
      regex: ^a$
  action: limit:global:2/1h
- match: {}
  action: block
",
        )
        .unwrap();

        for (values, decision) in [
            (&[&b"a"[..]][..], Some(Decision::Pass)),
            // Charged, but not exempted from the later rules
            (&[b"a", b"b"], Some(Decision::Block(StatusCode::FORBIDDEN))),
            // So the limit is reached in either order
            (&[b"b", b"a"], None),
            (&[b"a"], None),
            // Not limited if no value matches
            (&[b"b", b"c"], Some(Decision::Block(StatusCode::FORBIDDEN))),
        ] {
            let req = request_with_headers(repeated_headers("x-client", values));
            let result = ruleset.evaluate_request(&req);
            match decision {
                Some(v) => assert_eq!(result, v, "{values:?}"),
                None => assert!(
                    matches!(result, Decision::Throttle(_)),
                    "{values:?}: {result:?}"
                ),
            }
        }
    }

    #[test]
    fn test_header_cookie_crumbs() {
        // HTTP/2 clients can send each cookie in its own header: they're matched joined with
        // `; ` like in a single header, and each on its own for the rules that block
        let cookies = |values: &[&str]| {
            let values = values.iter().map(|x| x.as_bytes()).collect::<Vec<_>>();
            request_with_headers(repeated_headers("cookie", &values))
        };

        let decide = |rules: &str, values: &[&str]| {
            parse_ruleset(rules.as_bytes())
                .unwrap()
                .evaluate_request(&cookies(values))
        };

        let exemption = |regex: &str| {
            format!(
                "requests:\n- match:\n    headers:\n    - name: cookie\n      regex: '{regex}'\n  action: pass\n- match: {{}}\n  action: block\n"
            )
        };

        const BLOCKED: Decision = Decision::Block(StatusCode::FORBIDDEN);
        for (regex, values, decision) in [
            (
                "(^|; )session=abc(;|$)",
                &["session=abc"][..],
                Decision::Pass,
            ),
            (
                "(^|; )session=abc(;|$)",
                &["a=1; session=abc"],
                Decision::Pass,
            ),
            (
                "(^|; )session=abc(;|$)",
                &["a=1", "session=abc"],
                Decision::Pass,
            ),
            (
                "(^|; )session=abc(;|$)",
                &["session=abc", "a=1"],
                Decision::Pass,
            ),
            ("(^|; )session=abc(;|$)", &["a=1", "b=2"], BLOCKED),
            // Like `session=abc; session=evil` in a single header
            ("^session=abc$", &["session=abc"], Decision::Pass),
            ("^session=abc$", &["session=abc", "session=evil"], BLOCKED),
            ("^session=abc$", &["session=evil", "session=abc"], BLOCKED),
        ] {
            assert_eq!(
                decide(&exemption(regex), values),
                decision,
                "{regex} {values:?}"
            );
        }

        let block = |regex: &str| {
            format!(
                "requests:\n- match:\n    headers:\n    - name: cookie\n      regex: '{regex}'\n  action: block\n"
            )
        };

        for (regex, values, decision) in [
            // Joined
            ("a=1; b=2", &["a=1; b=2"][..], BLOCKED),
            ("a=1; b=2", &["a=1", "b=2"], BLOCKED),
            ("a=1; b=2", &["b=2", "a=1"], Decision::Pass),
            // Each on its own
            ("^session=evil$", &["a=1", "session=evil"], BLOCKED),
            ("^session=evil$", &["session=evil", "a=1"], BLOCKED),
            ("^session=evil$", &["a=1; session=evil"], Decision::Pass),
        ] {
            assert_eq!(
                decide(&block(regex), values),
                decision,
                "{regex} {values:?}"
            );
        }

        // With a cookie that isn't visible ASCII, the joined value counts only for the rules
        // that block too, in either order
        let crumbs: [&[&[u8]]; 2] = [&[b"session=abc", b"x=\xff"], &[b"x=\xff", b"session=abc"]];
        for values in crumbs {
            let req = request_with_headers(repeated_headers("cookie", values));
            let decide = |rules: &str| {
                parse_ruleset(rules.as_bytes())
                    .unwrap()
                    .evaluate_request(&req)
            };

            for regex in [".+", "(^|; )session=abc(;|$)"] {
                assert_eq!(decide(&exemption(regex)), BLOCKED, "{regex} {values:?}");
                assert_eq!(decide(&block(regex)), BLOCKED, "{regex} {values:?}");
            }

            // Matched only by the joined value, decoded lossily
            let regex = "^(session=abc; x=.|x=.; session=abc)$";
            assert_eq!(decide(&block(regex)), BLOCKED, "{values:?}");
        }
    }

    #[test]
    fn test_too_many_named_hosts() {
        let hosts = |n: usize| (0..n).map(|i| format!("h{i}.example")).join(", ");
        let req = |n| {
            Request::builder()
                .uri("/")
                .header("host", "public.example")
                .header("x-forwarded-host", hosts(n))
                .body(())
                .unwrap()
        };

        // With host rules: rejected beyond the limit
        let ruleset =
            parse_ruleset(b"requests:\n- match:\n    host: ^admin\\.example$\n  action: block\n")
                .unwrap();
        assert_eq!(
            ruleset.evaluate_request(&req(MAX_NAMED_HOSTS - 1)),
            Decision::Pass
        );
        assert_eq!(
            ruleset.evaluate_request(&req(MAX_NAMED_HOSTS)),
            Decision::Block(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            ruleset.evaluate_request(&req(1000)),
            Decision::Block(StatusCode::BAD_REQUEST)
        );

        // Without: not matched, so passed
        let ruleset =
            parse_ruleset(b"requests:\n- match:\n    path: ^/admin$\n  action: block\n").unwrap();
        assert_eq!(ruleset.evaluate_request(&req(1000)), Decision::Pass);
    }

    #[test]
    fn test_spelling_budget() {
        // Every spelling of the query differs (see `max_queries`)
        let encoded = "a%3Db=%2561%26%3Dx+y&";
        // 42 KB, in 14 spellings
        let oversized = encoded.repeat(2000);
        // 10 KB in 4 spellings, with a 1.5 KB query in 14
        let (path, query) = (
            format!("/{}", "a%2561%2F/".repeat(1000)),
            "x=%2561+%26%3d&".repeat(100),
        );

        // (rule, path & query, whether it's rejected)
        for (matcher, uri, rejected) in [
            ("query: ^admin", format!("/?{oversized}"), true),
            ("path: ^/admin", format!("/?{oversized}"), true),
            (
                "path: ^/admin\n    query: ^admin",
                format!("/?{oversized}"),
                true,
            ),
            // Without rules on the path or the query
            ("host: ^admin", format!("/?{oversized}"), false),
            ("methods: [POST]", format!("/?{oversized}"), false),
            // Only the rules on the path without a query matcher match each path with the query
            ("path: ^/admin", format!("{path}?{query}"), true),
            ("query: ^admin", format!("{path}?{query}"), false),
            (
                "path: ^/admin\n    query: ^admin",
                format!("{path}?{query}"),
                false,
            ),
            // A long query without encodings, or a shorter one with all of them
            (
                "path: ^/admin",
                format!("/foo?{}", "k=v&".repeat(15000)),
                false,
            ),
            (
                "query: ^admin",
                format!("/foo?{}", "k=v&".repeat(15000)),
                false,
            ),
            (
                "path: ^/admin",
                format!("/%66oo?{}", encoded.repeat(300)),
                false,
            ),
        ] {
            let yaml = format!("requests:\n- match:\n    {matcher}\n  action: block\n");
            let ruleset = parse_ruleset(yaml.as_bytes()).unwrap();

            for version in [Version::HTTP_11, Version::HTTP_2] {
                let req = request_with_query(version, &uri);
                assert_eq!(
                    ruleset.evaluate_request(&req),
                    if rejected {
                        Decision::Block(StatusCode::URI_TOO_LONG)
                    } else {
                        Decision::Pass
                    },
                    "{matcher} {version:?} {}",
                    uri.len()
                );
            }
        }

        // 7 KiB however it's encoded, with rules on each of the spellings
        let ruleset = parse_ruleset(
            b"requests:
- match:
    path: ^/admin
  action: block
- match:
    query: ^admin
  action: block
- match:
    path: ^/admin
    query: ^admin
  action: block
",
        )
        .unwrap();
        let uri = format!("/%66oo?{}", encoded.repeat(341));
        assert_eq!(uri.len(), 7 * 1024);
        let req = request_with_query(Version::HTTP_11, &uri);
        assert_eq!(ruleset.evaluate_request(&req), Decision::Pass);

        // Each rule matches the spellings anew, so the ones beyond the query as received are
        // bounded across the rules too
        let rules = |n: usize, matcher: &str| {
            let mut yaml = String::from("requests:\n");
            for i in 0..n {
                yaml += &format!("- match:\n    {matcher}{i}\n  action: block\n");
            }
            parse_ruleset(yaml.as_bytes()).unwrap()
        };

        // (rules, path & query, whether it's rejected)
        for (ruleset, uri, rejected) in [
            // 6.7 KiB, in about 50 paths with the query
            (
                rules(1000, "path: ^/admin"),
                format!("//%2561%2f/?{}", encoded.repeat(320)),
                true,
            ),
            (
                rules(80, "path: ^/admin"),
                format!("//%2561%2f/?{}", encoded.repeat(320)),
                false,
            ),
            (
                rules(1000, "query: ^admin"),
                format!("//%2561%2f/?{}", encoded.repeat(320)),
                true,
            ),
            (
                rules(1000, "path: ^/admin\n    query: ^admin"),
                format!("//%2561%2f/?{}", encoded.repeat(320)),
                true,
            ),
            // A query with `%` and `+`, but no encoded separators
            (
                rules(1000, "path: ^/admin"),
                format!("/search?{}", "q=caf%C3%A9+au+lait&".repeat(100)),
                false,
            ),
            // Without encodings, the query is only matched as received
            (
                rules(1000, "path: ^/admin"),
                format!("/%61/?{}", "k=v&".repeat(15000)),
                false,
            ),
        ] {
            let req = request_with_query(Version::HTTP_11, &uri);
            assert_eq!(
                ruleset.evaluate_request(&req),
                if rejected {
                    Decision::Block(StatusCode::URI_TOO_LONG)
                } else {
                    Decision::Pass
                },
                "{} {}",
                uri.len(),
                ruleset.requests.as_ref().map_or(0, Vec::len)
            );
        }
    }

    #[test]
    fn test_max_spellings() {
        // The estimates of `Ruleset::exceeds_spelling_budget` are upper bounds
        for query in [
            "",
            "a=b",
            "a=%62",
            "a=b+c",
            "a=%62+c",
            "a%3Db=%2561%26%3Dx+y",
            "k=a%3Db&%2564ebug=1%3d2",
            "x=%FF%E2%82+%26",
            "%%%2+%2B+",
        ] {
            let req = Request::builder()
                .uri(format!("/?{query}"))
                .body(())
                .unwrap();
            let target = Target::new(&req);
            let v = &target.queries().required;
            assert!(v.len() <= max_queries(query), "{query}: {v:?}");
            assert!(v.iter().all(|x| x.len() <= query.len()), "{query}: {v:?}");
        }

        for path in [
            "/",
            "/a//b",
            "/a/./b/..",
            "/%61",
            "/a%2Fb/%2e%2E/c",
            "/%FF%E2%82",
            "/%2561",
        ] {
            let req = Request::builder().uri(path).body(()).unwrap();
            let target = Target::new(&req);
            let v = &target.paths().required;
            assert!(v.len() <= max_paths(path), "{path}: {v:?}");
            assert!(v.iter().all(|x| x.len() <= path.len()), "{path}: {v:?}");
        }
    }

    #[test]
    fn test_match_paths_with_query() {
        // Same as matching each path, and each with each query, like `Match::spellings` does it
        for uri in [
            "/admin",
            "/admin?",
            "/admin?x=1",
            "//admin?%61=1",
            "/%61dmin?a%3Db=%2561%26%3Dx+y",
            "/public?admin",
        ] {
            let req = Request::builder().uri(uri).body(()).unwrap();
            let target = Target::new(&req);

            let paths = &target.paths().required;
            let mut with_query = vec![];
            if req.uri().query().is_some() {
                for (path, query) in paths.iter().cartesian_product(&target.queries().required) {
                    with_query.push(format!("{path}?{query}"));
                }
            }
            let spellings = Spellings {
                required: paths
                    .iter()
                    .cloned()
                    .chain(with_query.iter().cloned().map(Cow::Owned))
                    .collect(),
                other: vec![],
            };

            // The rules share the paths with the query: each is built once, as needed
            for re in ["^/admin", "^/admin$", "admin", "=1", "^$", ".*", "a b", "x"] {
                let re = Regex::new(re).unwrap();
                assert_eq!(
                    target.match_paths_with_query(&re),
                    Match::spellings(&re, &spellings),
                    "{uri} {re}"
                );

                let built = target.paths_with_query.borrow();
                assert_eq!(*built, with_query[..built.len()], "{uri} {re}");
            }
        }
    }

    #[test]
    fn test_request_matcher_query() {
        let rule = RequestMatcher {
            host: None,
            path: Some(regex!("^/foo$")),
            query: Some(regex!("(^|&)debug=1(&|$)")),
            methods: None,
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        for uri in ["/foo?debug=1", "/foo?a=b&debug=1", "/foo?debug=1&a=b"] {
            let req = Request::builder().uri(uri).body("").unwrap();
            assert!(rule.evaluate(&req), "{uri}");
        }

        for uri in ["/foo", "/foo?", "/foo?debug=0", "/bar?debug=1"] {
            let req = Request::builder().uri(uri).body("").unwrap();
            assert!(!rule.evaluate(&req), "{uri}");
        }
    }

    /// Request with the given path & query, as HTTP/1.1 (origin-form) or HTTP/2
    fn request_with_query(version: Version, path_and_query: &str) -> Request<()> {
        let uri = if version == Version::HTTP_2 {
            format!("https://example.com{path_and_query}")
        } else {
            path_and_query.to_string()
        };

        Request::builder()
            .version(version)
            .uri(uri)
            .body(())
            .unwrap()
    }

    #[test]
    fn test_query_decoded() {
        // Every spelling that a backend could decode to `debug=1`
        let debug = [
            "debug=1",
            "a=b&debug=1&c=d",
            "%64ebug=1",
            "debug=%31",
            "%64%65%62%75%67%3D%31",
            "%64%65%62%75%67%3d%31",
            "debug%3D1",
            "debug%3d1",
            "a=b&de%62ug=1",
            // Encoded twice, like the path is matched
            "%2564ebug=1",
            "debug=%2531",
            "%2564%2565%2562%2575%2567=%2531",
        ];

        // A backend could decode to something else
        let other = [
            "debug=0",
            "debug=%30",
            "debug=10",
            "xdebug=1",
            "de%2Bbug=1",
            "%2564ebug=0",
        ];

        let rulesets = [
            "query: (^|&)debug=1(&|$)",
            // The legacy path with the query
            "path: ^/foo\\?(.*&)?debug=1(&|$)",
        ];

        for matcher in rulesets {
            let yaml = format!("requests:\n- match:\n    {matcher}\n  action: block\n");
            let ruleset = parse_ruleset(yaml.as_bytes()).unwrap();

            for version in [Version::HTTP_11, Version::HTTP_2] {
                for query in debug {
                    let req = request_with_query(version, &format!("/foo?{query}"));
                    assert_eq!(
                        ruleset.evaluate_request(&req),
                        Decision::Block(StatusCode::FORBIDDEN),
                        "{matcher} {version:?} {query}"
                    );
                }

                for query in other {
                    let req = request_with_query(version, &format!("/foo?{query}"));
                    assert_eq!(
                        ruleset.evaluate_request(&req),
                        Decision::Pass,
                        "{matcher} {version:?} {query}"
                    );
                }
            }
        }

        // `+` is a space for the form parsers, while `%2B` is a `+`
        for (matcher, query, applies) in [
            ("query: (^|&)q=foo bar(&|$)", "q=foo+bar", true),
            ("query: (^|&)q=foo bar(&|$)", "q=foo%20bar", true),
            ("query: (^|&)q=foo bar(&|$)", "q=foo+%62ar", true),
            ("query: (^|&)q=foo bar(&|$)", "q=foo%2Bbar", false),
            ("query: (^|&)q=foo\\+bar(&|$)", "q=foo+bar", true),
            ("query: (^|&)q=foo\\+bar(&|$)", "q=foo%2bbar", true),
            ("query: (^|&)q=foo\\+bar(&|$)", "q=foo%20bar", false),
            // With `+` as a space and encoded twice, like the path is matched
            ("query: (^|&)q=foo bar(&|$)", "q=foo+%2562ar", true),
            (
                "query: (^|&)q=foo bar(&|$)",
                "q=%2566oo+%2562%2561%2572",
                true,
            ),
            ("query: (^|&)q=foo bar(&|$)", "q=foo+%2562az", false),
            // The legacy path with the query
            ("path: ^/foo\\?q=foo bar$", "q=foo+bar", true),
            ("path: ^/foo\\?q=foo bar$", "q=foo+%2562ar", true),
            ("path: ^/foo\\?q=foo bar$", "q=%2566oo+%2562ar", true),
            ("path: ^/foo\\?q=foo bar$", "q=foo+%2562az", false),
            // Encoded separators are data for the form parsers, which split the query before
            // decoding the names & values: `id` is `x&y` and `debug` is `1/2` here
            (
                "query: '^id=[^&]*&debug=1/2$'",
                "id=x%26y&%64ebug=1%2F2",
                true,
            ),
            (
                "query: '^id=[^&]*&debug=1/2$'",
                "%69d=x%26y&debug=%31%2f2",
                true,
            ),
            (
                "query: '^id=[^&]*&debug=1/2$'",
                "id=x%26y&%2564ebug=1%2F2",
                true,
            ),
            (
                "query: '^id=[^&]*&debug=1/2$'",
                "id=x%26y%26%64ebug=1%2F2",
                false,
            ),
            ("query: '^k=[^=&]*&debug=1$'", "k=a%3Db&%64ebug=1", true),
            ("query: '^k=[^=&]*&debug=1$'", "k=a%3Db%26debug=1", false),
            ("query: '^q=[^&]*&debug=1 2$'", "q=a%26b&%64ebug=1+2", true),
            // The legacy path with the query
            (
                "path: '^/foo\\?id=[^&]*&debug=1/2$'",
                "id=x%26y&%64ebug=1%2F2",
                true,
            ),
            (
                "path: '^/foo\\?id=[^&]*&debug=1/2$'",
                "id=x%26y%26%64ebug=1%2F2",
                false,
            ),
            (
                "path: '^/foo\\?q=[^&]*&debug=1 2$'",
                "q=a%26b&%64ebug=1+2",
                true,
            ),
            // Mixed: the form parsers take an encoded `&` for data, and `=` in a value too
            (
                "query: '^id=[^&]*&debug=1=2$'",
                "id=x%26y&%64ebug=1%3D2",
                true,
            ),
            (
                "query: '^id=[^&]*&debug=1=2$'",
                "%69d=x%26y&%2564ebug=1%3d2",
                true,
            ),
            (
                "query: '^id=[^&]*&debug=1=2$'",
                "id=x%26y%26%64ebug=1%3D2",
                false,
            ),
            (
                "query: '^id=[^&]*&debug=1=2 3$'",
                "id=x%26y&%64ebug=1%3D2+3",
                true,
            ),
            // ... but an `=` in a name for a separator
            (
                "query: '^a%3Db=x=y&debug=1$'",
                "a%3Db=x%3Dy&%64ebug=1",
                true,
            ),
            // Only all but the encoded separators decoded, and normalized, has `k=a%3Db&debug=1`
            ("query: '^k=[^=&]*&debug=1$'", "k=a%3Db&%2564ebug=1", true),
            // The hex case doesn't matter for the rules with encoded characters
            ("query: ^q=a%2Fb$", "q=a%2fb", true),
            ("query: ^q=a%2Fb$", "q=%61%2fb", true),
            ("query: ^q=a%2Fb$", "q=a%2fc", false),
            // Also for the separators left encoded, while an encoded `%` in the data stays one:
            // the name is `a=b` & the value `%61` in both
            ("query: ^a%3Db=%61$", "a%3Db=%2561", true),
            ("query: ^a%3Db=%61$", "a%3db=%2561", true),
            ("query: ^a%3Db=%61$", "a%3db=%2562", false),
            ("query: '^k=a%3Db&x=%31$'", "k=a%3db&x=%2531", true),
            // The legacy path with the query
            ("path: ^/foo\\?a%3Db=%61$", "a%3db=%2561", true),
            (
                "path: '^/foo\\?id=[^&]*&debug=1=2$'",
                "id=x%26y&%64ebug=1%3D2",
                true,
            ),
            (
                "path: '^/foo\\?id=[^&]*&debug=1=2$'",
                "id=x%26y%26%64ebug=1%3D2",
                false,
            ),
            (
                "path: '^/foo\\?a%3Db=x=y&debug=1$'",
                "a%3Db=x%3Dy&%64ebug=1",
                true,
            ),
            ("path: ^/foo\\?q=a%2Fb$", "q=a%2fb", true),
        ] {
            let yaml = format!("requests:\n- match:\n    {matcher}\n  action: block\n");
            let ruleset = parse_ruleset(yaml.as_bytes()).unwrap();
            let req = request_with_query(Version::HTTP_11, &format!("/foo?{query}"));
            assert_eq!(
                ruleset.evaluate_request(&req),
                if applies {
                    Decision::Block(StatusCode::FORBIDDEN)
                } else {
                    Decision::Pass
                },
                "{matcher} {query}"
            );
        }

        // The decoded query is paired with each spelling of the path
        let ruleset =
            parse_ruleset(b"requests:\n- match:\n    path: ^/login\\?admin=1$\n  action: block\n")
                .unwrap();
        for uri in [
            "/login?%61dmin=1",
            "/login?admin%3D1",
            "/login?admin=%31",
            "/login?%2561dmin=1",
            "/%6Cogin?%61dmin=1",
            "//login?admin%3d1",
            "/log%69n?admin=%2531",
        ] {
            for version in [Version::HTTP_11, Version::HTTP_2] {
                let req = request_with_query(version, uri);
                assert_eq!(
                    ruleset.evaluate_request(&req),
                    Decision::Block(StatusCode::FORBIDDEN),
                    "{version:?} {uri}"
                );
            }
        }
    }

    #[test]
    fn test_query_decoded_rate_limit() {
        let ruleset = parse_ruleset(
            b"requests:
- match:
    query: (^|&)canisterId=aaaaa-aa(&|$)
  action: limit:global:3/1h
- match: {}
  action: block
",
        )
        .unwrap();

        for (uri, decision) in [
            ("/?canisterId=aaaaa-aa", Some(Decision::Pass)),
            // Charged, but not exempted from the later rules
            (
                "/?canisterId=%61aaaa-aa",
                Some(Decision::Block(StatusCode::FORBIDDEN)),
            ),
            (
                "/?canisterId%3Daaaaa-aa",
                Some(Decision::Block(StatusCode::FORBIDDEN)),
            ),
            // So the limit is reached in every spelling
            ("/?canisterId=aaaaa-aa", None),
            ("/?%63anisterId=aaaaa%2Daa", None),
            ("/?canisterId=%2561aaaa-aa", None),
        ] {
            let req = request_with_query(Version::HTTP_11, uri);
            let result = ruleset.evaluate_request(&req);
            match decision {
                Some(v) => assert_eq!(result, v, "{uri}"),
                None => assert!(matches!(result, Decision::Throttle(_)), "{uri}: {result:?}"),
            }
        }
    }

    #[test]
    fn test_query_decoded_exemptions() {
        // Exemptions need every spelling of the query to match,
        // so decoding can only make them apply to fewer requests
        for (matcher, uri, applies) in [
            ("query: ^safe=1$", "/?safe=1", true),
            ("query: ^safe=1$", "/?safe=%31", false),
            ("query: ^safe=1$", "/?saf%65=1", false),
            ("query: ^safe=1$", "/?safe%3D1", false),
            ("query: ^safe=1$", "/?safe=%2531", false),
            ("query: ^$", "/", true),
            ("query: ^$", "/?", true),
            ("query: .*", "/?x=%31&y=a+b", true),
            // Match as received, but not decoded
            ("query: '^id=[^&]*$'", "/?id=x", true),
            ("query: '^id=[^&]*$'", "/?id=x%26admin%3D1", false),
            ("query: '^q=[^ ]*$'", "/?q=a%2Bb", true),
            ("query: '^q=[^ ]*$'", "/?q=a+b", false),
            // With `+` as a space and encoded twice: exempted only if every spelling matches,
            // including the one with `+` as a space normalized (`q=foo bar`)
            (
                "query: '^q=foo[+ ](?:%2562|%62|b)ar$'",
                "/?q=foo+%2562ar",
                true,
            ),
            ("query: '^q=foo(?:\\+.*| %.*)$'", "/?q=foo+%2562ar", false),
            ("query: '^q=[^ ]*$'", "/?q=foo+%2562ar", false),
            // With encoded separators: every spelling has to match, including the one that
            // keeps them encoded (`a=%261`)
            ("query: .*", "/?id=x%26y&%64ebug=1%2F2", true),
            ("query: '^id=x(?:%26|&)y$'", "/?id=x%26y", true),
            ("query: '^a=(?:&1|%26%31)$'", "/?a=%26%31", false),
            // ... and the one the form parsers see (`a=%26=`)
            ("query: '^a=(?:%26%3D|&=|%26=)$'", "/?a=%26%3D", true),
            ("query: '^a=(?:%26%3D|&=)$'", "/?a=%26%3D", false),
            // ... and the normalized one (`q=a%2Fb`)
            ("query: '(?i)^q=(?:a%2fb|a/b)$'", "/?q=a%2fb", true),
            ("query: '^q=(?:a%2fb|a/b)$'", "/?q=a%2fb", false),
            // The legacy path with the query
            ("path: '^/a(?:\\?id=x(?:%26|&)y)?$'", "/a?id=x%26y", true),
            ("path: '^/a(?:\\?a=(?:&1|%26%31))?$'", "/a?a=%26%31", false),
            ("path: '^/a(?:\\?a=(?:%26%3D|&=))?$'", "/a?a=%26%3D", false),
            ("path: '^/a(?:\\?q=(?:a%2fb|a/b))?$'", "/a?q=a%2fb", false),
            ("path: ^/admin(?:\\?safe=1)?$", "/admin?safe=1", true),
            ("path: ^/admin(?:\\?safe=1)?$", "/admin?safe=%31", false),
            ("path: '^/admin(?:\\?id=[^&]*)?$'", "/admin?id=x", true),
            (
                "path: '^/admin(?:\\?id=[^&]*)?$'",
                "/admin?id=x%26admin%3D1",
                false,
            ),
        ] {
            let req = request_with_query(Version::HTTP_11, uri);

            // An exemption followed by a catch-all block, and an allowed rate limit likewise
            for action in ["pass", "limit:global:1000/1h"] {
                let yaml = format!(
                    "requests:\n- match:\n    {matcher}\n  action: {action}\n- match: {{}}\n  action: block\n"
                );
                let ruleset = parse_ruleset(yaml.as_bytes()).unwrap();
                assert_eq!(
                    ruleset.evaluate_request(&req),
                    if applies {
                        Decision::Pass
                    } else {
                        Decision::Block(StatusCode::FORBIDDEN)
                    },
                    "{action} {matcher} {uri}"
                );
            }

            // Response exemptions too
            let yaml = format!(
                "responses:\n- match_req:\n    {matcher}\n  match_resp: {{}}\n  action: pass\n- match_resp: {{}}\n  action: block\n"
            );
            let ruleset = parse_ruleset(yaml.as_bytes()).unwrap();
            assert_eq!(
                ruleset.evaluate_response(&req, &Response::new(())),
                if applies {
                    Decision::Pass
                } else {
                    Decision::Block(StatusCode::FORBIDDEN)
                },
                "response {matcher} {uri}"
            );
        }
    }

    #[test]
    fn test_request_matcher_methods() {
        let rule = RequestMatcher {
            host: None,
            path: None,
            query: None,
            methods: Some(vec![Method::GET, Method::OPTIONS]),
            headers: None,
            country_code: None,
            canister_ids: None,
        };

        for m in [Method::GET, Method::OPTIONS] {
            let req = Request::builder().method(m).body("").unwrap();
            assert!(rule.evaluate(&req));
        }

        for m in [Method::POST, Method::DELETE] {
            let req = Request::builder().method(m).body("").unwrap();
            assert!(!rule.evaluate(&req));
        }
    }

    #[test]
    fn test_request_matcher_headers() {
        let rule = RequestMatcher {
            host: None,
            path: None,
            query: None,
            methods: None,
            headers: Some(vec![
                HeaderMatcher {
                    name: hname!("foo"),
                    regex: regex!("^bar.*$"),
                },
                HeaderMatcher {
                    name: hname!("dead"),
                    regex: regex!("^beef.*$"),
                },
            ]),
            country_code: None,
            canister_ids: None,
        };

        // All header rules match
        let req = Request::builder()
            .header("foo", "barfuss")
            .header("dead", "beefbeef")
            .body("")
            .unwrap();
        assert!(rule.evaluate(&req));

        // One header value fails its regex
        let req = Request::builder()
            .header("foo", "nope")
            .header("dead", "beefbeef")
            .body("")
            .unwrap();
        assert!(!rule.evaluate(&req));

        // One required header is missing entirely
        let req = Request::builder()
            .header("foo", "barfuss")
            .body("")
            .unwrap();
        assert!(!rule.evaluate(&req));
    }

    #[test]
    fn test_request_matcher_country_code() {
        let rule = RequestMatcher {
            host: None,
            path: None,
            query: None,
            methods: Some(vec![Method::GET]),
            headers: Some(vec![HeaderMatcher {
                name: hname!("foo"),
                regex: regex!("^bar$"),
            }]),
            country_code: Some(regex!("^(CH|DE)$")),
            canister_ids: None,
        };

        let build = |cc: &str, method: Method, header: &str| {
            Request::builder()
                .method(method)
                .header("foo", header)
                .extension(CountryCode(cc.try_into().unwrap()))
                .body("")
                .unwrap()
        };

        // Every field matches
        assert!(rule.evaluate(&build("CH", Method::GET, "bar")));

        assert!(!rule.evaluate(&build("CH", Method::POST, "bar")));
        assert!(!rule.evaluate(&build("CH", Method::GET, "nope")));

        // Extension present but doesn't match the regex, even though
        // methods/headers would otherwise pass
        assert!(!rule.evaluate(&build("US", Method::GET, "bar")));

        // No CountryCode extension at all
        let req = Request::builder()
            .method(Method::GET)
            .header("foo", "bar")
            .body("")
            .unwrap();
        assert!(!rule.evaluate(&req));
    }

    /// Request with the canister that it's routed to, if there's one
    fn request_with_canister(uri: &str, canister_id: Option<&str>) -> Request<()> {
        let mut req = Request::builder().uri(uri).body(()).unwrap();
        if let Some(v) = canister_id {
            req.extensions_mut().insert(CanisterId(principal!(v)));
        }

        req
    }

    #[test]
    fn test_request_matcher_canister_ids() {
        let rule = RequestMatcher {
            host: None,
            path: None,
            query: None,
            methods: Some(vec![Method::GET]),
            headers: Some(vec![HeaderMatcher {
                name: hname!("foo"),
                regex: regex!("^bar$"),
            }]),
            country_code: Some(regex!("^CH$")),
            canister_ids: Some(BTreeSet::from([
                principal!(CANISTER_A),
                principal!("aaaaa-aa"),
            ])),
        };

        let build = |canister_id: Option<&str>, method: Method, header: &str, cc: &str| {
            let mut req = Request::builder()
                .method(method)
                .header("foo", header)
                .extension(CountryCode(cc.try_into().unwrap()))
                .body("")
                .unwrap();
            if let Some(v) = canister_id {
                req.extensions_mut().insert(CanisterId(principal!(v)));
            }

            req
        };

        // Every field matches, for each of the canisters
        for id in [CANISTER_A, "aaaaa-aa"] {
            let req = build(Some(id), Method::GET, "bar", "CH");
            assert!(rule.evaluate(&req), "{id}");
            // Enough for the rules that exempt too
            assert!(rule.evaluate_strict(&req), "{id}");
        }

        // Some other canister, even though the rest matches
        assert!(!rule.evaluate(&build(Some(CANISTER_B), Method::GET, "bar", "CH")));

        // No CanisterId extension at all
        assert!(!rule.evaluate(&build(None, Method::GET, "bar", "CH")));

        // The other fields still have to match
        assert!(!rule.evaluate(&build(Some(CANISTER_A), Method::POST, "bar", "CH")));
        assert!(!rule.evaluate(&build(Some(CANISTER_A), Method::GET, "nope", "CH")));
        assert!(!rule.evaluate(&build(Some(CANISTER_A), Method::GET, "bar", "US")));

        // An empty list matches no canister, and no request without one either
        let rule: RequestMatcher = serde_json::from_value(json!({"canister_ids": []})).unwrap();
        assert_eq!(rule.canister_ids, Some(BTreeSet::new()));
        for id in [Some(CANISTER_A), Some("aaaaa-aa"), None] {
            assert!(!rule.evaluate(&request_with_canister("/", id)), "{id:?}");
        }

        // Without the list the canister doesn't matter
        let rule: RequestMatcher = serde_json::from_value(json!({})).unwrap();
        assert_eq!(rule.canister_ids, None);
        for id in [Some(CANISTER_A), None] {
            assert!(
                rule.evaluate_strict(&request_with_canister("/", id)),
                "{id:?}"
            );
        }
    }

    #[test]
    fn test_parse_ruleset_canister_ids() {
        let expected = Some(BTreeSet::from([
            principal!(CANISTER_A),
            principal!(CANISTER_B),
        ]));

        // In JSON and in YAML, as a block or a flow list. The order doesn't matter, nor does
        // the case, and repeated IDs count once.
        for data in [
            json!({"requests": [{
                "match": {"canister_ids": [CANISTER_A, CANISTER_B]},
                "action": "block",
            }]})
            .to_string(),
            format!(
                "requests:\n- match:\n    canister_ids:\n    - {CANISTER_B}\n    - {CANISTER_A}\n  action: block\n"
            ),
            format!(
                "requests:\n- match:\n    canister_ids: [{}, \"{CANISTER_B}\", {CANISTER_A}]\n  action: block\n",
                CANISTER_A.to_uppercase()
            ),
        ] {
            let ruleset = parse_ruleset(data.as_bytes()).unwrap();
            assert_eq!(
                ruleset.requests.unwrap()[0].matcher.canister_ids,
                expected,
                "{data}"
            );
        }

        // So the rulesets that list the same canisters are the same
        let rule = |ids: &str| {
            parse_ruleset(
                format!("requests:\n- match:\n    canister_ids: [{ids}]\n  action: block\n")
                    .as_bytes(),
            )
            .unwrap()
        };
        assert_eq!(
            rule(&format!("{CANISTER_A}, {CANISTER_B}")),
            rule(&format!("{CANISTER_B}, {CANISTER_A}, {CANISTER_B}"))
        );
        assert_ne!(rule(CANISTER_A), rule(CANISTER_B));
        assert_ne!(rule(CANISTER_A), rule(""));

        // IDs that start with a digit are text as well, like every value in YAML
        assert_eq!(
            rule("2vxsx-fae").requests.unwrap()[0].matcher.canister_ids,
            Some(BTreeSet::from([Principal::anonymous()]))
        );

        // In the response rules too
        let ruleset = parse_ruleset(
            format!(
                "responses:\n- match_req:\n    canister_ids: [{CANISTER_A}]\n  match_resp: {{}}\n  action: block\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            ruleset.responses.unwrap()[0]
                .matcher_req
                .as_ref()
                .unwrap()
                .canister_ids,
            Some(BTreeSet::from([principal!(CANISTER_A)]))
        );

        // An empty or null value is left out in YAML, like for the other optional values
        let ruleset =
            parse_ruleset(b"requests:\n- match:\n    canister_ids:\n  action: block\n").unwrap();
        assert_eq!(ruleset.requests.unwrap()[0].matcher.canister_ids, None);

        // Anything that isn't a canister ID refuses the whole ruleset, so that a mistyped ID
        // isn't a rule that silently never matches
        for (ids, expected) in [
            // The last character is changed
            (
                "[ryjl3-tyaaa-aaaaa-aaaba-caa]",
                "CRC32 check sequence doesn't match",
            ),
            // One of the valid ones doesn't help
            (
                "[ryjl3-tyaaa-aaaaa-aaaba-cai, ryjl3-tyaaa-aaaaa-aaaba-caa]",
                "CRC32 check sequence doesn't match",
            ),
            ("[foo.bar]", "Text must be in valid Base32 encoding"),
            ("['']", "Text is too short"),
            // The dashes are in the wrong places
            (
                "[ryjl3tyaaa-aaaaa-aaaba-cai]",
                "Text should be separated by -",
            ),
            // Regexes aren't supported
            ("['^ryjl3-tyaaa-aaaaa-aaaba-cai$']", "Base32"),
            // Has to be a list
            ("ryjl3-tyaaa-aaaaa-aaaba-cai", "sequence"),
        ] {
            assert_parse_ruleset_err(
                &format!("requests:\n- match:\n    canister_ids: {ids}\n  action: block\n"),
                expected,
            );
        }

        let json = json!({"requests": [{
            "match": {"canister_ids": ["ryjl3-tyaaa-aaaaa-aaaba-caa"]},
            "action": "block",
        }]})
        .to_string();
        assert!(parse_ruleset(json.as_bytes()).is_err());
    }

    #[test]
    fn test_canister_ids_rules() {
        let ruleset = parse_ruleset(
            format!(
                "requests:
- match:
    canister_ids: [{CANISTER_A}]
  action: pass
- match:
    canister_ids: [{CANISTER_B}]
  action: limit:global:1/1h
- match: {{}}
  action: block
responses:
- match_req:
    canister_ids: [{CANISTER_A}]
  match_resp:
    status: [500]
  action: block:502
"
            )
            .as_bytes(),
        )
        .unwrap();

        // Exempted from the later rules, however the path & query are spelled: the canister
        // has no other spellings, and the rule doesn't match on anything else
        for uri in ["/", "/admin//x", "/%61dmin?a=%62&c"] {
            assert_eq!(
                ruleset.evaluate_request(&request_with_canister(uri, Some(CANISTER_A))),
                Decision::Pass,
                "{uri}"
            );
        }

        // Allowed by the limit and so exempted, then throttled
        let req = request_with_canister("/", Some(CANISTER_B));
        assert_eq!(ruleset.evaluate_request(&req), Decision::Pass);
        assert!(matches!(
            ruleset.evaluate_request(&req),
            Decision::Throttle(_)
        ));

        // The other canisters and the requests without one get to the last rule
        for id in [Some("aaaaa-aa"), None] {
            assert_eq!(
                ruleset.evaluate_request(&request_with_canister("/", id)),
                Decision::Block(StatusCode::FORBIDDEN),
                "{id:?}"
            );
        }

        // The response rules match on the canister of the request
        let resp = |status: u16| Response::builder().status(status).body(()).unwrap();
        assert_eq!(
            ruleset.evaluate_response(&request_with_canister("/", Some(CANISTER_A)), &resp(500)),
            Decision::Block(StatusCode::BAD_GATEWAY)
        );
        assert_eq!(
            ruleset.evaluate_response(&request_with_canister("/", Some(CANISTER_A)), &resp(200)),
            Decision::Pass
        );
        for id in [Some(CANISTER_B), None] {
            assert_eq!(
                ruleset.evaluate_response(&request_with_canister("/", id), &resp(500)),
                Decision::Pass,
                "{id:?}"
            );
        }

        // The rules on the canister alone don't depend on the path, so the paths that can't be
        // matched unambiguously aren't rejected
        let ruleset = parse_ruleset(
            format!("requests:\n- match:\n    canister_ids: [{CANISTER_A}]\n  action: block\n")
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            ruleset.evaluate_request(&request_with_canister("/a/../b", Some(CANISTER_B))),
            Decision::Pass
        );
        assert_eq!(
            ruleset.evaluate_request(&request_with_canister("/a/../b", Some(CANISTER_A))),
            Decision::Block(StatusCode::FORBIDDEN)
        );
    }

    #[tokio::test]
    async fn test_waf_canister_ids_with_router() {
        use axum::{
            middleware::{Next, from_fn},
            routing::get,
        };

        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(
                parse_ruleset(
                    format!(
                        "requests:
- match:
    canister_ids: [{CANISTER_A}]
  action: pass
- match:
    canister_ids: [{CANISTER_B}]
    path: ^/limited$
  action: limit:global:1/1h
- match: {{}}
  action: block
responses:
- match_req:
    canister_ids: [{CANISTER_A}]
  match_resp:
    status: [200]
  action: block:451
"
                    )
                    .as_bytes(),
                )
                .unwrap(),
            )),
            None,
            Duration::ZERO,
            false,
        );

        // The service resolves the canister before the WAF gets the request, here from a header
        let resolve = from_fn(|mut req: AxumRequest, next: Next| async move {
            let id = req
                .headers()
                .get("x-canister")
                .and_then(|x| x.to_str().ok())
                .map(|x| CanisterId(principal!(x)));
            if let Some(v) = id {
                req.extensions_mut().insert(v);
            }

            next.run(req).await
        });

        let mut router = Router::new()
            .route("/", get(|| async { "ok" }))
            .route("/limited", get(|| async { "ok" }))
            .route("/failing", get(|| async { StatusCode::IM_A_TEAPOT }))
            .layer(layer)
            .layer(resolve);

        for (uri, canister_id, status) in [
            // Passed by the request rules, and then matched by the response rule
            (
                "/",
                Some(CANISTER_A),
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            ),
            ("/failing", Some(CANISTER_A), StatusCode::IM_A_TEAPOT),
            // Allowed by the limit, then throttled
            ("/limited", Some(CANISTER_B), StatusCode::OK),
            ("/limited", Some(CANISTER_B), StatusCode::TOO_MANY_REQUESTS),
            // The limit is only for that path of that canister
            ("/", Some(CANISTER_B), StatusCode::FORBIDDEN),
            ("/limited", Some("aaaaa-aa"), StatusCode::FORBIDDEN),
            // No canister
            ("/", None, StatusCode::FORBIDDEN),
            ("/limited", None, StatusCode::FORBIDDEN),
        ] {
            let mut req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            if let Some(v) = canister_id {
                req.headers_mut()
                    .insert("x-canister", HeaderValue::from_static(v));
            }

            let resp = router.call(req).await.unwrap();
            assert_eq!(resp.status(), status, "{uri} {canister_id:?}");
        }
    }

    #[test]
    fn test_request_matcher_full_match() {
        let rule = RequestMatcher {
            host: Some(regex!("^lala")),
            path: Some(regex!("^/foo")),
            query: None,
            methods: Some(vec![Method::GET, Method::OPTIONS]),
            headers: Some(vec![
                HeaderMatcher {
                    name: hname!("foo"),
                    regex: regex!("^bar.*$"),
                },
                HeaderMatcher {
                    name: hname!("dead"),
                    regex: regex!("^beef.*$"),
                },
            ]),
            country_code: Some(regex!("^(CH|DE)$")),
            canister_ids: None,
        };

        let build = |method: Method, uri: &str| {
            Request::builder()
                .version(Version::HTTP_2)
                .method(method)
                .uri(uri)
                .header("foo", "barfuss")
                .header("dead", "beefbeef")
                .extension(CountryCode("CH".try_into().unwrap()))
                .body("")
                .unwrap()
        };

        assert!(rule.evaluate(&build(Method::GET, "https://lala/foo")));
        assert!(rule.evaluate(&build(Method::OPTIONS, "https://lala/foo")));

        // Each field, perturbed individually, should fail the match
        assert!(!rule.evaluate(&build(Method::POST, "https://lala/foo")));
        assert!(!rule.evaluate(&build(Method::GET, "https://other/foo")));
        assert!(!rule.evaluate(&build(Method::GET, "https://lala/bar")));

        let req = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::GET)
            .uri("https://lala/foo")
            .header("fox", "barfuss")
            .header("dead", "beefbeef")
            .extension(CountryCode("CH".try_into().unwrap()))
            .body("")
            .unwrap();
        assert!(!rule.evaluate(&req));

        let mut req = build(Method::GET, "https://lala/foo");
        req.extensions_mut()
            .insert(CountryCode("US".try_into().unwrap()));
        assert!(!rule.evaluate(&req));
    }

    #[test]
    fn test_header_matcher() {
        let m = HeaderMatcher {
            name: hname!("foo"),
            regex: regex!("^bar"),
        };

        // Matching name and value
        assert!(m.evaluate(&hname!("foo"), &hval!("barfuss")));

        // Name mismatch -- the value alone would satisfy the regex
        assert!(!m.evaluate(&hname!("baz"), &hval!("bar")));

        // Value that isn't valid UTF-8 is still evaluated
        let permissive = HeaderMatcher {
            name: hname!("foo"),
            regex: regex!(".*"),
        };
        let bad_value = HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap();
        assert!(permissive.evaluate(&hname!("foo"), &bad_value));

        let presence = HeaderMatcher {
            name: hname!("foo"),
            regex: regex!(".+"),
        };
        assert!(presence.evaluate(&hname!("foo"), &bad_value));

        // evaluate_headermap finds a match anywhere in the map
        let mut map = HeaderMap::new();
        map.insert(hname!("other"), hval!("irrelevant"));
        map.insert(hname!("foo"), hval!("barfuss"));
        assert!(m.evaluate_headermap(&map));

        map.remove(hname!("foo"));
        assert!(!m.evaluate_headermap(&map));
    }

    #[test]
    fn test_header_matcher_non_ascii() {
        let req_rule = RequestMatcher {
            host: None,
            path: None,
            query: None,
            methods: None,
            headers: Some(vec![HeaderMatcher {
                name: hname!("cookie"),
                regex: regex!("session=evil"),
            }]),
            country_code: None,
            canister_ids: None,
        };

        let resp_rule = ResponseMatcher {
            status: None,
            headers: Some(vec![HeaderMatcher {
                name: hname!("x-foo"),
                regex: regex!("^bar"),
            }]),
        };

        // Bytes 0x80-0xFF are allowed in header values (`obs-text`), so adding any of them
        // anywhere outside of the matched part must not make the rules stop matching
        for b in 0x80..=0xFF_u8 {
            for (pfx, sfx) in [
                (vec![], vec![b]),
                (vec![b], vec![]),
                (vec![b, b' '], vec![b' ', b]),
            ] {
                let value = [pfx.as_slice(), b"a=b; session=evil", sfx.as_slice()].concat();
                let req = Request::builder()
                    .header("cookie", HeaderValue::from_bytes(&value).unwrap())
                    .body("")
                    .unwrap();
                assert!(req_rule.evaluate(&req), "request, byte {b:#x}");

                let value = [b"bar".as_slice(), sfx.as_slice()].concat();
                let resp = Response::builder()
                    .header("x-foo", HeaderValue::from_bytes(&value).unwrap())
                    .body("")
                    .unwrap();
                assert!(resp_rule.evaluate(&resp), "response, byte {b:#x}");
            }
        }

        // Valid UTF-8 is matched as such
        let m = HeaderMatcher {
            name: hname!("foo"),
            regex: regex!("^caf.$"),
        };
        let value = HeaderValue::from_bytes("café".as_bytes()).unwrap();
        assert!(m.evaluate(&hname!("foo"), &value));

        // Values still need to match
        let req = Request::builder()
            .header(
                "cookie",
                HeaderValue::from_bytes(b"session=good\xff").unwrap(),
            )
            .body("")
            .unwrap();
        assert!(!req_rule.evaluate(&req));
    }

    #[test]
    fn test_header_matcher_ord() {
        let mut v = [
            HeaderMatcher {
                name: hname!("zzz"),
                regex: regex!(".*"),
            },
            HeaderMatcher {
                name: hname!("aaa"),
                regex: regex!(".*"),
            },
            HeaderMatcher {
                name: hname!("mmm"),
                regex: regex!(".*"),
            },
        ];
        v.sort();
        let names: Vec<_> = v.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, vec!["aaa", "mmm", "zzz"]);

        // RequestMatcher equality sorts headers before comparing, so
        // differing input order shouldn't affect equality.
        let a = RequestMatcher {
            host: None,
            path: None,
            query: None,
            methods: None,
            headers: Some(vec![
                HeaderMatcher {
                    name: hname!("foo"),
                    regex: regex!("^bar.*$"),
                },
                HeaderMatcher {
                    name: hname!("dead"),
                    regex: regex!("^beef.*$"),
                },
            ]),
            country_code: None,
            canister_ids: None,
        };
        let b = RequestMatcher {
            host: None,
            path: None,
            query: None,
            methods: None,
            headers: Some(vec![
                HeaderMatcher {
                    name: hname!("dead"),
                    regex: regex!("^beef.*$"),
                },
                HeaderMatcher {
                    name: hname!("foo"),
                    regex: regex!("^bar.*$"),
                },
            ]),
            country_code: None,
            canister_ids: None,
        };
        assert_eq!(a, b);
    }

    #[test]
    fn test_response() {
        let rule = json!({
            "status": ["100-200", "307", "400-500"],
            "headers": [
                {
                    "name": "foo",
                    "regex": "^bar.*$"
                },
                {
                    "name": "dead",
                    "regex": "^beef.*$"
                }
            ],
        })
        .to_string();

        let rule: ResponseMatcher = serde_json::from_str(&rule).unwrap();
        assert_eq!(
            rule,
            ResponseMatcher {
                status: Some(vec![
                    StatusRange::from_str("100-200").unwrap(),
                    StatusRange::from_str("307").unwrap(),
                    StatusRange::from_str("400-500").unwrap()
                ]),
                headers: Some(vec![
                    HeaderMatcher {
                        name: hname!("foo"),
                        regex: regex!("^bar.*$"),
                    },
                    HeaderMatcher {
                        name: hname!("dead"),
                        regex: regex!("^beef.*$"),
                    }
                ]),
            }
        );

        // Test full matches
        let resp = Response::builder()
            .header("foo", "barfuss")
            .header("dead", "beefbeef")
            .status(StatusCode::OK)
            .body("")
            .unwrap();
        assert!(rule.evaluate(&resp));

        let resp = Response::builder()
            .header("foo", "barfuss")
            .header("dead", "beefbeef")
            .status(StatusCode::CONTINUE)
            .body("")
            .unwrap();
        assert!(rule.evaluate(&resp));

        let resp = Response::builder()
            .header("foo", "barfuss")
            .header("dead", "beefbeef")
            .status(StatusCode::TEMPORARY_REDIRECT)
            .body("")
            .unwrap();
        assert!(rule.evaluate(&resp));

        let resp = Response::builder()
            .header("foo", "barfuss")
            .header("dead", "beefbeef")
            .status(StatusCode::NOT_FOUND)
            .body("")
            .unwrap();
        assert!(rule.evaluate(&resp));

        // Test partial matches (no match)
        let resp = Response::builder()
            .header("foo", "barfuss")
            .header("dead", "beefbeef")
            .status(StatusCode::PERMANENT_REDIRECT)
            .body("")
            .unwrap();
        assert!(!rule.evaluate(&resp));

        let resp = Response::builder()
            .header("foo", "barfuss")
            .header("dead", "zbeefbeef")
            .status(StatusCode::OK)
            .body("")
            .unwrap();
        assert!(!rule.evaluate(&resp));
    }

    #[test]
    fn test_response_matcher_empty() {
        // A matcher with every field unset matches any response
        let rule = ResponseMatcher {
            status: None,
            headers: None,
        };

        let resp = Response::builder().status(200).body("").unwrap();
        assert!(rule.evaluate(&resp));

        let resp = Response::builder()
            .status(500)
            .header("x", "y")
            .body("")
            .unwrap();
        assert!(rule.evaluate(&resp));
    }

    #[test]
    fn test_response_matcher_headers_only() {
        // status: None means the status check is skipped entirely
        let rule = ResponseMatcher {
            status: None,
            headers: Some(vec![HeaderMatcher {
                name: hname!("foo"),
                regex: regex!("^bar.*$"),
            }]),
        };

        for status in [StatusCode::OK, StatusCode::INTERNAL_SERVER_ERROR] {
            let resp = Response::builder()
                .status(status)
                .header("foo", "barfuss")
                .body("")
                .unwrap();
            assert!(rule.evaluate(&resp));

            let resp = Response::builder()
                .status(status)
                .header("foo", "nope")
                .body("")
                .unwrap();
            assert!(!rule.evaluate(&resp));
        }
    }

    #[test]
    fn test_request_action() {
        assert_eq!(
            RequestAction::from_str("pass").unwrap(),
            RequestAction::Pass
        );

        assert_eq!(
            RequestAction::from_str("block").unwrap(),
            RequestAction::Block(StatusCode::FORBIDDEN)
        );

        assert_eq!(
            RequestAction::from_str("block:451").unwrap(),
            RequestAction::Block(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS)
        );

        assert!(RequestAction::from_str("block:0").is_err());
        assert!(RequestAction::from_str("block:foo").is_err());
        assert!(RequestAction::from_str("foo").is_err());

        assert_eq!(
            RequestAction::from_str("limit:global:10/1m").unwrap(),
            RequestAction::RateLimit(RateLimitType::Global(
                Quota::with_period(Duration::from_secs(6))
                    .unwrap()
                    .allow_burst(NonZeroU32::new(10).unwrap()),
                RateLimiter::direct(Quota::with_period(Duration::from_secs(6)).unwrap())
            ))
        );

        assert_eq!(
            RequestAction::from_str("limit:per_ip:10/1m").unwrap(),
            RequestAction::RateLimit(RateLimitType::PerIp(
                Quota::with_period(Duration::from_secs(6))
                    .unwrap()
                    .allow_burst(NonZeroU32::new(10).unwrap()),
                PerIpLimiter::new(Quota::with_period(Duration::from_secs(6)).unwrap())
            ))
        );

        assert!(RequestAction::from_str("limit").is_err());
        assert!(RequestAction::from_str("limit:").is_err());
        // Propagates errors from RateLimitType::from_str -- see
        // test_rate_limit_type_from_str for its detailed error branches.
        assert!(RequestAction::from_str("limit:foo").is_err());
    }

    #[test]
    fn test_response_action() {
        assert_eq!(
            ResponseAction::from_str("pass").unwrap(),
            ResponseAction::Pass
        );

        assert_eq!(
            ResponseAction::from_str("block").unwrap(),
            ResponseAction::Block(StatusCode::FORBIDDEN)
        );

        assert_eq!(
            ResponseAction::from_str("block:451").unwrap(),
            ResponseAction::Block(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS)
        );

        assert!(ResponseAction::from_str("block:0").is_err());
        assert!(ResponseAction::from_str("block:foo").is_err());
        assert!(ResponseAction::from_str("foo").is_err());
    }

    #[test]
    fn test_rate_limit_type_from_str() {
        assert!(RateLimitType::from_str("global:10/1m").is_ok());
        assert!(RateLimitType::from_str("per_ip:10/1m").is_ok());
        assert!(RateLimitType::from_str("per_ip:10/1m:1000").is_ok());
        // Max keys must be a positive number, and only apply to per_ip limits
        assert!(RateLimitType::from_str("per_ip:10/1m:0").is_err());
        assert!(RateLimitType::from_str("per_ip:10/1m:foo").is_err());
        assert!(RateLimitType::from_str("global:10/1m:1000").is_err());

        // Missing ':' for the 'type:rate' format
        assert!(RateLimitType::from_str("10/1m").is_err());
        // Missing '/' for the 'rate/duration' format
        assert!(RateLimitType::from_str("global:10").is_err());
        // Rate fails to parse as u32
        assert!(RateLimitType::from_str("global:foo/1m").is_err());
        assert!(RateLimitType::from_str("global:99999999999/1m").is_err());
        // Duration fails to parse
        assert!(RateLimitType::from_str("global:10/foo").is_err());
        // Rate must be > 0
        assert!(RateLimitType::from_str("global:0/1s").is_err());
        assert!(RateLimitType::from_str("per_ip:0/1s").is_err());
        // Duration cannot be zero
        assert!(RateLimitType::from_str("global:10/0s").is_err());
        assert!(RateLimitType::from_str("per_ip:10/0s").is_err());
        // Unknown limiter type
        assert!(RateLimitType::from_str("bogus:10/1m").is_err());

        // Rate high enough that `dur / rate` truncates to zero should be a
        // parse error, not a panic (dur/rate used to be passed unchecked
        // into `Quota::with_period(..).unwrap()`, which panics on a zero
        // duration).
        assert!(RateLimitType::from_str("global:2000000000/1s").is_err());
        assert!(RateLimitType::from_str("per_ip:2000000000/1s").is_err());

        // A duration that carries into u64::MAX seconds used to panic in humantime 2.4.0
        assert!(RateLimitType::from_str(&format!("global:10/{}s1000ms", u64::MAX)).is_err());
    }

    #[test]
    fn test_rate_limit_type_eq() {
        let a = RateLimitType::from_str("global:10/1m").unwrap();
        let b = RateLimitType::from_str("global:10/1m").unwrap();
        let c = RateLimitType::from_str("global:20/1m").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);

        let d = RateLimitType::from_str("per_ip:10/1m").unwrap();
        let e = RateLimitType::from_str("per_ip:10/1m").unwrap();
        let f = RateLimitType::from_str("per_ip:20/1m").unwrap();
        let g = RateLimitType::from_str("per_ip:10/1m:1000").unwrap();
        assert_ne!(d, g);
        assert_eq!(g, RateLimitType::from_str("per_ip:10/1m:1000").unwrap());
        assert_eq!(d, e);
        assert_ne!(d, f);

        // Different variants are never equal, regardless of quota
        assert_ne!(a, d);
    }

    #[test]
    fn test_rate_limit_type_allowed_global() {
        let rl = RateLimitType::from_str("global:2/1h").unwrap();
        let req = Request::builder().body(()).unwrap();

        assert_eq!(rl.allowed(&req), RateLimitDecision::Pass);
        assert_eq!(rl.allowed(&req), RateLimitDecision::Pass);
        assert!(matches!(rl.allowed(&req), RateLimitDecision::Throttle(_)));
    }

    #[test]
    fn test_rate_limit_type_allowed_per_ip() {
        let rl = RateLimitType::from_str("per_ip:1/1h").unwrap();

        // No RemoteAddr extension at all -> defensive Pass, regardless of
        // how many requests come through.
        let req_no_addr = Request::builder().body(()).unwrap();
        for _ in 0..10 {
            assert_eq!(rl.allowed(&req_no_addr), RateLimitDecision::Pass);
        }

        // Per-IP quota: first request for an IP passes, the next throttles
        let mut req_a = Request::builder().body(()).unwrap();
        req_a
            .extensions_mut()
            .insert(RemoteAddr(IpAddr::from_str("1.2.3.4").unwrap()));
        assert_eq!(rl.allowed(&req_a), RateLimitDecision::Pass);
        assert!(matches!(rl.allowed(&req_a), RateLimitDecision::Throttle(_)));

        // A different IP has an independent quota
        let mut req_b = Request::builder().body(()).unwrap();
        req_b
            .extensions_mut()
            .insert(RemoteAddr(IpAddr::from_str("5.6.7.8").unwrap()));
        assert_eq!(rl.allowed(&req_b), RateLimitDecision::Pass);
    }

    #[test]
    fn test_rate_limit_type_allowed_per_ip_ipv6_prefix() {
        let rl = RateLimitType::from_str("per_ip:2/1h").unwrap();
        let req = |ip: &str| {
            let mut req = Request::builder().body(()).unwrap();
            req.extensions_mut()
                .insert(RemoteAddr(IpAddr::from_str(ip).unwrap()));
            req
        };

        // Different addresses inside the same /64 share one bucket
        assert_eq!(rl.allowed(&req("2001:db8::1")), RateLimitDecision::Pass);
        assert_eq!(
            rl.allowed(&req("2001:db8::ffff:ffff:ffff:ffff")),
            RateLimitDecision::Pass
        );
        for ip in ["2001:db8::2", "2001:db8::1:2:3:4", "2001:db8::1"] {
            assert!(
                matches!(rl.allowed(&req(ip)), RateLimitDecision::Throttle(_)),
                "{ip}"
            );
        }

        // Another /64 has its own bucket
        assert_eq!(rl.allowed(&req("2001:db8:0:1::1")), RateLimitDecision::Pass);

        // IPv4 is still keyed per address, and IPv4-mapped IPv6 is treated as IPv4
        assert_eq!(rl.allowed(&req("1.2.3.4")), RateLimitDecision::Pass);
        assert_eq!(rl.allowed(&req("::ffff:1.2.3.4")), RateLimitDecision::Pass);
        assert!(matches!(
            rl.allowed(&req("1.2.3.4")),
            RateLimitDecision::Throttle(_)
        ));
        assert_eq!(rl.allowed(&req("1.2.3.5")), RateLimitDecision::Pass);

        let RateLimitType::PerIp(_, l) = &rl else {
            unreachable!()
        };
        assert_eq!(l.len(), 4);
    }

    #[tokio::test]
    async fn test_per_ip_limiter_sweeps_stale_keys() {
        let clock = FakeRelativeClock::default();
        let quota = Quota::with_period(Duration::from_secs(1))
            .unwrap()
            .allow_burst(NonZeroU32::new(1).unwrap());
        let l = PerIpLimiter::with_clock(quota, clock.clone(), MAX_KEYS);

        for i in 0..100_u8 {
            assert!(l.check(IpAddr::from([10, 0, 0, i])).is_ok());
        }
        assert_eq!(l.len(), 100);

        // Not swept before the cleanup interval passes, even though the buckets have refilled
        clock.advance(Duration::from_secs(10));
        assert!(l.check(IpAddr::from([10, 0, 1, 0])).is_ok());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(l.len(), 101);

        // Once it passes, the refilled buckets are dropped without any ruleset change
        clock.advance(Duration::from_secs(300));
        assert!(l.check(IpAddr::from([10, 0, 2, 0])).is_ok());

        // The sweep runs in the background
        let mut swept = false;
        for _ in 0..200 {
            if l.len() == 1 {
                swept = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(swept, "stale keys were not swept: {} left", l.len());
    }

    #[tokio::test]
    async fn test_per_ip_limiter_sweeps_when_idle() {
        let clock = FakeRelativeClock::default();
        let quota = Quota::with_period(Duration::from_secs(1))
            .unwrap()
            .allow_burst(NonZeroU32::new(1).unwrap());
        let l = PerIpLimiter::with_clock(quota, clock.clone(), MAX_KEYS);

        for i in 0..100_u8 {
            assert!(l.check(IpAddr::from([10, 0, 0, i])).is_ok());
        }

        // Not due yet
        clock.advance(Duration::from_secs(10));
        l.sweep();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(l.len(), 100);

        // Swept without any further request
        clock.advance(Duration::from_secs(300));
        l.sweep();

        let mut swept = false;
        for _ in 0..200 {
            if l.is_empty() {
                swept = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(swept, "stale keys were not swept: {} left", l.len());
    }

    #[test]
    fn test_per_ip_limiter_bounded() {
        let quota = Quota::with_period(Duration::from_secs(3600))
            .unwrap()
            .allow_burst(NonZeroU32::new(1).unwrap());
        let l = PerIpLimiter::with_clock(quota, FakeRelativeClock::default(), 10);

        // Addresses beyond the limit aren't tracked, but share the bucket of their /24
        let mut passed = 0;
        for i in 0..1000_u32 {
            if l.check(IpAddr::from((0x0a00_0000 + i).to_be_bytes()))
                .is_ok()
            {
                passed += 1;
            }
        }

        assert_eq!(l.len(), 10);
        // 10 tracked addresses and one request for each of the 4 /24s
        assert_eq!(passed, 14);

        // An address in another network still gets its quota
        assert!(l.check(IpAddr::from([192, 0, 2, 1])).is_ok());
        assert!(l.check(IpAddr::from([192, 0, 2, 1])).is_err());
    }

    #[test]
    fn test_ruleset_is_empty() {
        let ruleset: Ruleset = serde_json::from_str(
            &json!({
                "requests": [
                { "match": { "methods": ["GET"] }, "action": "block:403" }
                ]
            })
            .to_string(),
        )
        .unwrap();
        assert!(!ruleset.is_empty());

        let ruleset: Ruleset = serde_json::from_str(
            &json!({
                "responses": [
                { "match_resp": { "status": ["500"] }, "action": "block:403" }
                ]
            })
            .to_string(),
        )
        .unwrap();
        assert!(!ruleset.is_empty());

        // Both fields present but empty
        let ruleset: Ruleset =
            serde_json::from_str(&json!({"requests": [], "responses": []}).to_string()).unwrap();
        assert!(ruleset.is_empty());

        // Both fields entirely absent
        let ruleset: Ruleset = serde_json::from_str(&json!({}).to_string()).unwrap();
        assert!(ruleset.is_empty());

        // One field present-but-empty, the other absent entirely: a
        // combination independent of the two cases above -- a
        // requests/responses field-swap bug in is_empty() would still pass
        // those but fail these.
        let ruleset: Ruleset = serde_json::from_str(&json!({"requests": []}).to_string()).unwrap();
        assert!(ruleset.is_empty());

        let ruleset: Ruleset = serde_json::from_str(&json!({"responses": []}).to_string()).unwrap();
        assert!(ruleset.is_empty());
    }

    #[test]
    fn test_ruleset_evaluate_request() {
        let probe = Request::builder().method(Method::GET).body("").unwrap();

        // Neither field set, or a present-but-empty requests field: both
        // fall through to Decision::Pass from within evaluate_request
        // itself, not merely via the Waf service's separate is_empty()
        // fast path.
        let empty = Ruleset {
            requests: None,
            responses: None,
        };
        assert_eq!(empty.evaluate_request(&probe), Decision::Pass);

        let empty_vec = Ruleset {
            requests: Some(vec![]),
            responses: None,
        };
        assert_eq!(empty_vec.evaluate_request(&probe), Decision::Pass);

        // An earlier rule with an explicit `pass` action stops the scan
        // before a later, also-matching, blocking rule is considered.
        let ruleset: Ruleset = serde_json::from_str(
            &json!({
                "requests": [
                { "match": { "methods": ["GET"] }, "action": "pass" },
                { "match": { "methods": ["GET"] }, "action": "block:403" }
                ]
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(ruleset.evaluate_request(&probe), Decision::Pass);

        // First-match-wins between two overlapping blocking rules
        let ruleset: Ruleset = serde_json::from_str(
            &json!({
                "requests": [
                { "match": { "methods": ["GET"] }, "action": "block:451" },
                { "match": { "methods": ["GET"] }, "action": "block:403" }
                ]
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            ruleset.evaluate_request(&probe),
            Decision::Block(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS)
        );

        let ruleset = json!({
            "requests": [
            {
                "match": {
                    "methods": ["GET", "POST"],
                    "host": "^foo",
                    "path": "^/bar"
                },
                "action": "limit:global:10/1h",
            },
            {
                "match": {
                    "methods": ["DELETE"],
                },
                "action": "block:403",
            }]
        })
        .to_string();
        let ruleset: Ruleset = serde_json::from_str(&ruleset).unwrap();

        // Should always pass (matches no rule)
        for _ in 0..1000 {
            let req = Request::builder().method(Method::OPTIONS).body("").unwrap();
            assert_eq!(ruleset.evaluate_request(&req), Decision::Pass);
        }

        // Should always block
        for _ in 0..1000 {
            let req = Request::builder().method(Method::DELETE).body("").unwrap();
            assert_eq!(
                ruleset.evaluate_request(&req),
                Decision::Block(StatusCode::FORBIDDEN)
            );
        }

        // 10 should go through, the rest throttled
        for _ in 0..10 {
            let req = Request::builder()
                .method(Method::GET)
                .version(Version::HTTP_2)
                .uri("https://foo/bar")
                .body("")
                .unwrap();
            assert_eq!(ruleset.evaluate_request(&req), Decision::Pass);
        }

        let req = Request::builder()
            .method(Method::GET)
            .version(Version::HTTP_2)
            .uri("https://foo/bar")
            .body("")
            .unwrap();

        let r = ruleset.evaluate_request(&req);
        match r {
            Decision::Throttle(v) => {
                assert!(v >= Duration::from_secs(359) && v <= Duration::from_secs(360))
            }
            _ => unreachable!(),
        }

        for _ in 0..1000 {
            let req = Request::builder()
                .method(Method::GET)
                .version(Version::HTTP_2)
                .uri("https://foo/bar")
                .body("")
                .unwrap();
            assert!(matches!(
                ruleset.evaluate_request(&req),
                Decision::Throttle(_)
            ));
        }
    }

    #[test]
    fn test_ruleset_evaluate_response() {
        let probe_req = Request::builder().method(Method::POST).body(()).unwrap();
        let probe_resp = Response::builder().status(200).body("").unwrap();

        // Neither field set, or a present-but-empty responses field: both
        // fall through to Decision::Pass from within evaluate_response
        // itself.
        let empty = Ruleset {
            requests: None,
            responses: None,
        };
        assert_eq!(
            empty.evaluate_response(&probe_req, &probe_resp),
            Decision::Pass
        );

        let empty_vec = Ruleset {
            requests: None,
            responses: Some(vec![]),
        };
        assert_eq!(
            empty_vec.evaluate_response(&probe_req, &probe_resp),
            Decision::Pass
        );

        // An earlier rule with an explicit `pass` action stops the scan
        // before a later, also-matching, blocking rule is considered.
        let ruleset: Ruleset = serde_json::from_str(
            &json!({
                "responses": [
                { "match_resp": { "status": ["200"] }, "action": "pass" },
                { "match_resp": { "status": ["200"] }, "action": "block:403" }
                ]
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            ruleset.evaluate_response(&probe_req, &probe_resp),
            Decision::Pass
        );

        let ruleset = json!({
            "responses": [
            {
                "match_req": {
                    "methods": ["OPTIONS"],
                },
                "match_resp": {
                    "status": ["100-200", "400-499", "599"],
                },
                "action": "block:499",
            },
            {
                "match_resp": {
                    "status": ["100-200", "400-499", "599"],
                },
                "action": "block:451",
            },
            {
                "match_resp": {
                    "status": ["500"],
                    "headers": [{
                        "name": "foo",
                        "value": "bar.*",
                    }]
                },
                "action": "block:401",
            }]
        })
        .to_string();
        let ruleset: Ruleset = serde_json::from_str(&ruleset).unwrap();

        let req = Request::builder().method(Method::POST).body(()).unwrap();

        let resp = Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .body("")
            .unwrap();

        // Should always pass
        for _ in 0..1000 {
            assert_eq!(ruleset.evaluate_response(&req, &resp), Decision::Pass);
        }

        // Should always block with 451
        for _ in 0..1000 {
            let resp = Response::builder().status(StatusCode::OK).body("").unwrap();
            assert_eq!(
                ruleset.evaluate_response(&req, &resp),
                Decision::Block(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS)
            );
        }

        // Should always block with 499 -- first-match-wins: this request
        // also matches rule 2 (451), but rule 1 (OPTIONS-only) comes first.
        let req = Request::builder().method(Method::OPTIONS).body(()).unwrap();

        for _ in 0..1000 {
            let resp = Response::builder().status(StatusCode::OK).body("").unwrap();
            assert_eq!(
                ruleset.evaluate_response(&req, &resp),
                Decision::Block(StatusCode::from_u16(499).unwrap())
            );
        }

        // Should always block with 401
        let resp = Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .header("foo", "bardead")
            .body("")
            .unwrap();

        for _ in 0..1000 {
            assert_eq!(
                ruleset.evaluate_response(&req, &resp),
                Decision::Block(StatusCode::UNAUTHORIZED)
            );
        }
    }

    #[tokio::test]
    async fn test_waflayer() {
        use axum::routing::get;

        let ruleset = Ruleset::default();
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(ruleset)),
            None,
            Duration::ZERO,
            false,
        );

        let ruleset = r#"
        requests:
        - action: block:451
          match:
            methods:
            - OPTIONS
            - GET
            headers:
            - name: foo
              regex: ^bar.*$
        "#;

        assert!(layer.set_ruleset(parse_ruleset(ruleset.as_bytes()).unwrap()));
        assert!(!layer.set_ruleset(parse_ruleset(ruleset.as_bytes()).unwrap()));

        let mut router = Router::new()
            .route("/", get(|| async { "foo" }).options(|| async { "bar" }))
            .layer(layer);

        // Should block
        let req = Request::builder()
            .method(Method::OPTIONS)
            .header("foo", "barfuss")
            .body(Body::empty())
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);

        let req = Request::builder()
            .method(Method::GET)
            .header("foo", "barfuss")
            .body(Body::empty())
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);

        // Should pass
        let req = Request::builder()
            .method(Method::OPTIONS)
            .body(Body::empty())
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_waf_fast_path_empty_ruleset() {
        use axum::routing::get;

        // With an empty ruleset, the Waf service should take its fast path
        // and call straight through to the inner handler.
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(Ruleset::default())),
            None,
            Duration::ZERO,
            false,
        );
        let mut router = Router::new()
            .route("/", get(|| async { (StatusCode::IM_A_TEAPOT, "hi") }))
            .layer(layer);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Body::empty())
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::IM_A_TEAPOT);
    }

    #[tokio::test]
    async fn test_waf_blocks_via_response_rule() {
        use axum::routing::get;

        // A response-side rule must call through to the inner handler
        // first, then evaluate (and can override) its actual response.
        let ruleset = parse_ruleset(
            b"responses:\n- match_resp:\n    status: [\"404\"]\n  action: block:451\n",
        )
        .unwrap();
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(ruleset)),
            None,
            Duration::ZERO,
            false,
        );

        let mut router = Router::new()
            .route("/", get(|| async { StatusCode::NOT_FOUND }))
            .layer(layer);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Body::empty())
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    }

    #[test]
    fn test_waflayer_new_from_cli() {
        let cli = |api: bool, url: Option<&str>, file: Option<&str>, fail_open| WafCli {
            waf_enable: true,
            waf_api: api,
            waf_url: url.map(|x| Url::parse(x).unwrap()),
            waf_file: file.map(PathBuf::from),
            waf_interval: Duration::from_secs(1),
            waf_fail_open: fail_open,
        };

        // API only -> no fetcher, passes requests until the rules are posted by default:
        // the update endpoint can be behind the WAF
        let layer = WafLayer::new_from_cli(&cli(true, None, None, None), None).unwrap();
        assert!(layer.fetcher.is_none());
        // Nothing is loaded at start
        assert!(!layer.is_loaded());
        assert!(layer.fail_open);
        let layer = WafLayer::new_from_cli(&cli(true, None, None, Some(false)), None).unwrap();
        assert!(!layer.fail_open);

        // File source -> file fetcher, no HTTP client needed, rejects requests by default
        let file = Some("/tmp/does-not-need-to-exist.yaml");
        let layer = WafLayer::new_from_cli(&cli(false, None, file, None), None).unwrap();
        assert!(layer.fetcher.is_some());
        assert!(!layer.is_loaded());
        assert!(!layer.fail_open);
        let layer = WafLayer::new_from_cli(&cli(false, None, file, Some(true)), None).unwrap();
        assert!(layer.fail_open);

        // URL source without an HTTP client -> error
        let cli = cli(false, Some("http://example.com/waf"), None, None);
        assert!(WafLayer::new_from_cli(&cli, None).is_err());

        // URL source with an HTTP client -> URL fetcher, rejects requests by default
        let client: Arc<dyn Client> = Arc::new(MockClient::new());
        let layer = WafLayer::new_from_cli(&cli, Some(client)).unwrap();
        assert!(layer.fetcher.is_some());
        assert!(!layer.fail_open);
    }

    #[test]
    fn test_waf_cli_fail_open() {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            waf: WafCli,
        }

        let parse = |args: &[&str]| {
            <Cli as clap::Parser>::try_parse_from(
                ["test", "--waf-enable", "--waf-api"].iter().chain(args),
            )
            .unwrap()
            .waf
            .waf_fail_open
        };

        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["--waf-fail-open"]), Some(true));
        assert_eq!(parse(&["--waf-fail-open=true"]), Some(true));
        assert_eq!(parse(&["--waf-fail-open=false"]), Some(false));
    }

    struct OkFetcher(&'static [u8]);

    #[async_trait]
    impl FetchesRuleset for OkFetcher {
        async fn fetch_rules(&self) -> Result<Ruleset, Error> {
            parse_ruleset(self.0)
        }
    }

    struct ErrFetcher;

    #[async_trait]
    impl FetchesRuleset for ErrFetcher {
        async fn fetch_rules(&self) -> Result<Ruleset, Error> {
            Err(anyhow!("boom").into())
        }
    }

    struct CountingFetcher(Arc<AtomicUsize>);

    #[async_trait]
    impl FetchesRuleset for CountingFetcher {
        async fn fetch_rules(&self) -> Result<Ruleset, Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(anyhow!("no-op").into())
        }
    }

    #[tokio::test]
    async fn test_waflayer_update_ruleset() {
        // No fetcher configured -> no-op
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::empty()),
            None,
            Duration::ZERO,
            false,
        );
        layer.update_ruleset().await;
        assert!(!layer.is_loaded());

        // Fetch error -> no-op, still nothing loaded
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::empty()),
            Some(Arc::new(ErrFetcher) as Arc<dyn FetchesRuleset>),
            Duration::ZERO,
            false,
        );
        layer.update_ruleset().await;
        assert!(!layer.is_loaded());

        // Fetch error -> no-op, the current ruleset is kept
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(Ruleset::default())),
            Some(Arc::new(ErrFetcher) as Arc<dyn FetchesRuleset>),
            Duration::ZERO,
            false,
        );
        layer.update_ruleset().await;
        assert_eq!(
            layer.ruleset.load_full(),
            Some(Arc::new(Ruleset::default()))
        );

        // Fetch success -> ruleset applied
        let yaml: &'static [u8] = b"requests:\n- action: block:403\n  match: {}\n";
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(Ruleset::default())),
            Some(Arc::new(OkFetcher(yaml)) as Arc<dyn FetchesRuleset>),
            Duration::ZERO,
            false,
        );
        layer.update_ruleset().await;
        assert!(layer.is_loaded());
        assert_ne!(
            layer.ruleset.load_full(),
            Some(Arc::new(Ruleset::default()))
        );

        // An empty ruleset counts as loaded too
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::empty()),
            Some(Arc::new(OkFetcher(b"{}")) as Arc<dyn FetchesRuleset>),
            Duration::ZERO,
            false,
        );
        layer.update_ruleset().await;
        assert!(layer.is_loaded());
    }

    #[tokio::test]
    async fn test_waflayer_load_ruleset() {
        // No source to load from
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::empty()),
            None,
            Duration::ZERO,
            false,
        );
        assert!(layer.load_ruleset().await.is_err());
        assert!(!layer.is_loaded());

        // Load failure is reported
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::empty()),
            Some(Arc::new(ErrFetcher) as Arc<dyn FetchesRuleset>),
            Duration::ZERO,
            false,
        );
        assert!(layer.load_ruleset().await.is_err());
        assert!(!layer.is_loaded());

        // Success, then no change
        let yaml: &'static [u8] = b"requests:\n- action: block:403\n  match: {}\n";
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::empty()),
            Some(Arc::new(OkFetcher(yaml)) as Arc<dyn FetchesRuleset>),
            Duration::ZERO,
            false,
        );
        assert!(layer.load_ruleset().await.unwrap());
        assert!(layer.is_loaded());
        assert!(!layer.load_ruleset().await.unwrap());
    }

    async fn call_waf(layer: WafLayer) -> StatusCode {
        use axum::routing::get;

        let mut router = Router::new()
            .route("/", get(|| async { StatusCode::IM_A_TEAPOT }))
            .layer(layer);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Body::empty())
            .unwrap();
        router.call(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn test_waf_fails_closed_until_loaded() {
        for (api, file, fail_open) in [
            // API source, explicitly: nothing until the rules are posted
            (true, None, Some(false)),
            // Missing file, by default
            (
                false,
                Some(PathBuf::from("/nonexistent/path/does-not-exist.yaml")),
                None,
            ),
        ] {
            let cli = WafCli {
                waf_enable: true,
                waf_api: api,
                waf_url: None,
                waf_file: file,
                waf_interval: Duration::from_secs(1),
                waf_fail_open: fail_open,
            };
            let layer = WafLayer::new_from_cli(&cli, None).unwrap();
            layer.update_ruleset().await;
            assert!(!layer.is_loaded());

            // No request is passed unfiltered
            assert_eq!(
                call_waf(layer.clone()).await,
                StatusCode::SERVICE_UNAVAILABLE
            );

            // Once a ruleset is loaded, the requests are evaluated against it
            assert!(layer.set_ruleset(Ruleset::default()));
            assert_eq!(call_waf(layer.clone()).await, StatusCode::IM_A_TEAPOT);
            assert!(layer.set_ruleset(
                parse_ruleset(b"requests:\n- action: block:451\n  match: {}\n").unwrap()
            ));
            assert_eq!(
                call_waf(layer.clone()).await,
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
            );
        }

        // Unparsable file
        let mut file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, b"requests:\n- action: foo\n  match: {}\n").unwrap();
        let cli = WafCli {
            waf_enable: true,
            waf_api: false,
            waf_url: None,
            waf_file: Some(file.path().to_path_buf()),
            waf_interval: Duration::from_secs(1),
            waf_fail_open: None,
        };
        let layer = WafLayer::new_from_cli(&cli, None).unwrap();
        layer.update_ruleset().await;
        assert!(!layer.is_loaded());
        assert_eq!(call_waf(layer).await, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn test_waf_fail_open_until_loaded() {
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::empty()),
            Some(Arc::new(ErrFetcher) as Arc<dyn FetchesRuleset>),
            Duration::ZERO,
            true,
        );
        layer.update_ruleset().await;
        assert!(!layer.is_loaded());

        // Explicitly configured to pass requests unfiltered
        assert_eq!(call_waf(layer.clone()).await, StatusCode::IM_A_TEAPOT);

        // Rules apply once loaded
        assert!(
            layer.set_ruleset(
                parse_ruleset(b"requests:\n- action: block:451\n  match: {}\n").unwrap()
            )
        );
        assert_eq!(
            call_waf(layer).await,
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
        );
    }

    #[tokio::test]
    async fn test_waflayer_run_ticks_and_cancels() {
        let counter = Arc::new(AtomicUsize::new(0));
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(Ruleset::default())),
            Some(Arc::new(CountingFetcher(counter.clone())) as Arc<dyn FetchesRuleset>),
            Duration::from_millis(5),
            false,
        );

        let token = CancellationToken::new();
        let task = tokio::spawn({
            let token = token.clone();
            async move { layer.run(token).await }
        });

        // Wait until the background loop has ticked at least once
        let mut ticked = false;
        for _ in 0..200 {
            if counter.load(Ordering::SeqCst) > 0 {
                ticked = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(ticked, "run() never invoked the fetcher");

        token.cancel();
        let res = tokio::time::timeout(Duration::from_secs(1), task).await;
        assert!(
            res.is_ok(),
            "run() did not terminate promptly after cancellation"
        );
    }

    #[tokio::test]
    async fn test_ruleset_fetcher_file() {
        use std::io::Write;

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"requests:\n- action: block:403\n  match: {}\n")
            .unwrap();

        let fetcher = RulesetFetcherFile {
            path: file.path().to_path_buf(),
        };
        let ruleset = fetcher.fetch_rules().await.unwrap();
        assert!(!ruleset.is_empty());

        let fetcher = RulesetFetcherFile {
            path: PathBuf::from("/nonexistent/path/does-not-exist.yaml"),
        };
        assert!(fetcher.fetch_rules().await.is_err());
    }

    #[tokio::test]
    async fn test_ruleset_fetcher_url() {
        let mut mock = MockClient::new();
        mock.expect_execute().returning(|_req| {
            let resp: reqwest::Response =
                Response::new("requests:\n- action: block:403\n  match: {}\n".to_string()).into();
            Ok(resp)
        });

        let fetcher = RulesetFetcherUrl {
            http_client: Arc::new(mock),
            url: Url::parse("http://example.com/waf.yaml").unwrap(),
        };
        let ruleset = fetcher.fetch_rules().await.unwrap();
        assert!(!ruleset.is_empty());
    }

    #[tokio::test]
    async fn test_ruleset_fetcher_url_error_status() {
        // Unknown fields are refused, so that error responses don't parse as an empty ruleset
        assert!(parse_ruleset(br#"{"error":"unavailable"}"#).is_err());
        assert!(parse_ruleset(b"error: unavailable\n").is_err());
        assert!(parse_ruleset(b"{}").unwrap().is_empty());
        assert!(parse_ruleset(b"requests: []\n").unwrap().is_empty());

        // Error responses: with an error body and an error or a success status,
        // and with an error status and a body that parses as an empty ruleset
        for (status, body) in [
            (
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"unavailable"}"#,
            ),
            (StatusCode::OK, r#"{"error":"unavailable"}"#),
            (StatusCode::SERVICE_UNAVAILABLE, "{}"),
            (StatusCode::NOT_FOUND, "requests: []\n"),
        ] {
            let mut mock = MockClient::new();
            mock.expect_execute().returning(move |_req| {
                let resp: reqwest::Response = Response::builder()
                    .status(status)
                    .body(body.to_string())
                    .unwrap()
                    .into();
                Ok(resp)
            });

            let fetcher: Arc<dyn FetchesRuleset> = Arc::new(RulesetFetcherUrl {
                http_client: Arc::new(mock),
                url: Url::parse("http://example.com/waf.yaml").unwrap(),
            });
            assert!(fetcher.fetch_rules().await.is_err(), "{status}");

            // Not loaded: requests stay rejected
            let layer = WafLayer::new(
                Arc::new(ArcSwapOption::empty()),
                Some(fetcher.clone()),
                Duration::ZERO,
                false,
            );
            layer.update_ruleset().await;
            assert!(!layer.is_loaded(), "{status}");

            // Loaded: the current ruleset is kept
            let ruleset = parse_ruleset(b"requests:\n- action: block:403\n  match: {}\n").unwrap();
            let layer = WafLayer::new(
                Arc::new(ArcSwapOption::from_pointee(ruleset)),
                Some(fetcher),
                Duration::ZERO,
                false,
            );
            layer.update_ruleset().await;
            assert!(!layer.ruleset.load_full().unwrap().is_empty(), "{status}");
        }
    }

    #[tokio::test]
    async fn test_api_handler() {
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(Ruleset::default())),
            None,
            Duration::ZERO,
            false,
        );

        // Invalid body -> 400
        let resp = api_handler(
            State(layer.clone()),
            Bytes::from_static(b"{not valid at all"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Valid body -> ruleset updated
        let yaml = b"requests:\n- action: block:403\n  match: {}\n";
        let resp = api_handler(State(layer.clone()), Bytes::from_static(yaml)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"Ruleset updated\n");

        // Invalid ruleset -> 400 with the reason on a single line, and the ruleset is kept
        let resp = api_handler(
            State(layer.clone()),
            Bytes::from_static(b"requests:\n- match:\n  action: block\n"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(
            body.starts_with(
                "Unable to parse ruleset: unable to parse ruleset as YAML: expected mapping start"
            ),
            "{body}"
        );
        assert!(!body.contains('\n'), "{body}");
        assert_eq!(
            layer.ruleset.load_full(),
            Some(Arc::new(parse_ruleset(yaml).unwrap()))
        );

        // Same body again -> reports no change
        let resp = api_handler(State(layer.clone()), Bytes::from_static(yaml)).await;
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"Ruleset is the same, not updated\n");
    }

    #[tokio::test]
    async fn test_create_router() {
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(Ruleset::default())),
            None,
            Duration::ZERO,
            false,
        );
        let mut router: Router = create_router(layer);

        let yaml = b"requests:\n- action: block:403\n  match: {}\n";
        let req = Request::builder()
            .method(Method::POST)
            .uri("/update")
            .body(Body::from(yaml.to_vec()))
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

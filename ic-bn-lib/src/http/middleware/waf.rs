use std::{
    borrow::Cow,
    fmt,
    iter::once,
    net::IpAddr,
    num::NonZeroU32,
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
use clap::Args;
use futures::future::BoxFuture;
use governor::{
    Quota, RateLimiter,
    clock::{Clock, DefaultClock},
    state::{InMemoryState, NotKeyed},
};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode,
    header::{HOST, RETRY_AFTER},
};
use humantime::parse_duration;
use itertools::Itertools;
use regex::Regex;
use regex_syntax::hir::{Class, Hir, HirKind};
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
        middleware::{
            RemoteAddr,
            rate_limiter::{
                BoundedStateStore, GovRateLimiter, MAX_KEYS, ip_rate_limit_key, sweep_if_due,
            },
        },
    },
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

    /// URL where to fetch WAF rules.
    /// Conflicts with `waf_api` and `waf_file`.
    #[clap(env, long, group = "waf_input")]
    pub waf_url: Option<Url>,

    /// File from which to load WAF rules.
    /// Conflicts with `waf_api` and `waf_url`.
    #[clap(env, long, group = "waf_input")]
    pub waf_file: Option<PathBuf>,

    /// Interval at which to fetch the rules from the file or URL.
    #[clap(env, long, value_parser = parse_duration, default_value = "10s")]
    pub waf_interval: Duration,

    /// Pass requests unfiltered while no ruleset has been loaded yet.
    /// That is the case after start-up until the first ruleset is loaded from the file or URL,
    /// or posted to the API. By default such requests are rejected with
    /// `503 Service Unavailable` instead.
    #[clap(env, long)]
    pub waf_fail_open: bool,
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

/// Matches headers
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
        if name != self.name {
            return false;
        }

        // Header values can contain any bytes except control characters, so they're not
        // always valid strings. Decode them lossily (invalid UTF-8 sequences become U+FFFD)
        // instead of skipping them, otherwise adding a single byte >= 0x80 to the value
        // would make the rule not match.
        self.regex
            .is_match(&String::from_utf8_lossy(value.as_bytes()))
    }

    /// Check if the header map matches
    pub fn evaluate_headermap(&self, map: &HeaderMap) -> bool {
        map.iter().any(|(name, value)| self.evaluate(name, value))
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

/// Returns `true` if the class matches the given ASCII character
fn class_has(class: &Class, b: u8) -> bool {
    match class {
        Class::Unicode(v) => v
            .ranges()
            .iter()
            .any(|r| (r.start()..=r.end()).contains(&char::from(b))),
        Class::Bytes(v) => v
            .ranges()
            .iter()
            .any(|r| (r.start()..=r.end()).contains(&b)),
    }
}

/// Returns `true` if the class matches less than a half of the printable ASCII characters.
///
/// Such a class lists the characters that the rule is meant for (like `[?&]`),
/// unlike the broad ones (like `.` or `[^/]`), which match whatever is there.
fn class_is_narrow(class: &Class) -> bool {
    (0x20..=0x7e).filter(|&b| class_has(class, b)).count() < 48
}

/// Returns `true` if a mandatory part of the regex is dead, i.e. it's a literal or a class
/// for which the respective predicate returns `true`.
///
/// Optional parts are skipped: they can be dead without breaking the rest of the regex,
/// e.g. `^/admin(\?.*)?$` still matches `/admin`.
fn regex_has_dead_part(
    re: &Regex,
    literal: impl Fn(&[u8]) -> bool + Copy,
    class: impl Fn(&Class) -> bool + Copy,
) -> bool {
    fn walk(
        h: &Hir,
        literal: impl Fn(&[u8]) -> bool + Copy,
        class: impl Fn(&Class) -> bool + Copy,
    ) -> bool {
        match h.kind() {
            HirKind::Literal(v) => literal(&v.0),
            HirKind::Class(v) => class(v),
            HirKind::Empty | HirKind::Look(_) => false,
            HirKind::Repetition(v) => v.min > 0 && walk(&v.sub, literal, class),
            HirKind::Capture(v) => walk(&v.sub, literal, class),
            HirKind::Concat(v) | HirKind::Alternation(v) => {
                v.iter().any(|x| walk(x, literal, class))
            }
        }
    }

    // The regex is already compiled, so it parses
    regex_syntax::parse(re.as_str()).is_ok_and(|x| walk(&x, literal, class))
}

/// Returns `true` if the literal can never be a part of a normalized path (see `normalize_path`)
fn is_dead_path_literal(v: &[u8]) -> bool {
    let hex = |b: u8| (b as char).to_digit(16).map(|x| x as u8);

    // The query & the fragment aren't a part of the path
    v.iter().any(|x| matches!(x, b'?' | b'#'))
        // Repeated slashes are merged
        || v.windows(2).any(|x| x == b"//")
        // Dot-segments are resolved
        || v.windows(3).any(|x| x == b"/./")
        || v.windows(4).any(|x| x == b"/../")
        // Percent-encoded unreserved characters are decoded, the hex digits are uppercased
        || v.windows(3).any(|x| {
            x[0] == b'%'
                && match (hex(x[1]), hex(x[2])) {
                    (Some(hi), Some(lo)) => {
                        is_unreserved((hi << 4) | lo)
                            || x[1].is_ascii_lowercase()
                            || x[2].is_ascii_lowercase()
                    }
                    _ => false,
                }
        })
}

/// Returns `true` if the class can only match the characters that a normalized path
/// never contains (see `is_dead_path_literal`)
fn is_dead_path_class(v: &Class) -> bool {
    class_is_narrow(v) && (class_has(v, b'?') || class_has(v, b'#'))
}

/// Returns `true` if the literal can never be a part of a canonical host (see `canonical_host`)
fn is_dead_host_literal(v: &[u8]) -> bool {
    // The host is lowercased, the IPv6 brackets are removed
    if v.iter()
        .any(|x| x.is_ascii_uppercase() || matches!(x, b'[' | b']'))
    {
        return true;
    }

    // The port is removed, so only IPv6 addresses have colons. These consist of hex digits,
    // with an optional IPv4 address at the end. Anything else with a colon was a port.
    v.iter().rposition(|x| *x == b':').is_some_and(|i| {
        v[..i].contains(&b'.')
            || v.iter()
                .any(|x| !(x.is_ascii_hexdigit() || matches!(x, b':' | b'.')))
    })
}

/// Returns `true` if the class can only match the uppercase letters, which a canonical host
/// never contains. Classes that match the lowercase letters too (`[A-Za-z]`) are fine.
fn is_dead_host_class(v: &Class) -> bool {
    class_is_narrow(v)
        && (b'A'..=b'Z').any(|x| class_has(v, x) && !class_has(v, x.to_ascii_lowercase()))
}

/// Returns `true` if the path has dot-segments (`.` or `..`) in any spelling.
///
/// That's any spelling a router or a backend could resolve: also when they're percent-encoded,
/// or when the slashes around them are (`%2F`), or when they're separated by backslashes.
/// Such paths can't be matched unambiguously, since the different consumers resolve them
/// differently, or not at all.
pub fn has_dot_segments(path: &str) -> bool {
    let is_dot_segment = |x: &[u8]| x == b"." || x == b"..";
    let is_separator = |x: &u8| *x == b'/' || *x == b'\\';

    if !path.contains('%') {
        // Nothing to decode
        return path.contains('.') && path.as_bytes().split(is_separator).any(is_dot_segment);
    }

    let hex = |b: u8| (b as char).to_digit(16).map(|x| x as u8);
    let b = path.as_bytes();
    let mut decoded = Vec::with_capacity(b.len());

    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            decoded.push((hi << 4) | lo);
            i += 3;
            continue;
        }

        decoded.push(b[i]);
        i += 1;
    }

    decoded.split(is_separator).any(is_dot_segment)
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

/// Returns the textual values of all the headers with the given name
fn header_values<'a>(
    map: &'a HeaderMap,
    name: &HeaderName,
) -> impl Iterator<Item = &'a str> + use<'a> {
    map.get_all(name)
        .into_iter()
        .filter_map(|x| x.to_str().ok())
}

/// Returns all the hosts that the request names, canonicalized like `canonical_host` does it:
/// the one it's routed by first, then each of the `X-Forwarded-Host` values,
/// the URI authority and each of the `Host` values.
///
/// The router uses only the first one, but the requests are proxied with all of them,
/// and the backends can pick another one: e.g. route by the `Host` header.
fn request_hosts<T>(req: &Request<T>) -> impl Iterator<Item = Cow<'_, str>> {
    let forwarded = header_values(req.headers(), &X_FORWARDED_HOST)
        // Could be a list, the proxies pick either the first or the last element
        .flat_map(|x| x.split(','))
        .map(str::trim);

    once(extract_authority(req).unwrap_or_default())
        .chain(
            forwarded
                .chain(req.uri().authority().map(|x| x.host()))
                .chain(header_values(req.headers(), &HOST))
                .filter_map(extract_host),
        )
        .map(canonicalize_host)
}

/// Matches against HTTP requests
#[serde_as]
#[derive(Debug, Clone, Deserialize)]
pub struct RequestMatcher {
    /// Matched against the host that the request is routed by (see `extract_authority`),
    /// lowercased and without the port and the trailing dot.
    ///
    /// For the rules that block or rate-limit it's enough that any of the hosts that the
    /// request names matches (see `request_hosts`), since a backend behind a proxy could use
    /// a different one than the router, e.g. the `Host` header instead of `X-Forwarded-Host`.
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub host: Option<Regex>,
    /// Matched against the normalized path (see `normalize_path`), without the query.
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub path: Option<Regex>,
    /// Matched against the raw query string, without the leading `?`.
    /// Requests without a query are matched as an empty string.
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub query: Option<Regex>,
    #[serde_as(as = "Option<Vec<DisplayFromStr>>")]
    pub methods: Option<Vec<Method>>,
    pub headers: Option<Vec<HeaderMatcher>>,
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub country_code: Option<Regex>,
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
    }
}
impl Eq for RequestMatcher {}

impl RequestMatcher {
    /// Check if the request matches.
    /// The host is matched against the one that the request is routed by.
    pub fn evaluate<T>(&self, req: &Request<T>) -> bool {
        self.evaluate_hosts(req, false)
    }

    /// Check if the request matches.
    /// The host matches if any of the hosts that the request names matches (see `request_hosts`).
    pub fn evaluate_any_host<T>(&self, req: &Request<T>) -> bool {
        self.evaluate_hosts(req, true)
    }

    fn evaluate_hosts<T>(&self, req: &Request<T>, any_host: bool) -> bool {
        // Check if host matches.
        // Use the same host that the request is routed by (or any host that it names),
        // otherwise the WAF could evaluate a different host than the one it's served for.
        if let Some(v) = &self.host {
            let matched = if any_host {
                request_hosts(req).any(|x| v.is_match(&x))
            } else {
                v.is_match(&canonical_host(req))
            };

            if !matched {
                return false;
            }
        }

        // Check if path matches
        if let Some(v) = &self.path
            && !v.is_match(&normalize_path(req.uri().path()))
        {
            return false;
        }

        // Check if query matches
        if let Some(v) = &self.query
            && !v.is_match(req.uri().query().unwrap_or_default())
        {
            return false;
        }

        // Check if country code matches
        if let Some(v) = &self.country_code {
            // If country code matching is requested,
            // but no CountryCode is in the request - then we fail the match
            let Some(country_code) = req.extensions().get::<CountryCode>() else {
                return false;
            };

            if !v.is_match(country_code) {
                return false;
            }
        }

        // Check if any methods match
        if let Some(v) = &self.methods
            && !v.iter().contains(req.method())
        {
            return false;
        }

        // Check that all of header rules match
        if let Some(v) = &self.headers
            && !v.iter().all(|rule| rule.evaluate_headermap(req.headers()))
        {
            return false;
        }

        // Empty rule matches anything
        true
    }
}

/// Matches against HTTP responses
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ResponseMatcher {
    pub headers: Option<Vec<HeaderMatcher>>,
    pub status: Option<Vec<StatusRange>>,
}

impl ResponseMatcher {
    /// Check if the response matches
    pub fn evaluate<T>(&self, req: &Response<T>) -> bool {
        // Check status codes
        if let Some(v) = &self.status
            && !v.iter().any(|x| x.evaluate(req.status()))
        {
            return false;
        }

        // Check that all of header rules match
        if let Some(v) = &self.headers
            && !v.iter().all(|rule| rule.evaluate_headermap(req.headers()))
        {
            return false;
        }

        // Empty rule matches anything
        true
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
/// usage does not grow with the number of distinct addresses seen.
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
}

impl<C: Clock + Send + Sync + 'static> PerIpLimiter<C> {
    fn with_clock(quota: Quota, clock: C, max_keys: usize) -> Self {
        let limiter = Arc::new(GovRateLimiter::new(
            quota,
            BoundedStateStore::new(max_keys),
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
        sweep_if_due(&self.limiter, &self.last_cleanup, self.max_keys);

        self.limiter
            .check_key(&ip_rate_limit_key(ip))
            .map_err(|e| e.wait_time_from(self.limiter.clock().now()))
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

        Ok(match typ {
            "global" => Self::Global(quota, RateLimiter::direct(quota)),
            "per_ip" => Self::PerIp(quota, PerIpLimiter::new(quota)),
            _ => return Err(anyhow!("unknown rate limiter type {typ}").into()),
        })
    }
}

impl PartialEq for RateLimitType {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Global(q1, _), Self::Global(q2, _)) => q1 == q2,
            (Self::PerIp(q1, _), Self::PerIp(q2, _)) => q1 == q2,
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
        // Restrictive rules apply if any of the hosts matches, see `RequestMatcher::host`.
        // Passing rules only for the host that the request is routed by,
        // otherwise e.g. a `Host` header could exempt a request routed to another host.
        let matched = if matches!(self.action, RequestAction::Pass) {
            self.matcher.evaluate(req)
        } else {
            self.matcher.evaluate_any_host(req)
        };

        if !matched {
            return None;
        }

        Some(match &self.action {
            RequestAction::Pass => Decision::Pass,
            RequestAction::Block(v) => Decision::Block(*v),
            RequestAction::RateLimit(v) => match v.allowed(req) {
                RateLimitDecision::Pass => Decision::Pass,
                RateLimitDecision::Throttle(v) => Decision::Throttle(v),
            },
        })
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
        // Same as for the request rules
        if let Some(v) = &self.matcher_req
            && !(if matches!(self.action, ResponseAction::Pass) {
                v.evaluate(req)
            } else {
                v.evaluate_any_host(req)
            })
        {
            return None;
        }

        if !self.matcher.evaluate(resp) {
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

    /// Returns `true` if any of the rules matches on the path
    fn has_path_rules(&self) -> bool {
        self.request_matchers().any(|x| x.path.is_some())
    }

    /// Checks for the patterns with parts that can never match the canonicalized path & host,
    /// so that the rules using them aren't disabled silently, fully or partially.
    /// `WafLayer::set_ruleset` refuses the rulesets that fail this check.
    pub fn validate(&self) -> Result<(), Error> {
        for m in self.request_matchers() {
            if let Some(v) = &m.path
                && regex_has_dead_part(v, is_dead_path_literal, is_dead_path_class)
            {
                return Err(anyhow!(
                    "path regex '{v}' has a part that the path never contains: \
                    the path is matched normalized (no repeated slashes or dot-segments, \
                    only the reserved characters percent-encoded, with uppercase hex digits) \
                    and without the query, use the 'query' matcher for it"
                )
                .into());
            }

            if let Some(v) = &m.host
                && regex_has_dead_part(v, is_dead_host_literal, is_dead_host_class)
            {
                return Err(anyhow!(
                    "host regex '{v}' has a part that the host never contains: \
                    the host is matched lowercased, without the port and the IPv6 brackets"
                )
                .into());
            }
        }

        Ok(())
    }

    /// Evaluate given request against ruleset
    fn evaluate_request<B>(&self, req: &Request<B>) -> Decision {
        // Paths with dot-segments can't be matched unambiguously: the router and the backends
        // get the original path and may resolve them differently, or not at all.
        // So reject them if any rule depends on the path.
        if has_dot_segments(req.uri().path()) && self.has_path_rules() {
            return Decision::Block(StatusCode::BAD_REQUEST);
        }

        let Some(v) = &self.requests else {
            return Decision::Pass;
        };

        v.iter()
            .find_map(|x| x.evaluate(req))
            .unwrap_or(Decision::Pass)
    }

    /// Evaluate given request parts & response against ruleset
    fn evaluate_response<B1, B2>(&self, req: &Request<B1>, resp: &Response<B2>) -> Decision {
        let Some(v) = &self.responses else {
            return Decision::Pass;
        };

        v.iter()
            .find_map(|x| x.evaluate(req, resp))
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

fn parse_ruleset(data: &[u8]) -> Result<Ruleset, Error> {
    let ruleset: Ruleset = serde_json::from_slice(data)
        .context("unable to parse ruleset as JSON")
        .or_else(|_| serde_yaml_ng::from_slice(data))
        .context("unable to parse ruleset as YAML")?;

    Ok(ruleset)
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
/// Supports JSON and YAML.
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

    match state.set_ruleset(ruleset) {
        Ok(true) => {
            warn!("WAF: Ruleset updated over API");
            "Ruleset updated\n".into_response()
        }
        Ok(false) => "Ruleset is the same, not updated\n".into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, format!("{e:#}")).into_response(),
    }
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

        Ok(Self {
            // No ruleset until the first one is loaded
            ruleset: Arc::new(ArcSwapOption::empty()),
            fetcher,
            interval: cli.waf_interval,
            fail_open: cli.waf_fail_open,
        })
    }

    /// Updates the ruleset, but only if the new ruleset is different.
    /// Returns `true` if the ruleset was changed, or an error if it's invalid
    /// (see `Ruleset::validate`), in which case the current one is kept.
    pub fn set_ruleset(&self, new: Ruleset) -> Result<bool, Error> {
        // Check if the new ruleset is different
        if self.ruleset.load().as_deref() == Some(&new) {
            return Ok(false);
        }

        new.validate().context("invalid ruleset")?;
        self.ruleset.store(Some(Arc::new(new)));
        Ok(true)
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
        self.set_ruleset(ruleset)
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
                _ = interval.tick() => self.update_ruleset().await,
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
        hval, regex,
    };

    use super::*;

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
            // over the `Host` header, like in routing
            let req = Request::builder()
                .version(http_ver)
                .header("host", "lala")
                .uri("https://other/foo")
                .body("")
                .unwrap();
            assert!(!rule.evaluate(&req));

            let req = Request::builder()
                .version(http_ver)
                .header("host", "other")
                .uri("https://lala/foo")
                .body("")
                .unwrap();
            assert!(rule.evaluate(&req));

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
    fn test_rule_host_sources() {
        let rule = |action| RequestRule {
            matcher: RequestMatcher {
                host: Some(regex!(r"^admin\.example\.com$")),
                path: None,
                query: None,
                methods: None,
                headers: None,
                country_code: None,
            },
            action,
        };
        let block = rule(RequestAction::Block(StatusCode::FORBIDDEN));
        let limit = rule(RequestAction::RateLimit(
            RateLimitType::from_str("per_ip:1/1h").unwrap(),
        ));
        let pass = rule(RequestAction::Pass);

        // (URI, headers, whether admin is named, whether it's routed to admin)
        for (uri, headers, named, routed) in [
            ("/", vec![("host", "admin.example.com")], true, true),
            // Host header passed on by the proxy, X-Forwarded-Host used by the router
            (
                "/",
                vec![
                    ("host", "admin.example.com"),
                    ("x-forwarded-host", "public.example.com"),
                ],
                true,
                false,
            ),
            (
                "/",
                vec![
                    ("host", "public.example.com"),
                    ("x-forwarded-host", "admin.example.com"),
                ],
                true,
                true,
            ),
            // Second Host header, not canonical
            (
                "/",
                vec![
                    ("host", "public.example.com"),
                    ("host", "Admin.Example.com.:443"),
                ],
                true,
                false,
            ),
            // X-Forwarded-Host list or second header
            (
                "/",
                vec![("x-forwarded-host", "public.example.com, admin.example.com")],
                true,
                false,
            ),
            (
                "/",
                vec![
                    ("x-forwarded-host", "public.example.com"),
                    ("x-forwarded-host", "admin.example.com"),
                ],
                true,
                false,
            ),
            // URI authority is preferred over the Host header
            (
                "http://admin.example.com/",
                vec![("host", "public.example.com")],
                true,
                true,
            ),
            (
                "http://public.example.com/",
                vec![("host", "admin.example.com")],
                true,
                false,
            ),
            // Proxied by a load balancer: Host is the backend's
            (
                "/",
                vec![
                    ("host", "10.0.0.1:8443"),
                    ("x-forwarded-host", "admin.example.com"),
                ],
                true,
                true,
            ),
            (
                "/",
                vec![
                    ("host", "10.0.0.1:8443"),
                    ("x-forwarded-host", "public.example.com"),
                ],
                false,
                false,
            ),
            ("/", vec![("host", "public.example.com")], false, false),
            ("/", vec![], false, false),
        ] {
            let mut req = Request::builder().uri(uri);
            for (k, v) in &headers {
                req = req.header(*k, *v);
            }
            let req = req.body("").unwrap();

            // Restrictive rules apply if any of the hosts matches
            assert_eq!(
                block.evaluate(&req),
                named.then_some(Decision::Block(StatusCode::FORBIDDEN)),
                "{uri} {headers:?}"
            );
            assert_eq!(limit.evaluate(&req).is_some(), named, "{uri} {headers:?}");

            // Passing rules only for the host the request is routed by
            assert_eq!(
                pass.evaluate(&req),
                routed.then_some(Decision::Pass),
                "{uri} {headers:?}"
            );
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

        // Text placed only in the query can't satisfy a path rule
        let rule = RequestMatcher {
            host: None,
            path: Some(regex!(r"\.js$")),
            query: None,
            methods: None,
            headers: None,
            country_code: None,
        };

        let req = Request::builder().uri("/static/app.js").body("").unwrap();
        assert!(rule.evaluate(&req));

        for uri in ["/admin?x=.js", "/admin?.js"] {
            let req = Request::builder().uri(uri).body("").unwrap();
            assert!(!rule.evaluate(&req), "{uri}");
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
            "/api/v2/canister/aaaaa-aa%2Fcall",
            "/api/v3/canister/aaaaa-aa/call",
        ] {
            let req = Request::builder().uri(uri).body("").unwrap();
            assert!(!rule.evaluate(&req), "{uri}");
        }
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

        // Without path rules they're evaluated as usual
        let ruleset: Ruleset = serde_json::from_value(
            json!({ "requests": [{ "match": { "methods": ["POST"] }, "action": "block" }] }),
        )
        .unwrap();

        let req = Request::builder().uri("/admin/../public").body("").unwrap();
        assert_eq!(ruleset.evaluate_request(&req), Decision::Pass);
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

    #[test]
    fn test_ruleset_validate() {
        let validate = |yaml: &str| parse_ruleset(yaml.as_bytes()).unwrap().validate();
        let path = |v: &str| format!("requests:\n- match:\n    path: '{v}'\n  action: block\n");
        let host = |v: &str| format!("requests:\n- match:\n    host: '{v}'\n  action: block\n");

        // Patterns with mandatory parts that can't match the canonicalized values are refused
        for yaml in [
            // Query or fragment in the path
            path(r"^/login\?admin=1$"),
            path(r"^/login[?]admin"),
            path(r"^/login\x3Fadmin"),
            path(r"^/login[?&]admin=1$"),
            path(r"^/login(\?admin)+$"),
            path(r"^/page#top$"),
            "responses:\n- match_req:\n    path: ^/login\\?\n  match_resp: {}\n  action: block\n"
                .into(),
            // Not normalized paths
            path(r"^/%61dmin$"),
            path(r"^/a%2fb$"),
            path(r"^/a%2Eb$"),
            path(r"^/a//b$"),
            path(r"^/a/\./b$"),
            path(r"^/a/\.\./b$"),
            // Uppercase host
            host(r"^Example\.com$"),
            host(r"^(foo|BAR)\.com$"),
            host(r"^[A-Z]+\.example$"),
            host(r"^FE80::1$"),
            // Host with a port or IPv6 brackets
            host(r"^example\.com:443$"),
            host(r"^localhost:8080$"),
            host(r"^1\.2\.3\.4:80$"),
            host(r"^\[::1\]$"),
        ] {
            let err = validate(&yaml).unwrap_err();
            assert!(format!("{err:#}").contains("has a part that"), "{yaml}");
        }

        for yaml in [
            "requests:\n- match:\n    path: ^/login$\n    query: ^admin=1$\n  action: block\n"
                .into(),
            path(r"^/api/[^/]+/.*\.js$"),
            path(r"^/admin(?:\?.*)?$"),
            path(r"^/admin\??$"),
            path(r"^/a%2Fb$"),
            path(r"^/a%20b$"),
            path(r"^/a/%25/b$"),
            path(r"^/a/\.well-known/b\.\.c$"),
            path(r"^/a[^/]*\.js$"),
            path(r"^/a\S+$"),
            host(r"^example\.com$"),
            host(r"(?i)^Example\.com$"),
            host(r"^[A-Za-z]+\.com$"),
            host(r"^[^a-z]+$"),
            host(r"^example\.com(:443)?$"),
            host(r"^::1$"),
            host(r"^fe80::1$"),
            host(r"^::ffff:1\.2\.3\.4$"),
        ] {
            assert!(validate(&yaml).is_ok(), "{yaml}");
        }
    }

    #[test]
    fn test_set_ruleset_validates() {
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::empty()),
            None,
            Duration::ZERO,
            false,
        );

        // Rulesets constructed in code are validated too
        let ruleset = Ruleset {
            requests: Some(vec![RequestRule {
                matcher: RequestMatcher {
                    host: None,
                    path: Some(regex!(r"^/login\?admin=1$")),
                    query: None,
                    methods: None,
                    headers: None,
                    country_code: None,
                },
                action: RequestAction::Block(StatusCode::FORBIDDEN),
            }]),
            responses: None,
        };

        let err = layer.set_ruleset(ruleset).unwrap_err();
        assert!(format!("{err:#}").contains("invalid ruleset"));
        assert!(!layer.is_loaded());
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

    #[test]
    fn test_request_matcher_methods() {
        let rule = RequestMatcher {
            host: None,
            path: None,
            query: None,
            methods: Some(vec![Method::GET, Method::OPTIONS]),
            headers: None,
            country_code: None,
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

    #[test]
    fn test_per_ip_limiter_bounded() {
        let quota = Quota::with_period(Duration::from_secs(3600))
            .unwrap()
            .allow_burst(NonZeroU32::new(1).unwrap());
        let l = PerIpLimiter::with_clock(quota, FakeRelativeClock::default(), 10);

        // Addresses beyond the limit aren't tracked, but share a single bucket
        let mut passed = 0;
        for i in 0..1000_u32 {
            if l.check(IpAddr::from((0x0a00_0000 + i).to_be_bytes()))
                .is_ok()
            {
                passed += 1;
            }
        }

        assert_eq!(l.len(), 10);
        // 10 tracked addresses and one request on the shared overflow bucket
        assert_eq!(passed, 11);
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

        assert!(
            layer
                .set_ruleset(parse_ruleset(ruleset.as_bytes()).unwrap())
                .unwrap()
        );
        assert!(
            !layer
                .set_ruleset(parse_ruleset(ruleset.as_bytes()).unwrap())
                .unwrap()
        );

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
        // Neither url nor file -> no fetcher
        let cli = WafCli {
            waf_enable: false,
            waf_api: false,
            waf_url: None,
            waf_file: None,
            waf_interval: Duration::from_secs(1),
            waf_fail_open: false,
        };
        let layer = WafLayer::new_from_cli(&cli, None).unwrap();
        assert!(layer.fetcher.is_none());
        // Nothing is loaded at start
        assert!(!layer.is_loaded());
        assert!(!layer.fail_open);

        // File source -> file fetcher, no HTTP client needed
        let cli = WafCli {
            waf_enable: false,
            waf_api: false,
            waf_url: None,
            waf_file: Some(PathBuf::from("/tmp/does-not-need-to-exist.yaml")),
            waf_interval: Duration::from_secs(1),
            waf_fail_open: true,
        };
        let layer = WafLayer::new_from_cli(&cli, None).unwrap();
        assert!(layer.fetcher.is_some());
        assert!(!layer.is_loaded());
        assert!(layer.fail_open);

        // URL source without an HTTP client -> error
        let cli = WafCli {
            waf_enable: false,
            waf_api: false,
            waf_url: Some(Url::parse("http://example.com/waf").unwrap()),
            waf_file: None,
            waf_interval: Duration::from_secs(1),
            waf_fail_open: false,
        };
        assert!(WafLayer::new_from_cli(&cli, None).is_err());

        // URL source with an HTTP client -> URL fetcher
        let client: Arc<dyn Client> = Arc::new(MockClient::new());
        let layer = WafLayer::new_from_cli(&cli, Some(client)).unwrap();
        assert!(layer.fetcher.is_some());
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
        for (api, file) in [
            // API source: nothing until the rules are posted
            (true, None),
            // Missing file
            (
                false,
                Some(PathBuf::from("/nonexistent/path/does-not-exist.yaml")),
            ),
        ] {
            let cli = WafCli {
                waf_enable: true,
                waf_api: api,
                waf_url: None,
                waf_file: file,
                waf_interval: Duration::from_secs(1),
                waf_fail_open: false,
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
            assert!(layer.set_ruleset(Ruleset::default()).unwrap());
            assert_eq!(call_waf(layer.clone()).await, StatusCode::IM_A_TEAPOT);
            assert!(
                layer
                    .set_ruleset(
                        parse_ruleset(b"requests:\n- action: block:451\n  match: {}\n").unwrap()
                    )
                    .unwrap()
            );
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
            waf_fail_open: false,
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
            layer
                .set_ruleset(
                    parse_ruleset(b"requests:\n- action: block:451\n  match: {}\n").unwrap()
                )
                .unwrap()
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
        // An error response whose body would parse as an empty ruleset
        let mut mock = MockClient::new();
        mock.expect_execute().returning(|_req| {
            let resp: reqwest::Response = Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(r#"{"error":"unavailable"}"#.to_string())
                .unwrap()
                .into();
            Ok(resp)
        });
        assert!(
            parse_ruleset(br#"{"error":"unavailable"}"#)
                .unwrap()
                .is_empty()
        );

        let fetcher: Arc<dyn FetchesRuleset> = Arc::new(RulesetFetcherUrl {
            http_client: Arc::new(mock),
            url: Url::parse("http://example.com/waf.yaml").unwrap(),
        });
        assert!(fetcher.fetch_rules().await.is_err());

        // Not loaded: requests stay rejected
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::empty()),
            Some(fetcher.clone()),
            Duration::ZERO,
            false,
        );
        layer.update_ruleset().await;
        assert!(!layer.is_loaded());

        // Loaded: the current ruleset is kept
        let ruleset = parse_ruleset(b"requests:\n- action: block:403\n  match: {}\n").unwrap();
        let layer = WafLayer::new(
            Arc::new(ArcSwapOption::from_pointee(ruleset)),
            Some(fetcher),
            Duration::ZERO,
            false,
        );
        layer.update_ruleset().await;
        assert!(!layer.ruleset.load_full().unwrap().is_empty());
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

        // Ruleset with a rule that can't match -> 400, the current one is kept
        let resp = api_handler(
            State(layer.clone()),
            Bytes::from_static(b"requests:\n- action: block\n  match:\n    path: ^/a\\?b\n"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body.starts_with(b"invalid ruleset: path regex '^/a\\?b'"));
        assert_eq!(layer.ruleset.load().as_deref(), Some(&Ruleset::default()));

        // Valid body -> ruleset updated
        let yaml = b"requests:\n- action: block:403\n  match: {}\n";
        let resp = api_handler(State(layer.clone()), Bytes::from_static(yaml)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"Ruleset updated\n");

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

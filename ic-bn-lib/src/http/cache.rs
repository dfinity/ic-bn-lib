use std::{
    fmt::Debug,
    hash::Hash,
    marker::PhantomData,
    mem::size_of,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use ahash::RandomState;
use async_trait::async_trait;
use axum::{body::Body, extract::Request, middleware::Next, response::Response};
use bytes::Bytes;
use http::{
    Extensions, HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    header::{
        ACCEPT_ENCODING, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD,
        AUTHORIZATION, CACHE_CONTROL, CONTENT_RANGE, COOKIE, HOST, IF_MATCH, IF_MODIFIED_SINCE,
        IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, ORIGIN, PROXY_AUTHORIZATION, RANGE,
        SET_COOKIE, VARY,
    },
    response::Parts,
};
use http_body::Body as _;
use hyper::ext::ReasonPhrase;
use moka::{
    Expiry,
    sync::{Cache as MokaCache, CacheBuilder as MokaCacheBuilder},
};
use prometheus::{
    Counter, CounterVec, Histogram, HistogramVec, IntGauge, Registry,
    register_counter_vec_with_registry, register_counter_with_registry,
    register_histogram_vec_with_registry, register_histogram_with_registry,
    register_int_gauge_with_registry,
};
use sha1::{Digest, Sha1};
use strum_macros::{Display, IntoStaticStr};
use tokio::{select, sync::Mutex, time::sleep};
use tokio_util::sync::CancellationToken;

use super::{body::buffer_body, extract_authority};
use crate::{
    http::{
        Error as HttpError,
        headers::{X_CACHE_TTL, X_FORWARDED_HOST, set_header},
    },
    tasks::Run,
};

/// HTTP Cache error
#[derive(thiserror::Error, Debug)]
pub enum CacheError {
    #[error("unable to extract key from request: {0}")]
    ExtractKey(String),
    #[error("unable to execute bypasser: {0}")]
    ExecuteBypasser(String),
    #[error("timed out while fetching body")]
    FetchBodyTimeout,
    #[error("body is too big")]
    FetchBodyTooBig,
    #[error("unable to fetch request body: {0}")]
    FetchBody(String),
    #[error("unable to parse content-length header")]
    ParseContentLength,
    #[error("{0}")]
    Other(String),
}

/// Trait to extract the caching key from the given HTTP request
pub trait KeyExtractor: Clone + Send + Sync + Debug + 'static {
    /// The type of the key.
    type Key: Clone + Send + Sync + Debug + Hash + Eq + 'static;

    /// Extraction method, will return [`Error`] response when the extraction failed
    fn extract<T>(&self, req: &Request<T>) -> Result<Self::Key, CacheError>;

    /// Request headers whose values are fully included in the extracted key.
    /// All the values of each header must be included, and an absent header must give
    /// a different key than an empty one.
    ///
    /// A response that varies (as per its `Vary` header) only on these headers can be cached,
    /// any other `Vary` value makes the response uncacheable.
    /// Partial responses can be cached only if `Range` is among these headers,
    /// and requests with `If-Range` bypass the cache unless it's among them too.
    /// Defaults to none, i.e. any `Vary` prevents caching.
    fn vary_headers(&self) -> &[HeaderName] {
        &[]
    }
}

/// Reason for bypassing caching of the request
pub trait CustomBypassReason:
    Debug + Clone + std::fmt::Display + Into<&'static str> + PartialEq + Eq + Send + Sync + 'static
{
}

/// Trait to decide if we need to bypass caching of the given request
pub trait Bypasser: Clone + Send + Sync + Debug + 'static {
    /// Custom bypass reason
    type BypassReason: CustomBypassReason;

    /// Checks if we should bypass the given request
    fn bypass<T>(&self, req: &Request<T>) -> Result<Option<Self::BypassReason>, CacheError>;
}

/// Reason for bypassing the HTTP cache for the particular request
#[derive(Debug, Clone, Display, PartialEq, Eq, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum CacheBypassReason<R: CustomBypassReason> {
    MethodNotCacheable,
    SizeUnknown,
    BodyTooBig,
    /// Response's body fits the maximum item size, but not along with its headers & the rest
    /// of the entry (e.g. a tiny body with lots of headers)
    EntryTooBig,
    HTTPError,
    UnableToExtractKey,
    UnableToRunBypasser,
    CacheControl,
    /// Request carries credentials (e.g. `Authorization` or `Cookie`),
    /// so the response is specific to the caller
    Credentials,
    /// Request has a body, which the response might depend on but isn't part of the cache key
    RequestBody,
    /// Request has `If-Range`, which decides whether the response is partial,
    /// but isn't part of the cache key
    IfRange,
    /// Request is conditional, so its response might be specific to it (e.g. a `304`)
    /// and isn't stored. It's still served the cached response if there's one.
    Conditional,
    /// Response sets a cookie, so it's specific to the caller
    SetCookie,
    /// Response varies on request headers that aren't part of the cache key
    Vary,
    /// Response is partial but the request's range isn't part of the cache key
    PartialContent,
    Custom(R),
}

impl<R: CustomBypassReason> CacheBypassReason<R> {
    pub fn into_str(self) -> &'static str {
        match self {
            Self::Custom(v) => v.into(),
            _ => self.into(),
        }
    }
}

#[derive(Debug, Clone, Display, PartialEq, Eq, IntoStaticStr)]
// Uninhabited on purpose: it's the default when there are no custom reasons. The never type `!`
// that clippy suggests needs Rust 1.100, and downstream crates still build us with older versions.
#[allow(clippy::empty_enums)]
pub enum CustomBypassReasonDummy {}
impl CustomBypassReason for CustomBypassReasonDummy {}

/// Status of the cache lookup operation
#[derive(Debug, Clone, Display, PartialEq, Eq, Default, IntoStaticStr)]
#[strum(serialize_all = "SCREAMING_SNAKE_CASE")]
pub enum CacheStatus<R: CustomBypassReason = CustomBypassReasonDummy> {
    #[default]
    Disabled,
    Bypass(CacheBypassReason<R>),
    Hit(i64),
    Miss(i64),
}

impl<B: CustomBypassReason> CacheStatus<B> {
    /// Injects itself into a given response to be accessible by middleware
    pub fn with_response<T>(self, mut resp: Response<T>) -> Response<T> {
        resp.extensions_mut().insert(self);
        resp
    }
}

enum ResponseType<R: CustomBypassReason> {
    Fetched(Response<Bytes>, Duration),
    Streamed(Response, CacheBypassReason<R>),
}

/// Cache entry
#[derive(Clone)]
struct Entry {
    response: Response<Bytes>,
    /// Time it took to generate the response for given entry.
    /// Used for x-fetch algorithm.
    delta: f64,
    expires: Instant,
}

impl Entry {
    /// Probabilistically decide if we need to refresh the given cache entry early.
    /// This is an implementation of x-fetch algorigthm, see:
    /// https://en.wikipedia.org/wiki/Cache_stampede#Probabilistic_early_expiration
    fn need_to_refresh(&self, now: Instant, beta: f64) -> bool {
        // fast path
        if beta == 0.0 {
            return false;
        }

        let rnd = rand::random::<f64>();
        let xfetch = -(self.delta * beta * rnd.ln());
        let ttl_left = (self.expires - now).as_secs_f64();

        xfetch > ttl_left
    }

    /// Returns the response to serve from the entry along with its TTL left
    fn to_response(&self, now: Instant) -> (Response, i64) {
        let (mut parts, body) = self.response.clone().into_parts();
        let ttl_left = if now < self.expires {
            (self.expires - now).as_secs() as i64
        } else {
            -((now - self.expires).as_secs() as i64)
        };

        if ttl_left >= 0 {
            set_header(&mut parts.headers, &X_CACHE_TTL, ttl_left.into());
        }

        (Response::from_parts(parts, Body::from(body)), ttl_left)
    }
}

/// Number of consecutive uncacheable responses to the requests holding the lock,
/// after which the requests for the key aren't coalesced anymore
const UNCACHEABLE_THRESHOLD: u8 = 2;

/// Per-key state used to coalesce the concurrent requests for the same key
#[derive(Default)]
struct KeyLock {
    /// Held by the request that fetches the response to populate the cache
    mutex: Mutex<()>,
    /// Number of consecutive responses that couldn't be cached, to the requests holding the lock,
    /// capped at [`UNCACHEABLE_THRESHOLD`]. Once it reaches it, the requests for the key
    /// aren't coalesced: they'd gain nothing from waiting, and they'd be passed one at a time
    /// otherwise. A single one isn't enough since it might be specific to its request
    /// (e.g. a `206` to a range one when the range isn't part of the key), then the next
    /// waiting request takes over the lock instead. Any cacheable response resets it.
    uncacheable: AtomicU8,
}

impl KeyLock {
    fn is_uncacheable(&self) -> bool {
        self.uncacheable.load(Ordering::Relaxed) >= UNCACHEABLE_THRESHOLD
    }
}

/// No-op cache bypasser that never bypasses
#[derive(Debug, Clone)]
pub struct NoopBypasser;

impl Bypasser for NoopBypasser {
    type BypassReason = CustomBypassReasonDummy;

    fn bypass<T>(&self, _req: &Request<T>) -> Result<Option<Self::BypassReason>, CacheError> {
        Ok(None)
    }
}

/// Cache metrics
#[derive(Clone)]
pub struct Metrics {
    lock_await: HistogramVec,
    requests_count: CounterVec,
    requests_duration: HistogramVec,
    ttl: Histogram,
    x_fetch: Counter,
    memory: IntGauge,
    entries: IntGauge,
}

impl Metrics {
    /// Create new `Metrics`
    pub fn new(registry: &Registry) -> Self {
        let lbls = &["cache_status", "cache_bypass_reason"];

        Self {
            lock_await: register_histogram_vec_with_registry!(
                "cache_proxy_lock_await",
                "Time spent waiting for the proxy cache lock",
                &["lock_obtained"],
                registry,
            )
            .unwrap(),

            requests_count: register_counter_vec_with_registry!(
                "cache_requests_count",
                "Cache requests count",
                lbls,
                registry,
            )
            .unwrap(),

            requests_duration: register_histogram_vec_with_registry!(
                "cache_requests_duration",
                "Time it took to execute the request",
                lbls,
                registry,
            )
            .unwrap(),

            ttl: register_histogram_with_registry!(
                "cache_ttl",
                "TTL that was set when storing the response",
                vec![1.0, 10.0, 100.0, 1000.0, 10000.0, 86400.0],
                registry,
            )
            .unwrap(),

            x_fetch: register_counter_with_registry!(
                "cache_xfetch_count",
                "Number of requests that x-fetch refreshed",
                registry,
            )
            .unwrap(),

            memory: register_int_gauge_with_registry!(
                "cache_memory",
                "Memory usage by the cache in bytes",
                registry,
            )
            .unwrap(),

            entries: register_int_gauge_with_registry!(
                "cache_entries",
                "Count of entries in the cache",
                registry,
            )
            .unwrap(),
        }
    }
}

/// Request headers that carry the caller's credentials.
/// Responses to the requests that have any of them are specific to the caller,
/// so such requests always bypass the cache.
static CREDENTIAL_HEADERS: [HeaderName; 3] = [AUTHORIZATION, PROXY_AUTHORIZATION, COOKIE];

/// Request headers that make the request conditional, so that its response might be specific
/// to it (e.g. `304 Not Modified` or `412 Precondition Failed`) & can't populate the cache.
/// `If-Range` isn't among them: either it's part of the key, or such requests bypass the cache.
static CONDITIONAL_HEADERS: [HeaderName; 4] = [
    IF_NONE_MATCH,
    IF_MODIFIED_SINCE,
    IF_MATCH,
    IF_UNMODIFIED_SINCE,
];

/// Cache options
pub struct Opts {
    pub cache_size: u64,
    pub max_item_size: usize,
    pub ttl: Duration,
    pub max_ttl: Duration,
    pub obey_cache_control: bool,
    pub lock_timeout: Duration,
    pub body_timeout: Duration,
    pub xfetch_beta: f64,
    pub methods: Vec<Method>,
    /// Request headers that carry credentials, in addition to
    /// `Authorization`, `Proxy-Authorization` & `Cookie`
    pub credential_headers: Vec<HeaderName>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            cache_size: 128 * 1024 * 1024,
            max_item_size: 16 * 1024 * 1024,
            ttl: Duration::from_secs(10),
            max_ttl: Duration::from_secs(86400),
            obey_cache_control: false,
            lock_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(60),
            xfetch_beta: 0.0,
            methods: vec![Method::GET],
            credential_headers: vec![],
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CacheControl {
    /// A shared cache must not store the response
    NoCache,
    /// TTL from `s-maxage` or `max-age`, might be zero
    MaxAge(Duration),
}

/// Splits a `Cache-Control` header value into directives on the commas that are
/// outside of quoted strings, respecting the escaped characters inside them.
/// Returns `None` if a quoted string isn't terminated.
fn split_directives(hdr: &str) -> Option<Vec<&str>> {
    let mut directives = vec![];
    let (mut start, mut quoted, mut escaped) = (0, false, false);

    // All the delimiters are ASCII, so splitting on their byte positions is safe
    for (i, c) in hdr.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }

        match c {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b',' if !quoted => {
                directives.push(&hdr[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }

    if quoted {
        return None;
    }

    directives.push(&hdr[start..]);
    Some(directives)
}

/// Tries to infer the caching TTL from the response headers.
///
/// This is a shared cache, so:
/// - `no-store`, `no-cache` & `private` forbid caching wherever they appear,
///   regardless of the other directives and their order.
/// - `s-maxage` takes precedence over `max-age`.
fn infer_ttl<T>(resp: &Response<T>) -> Option<CacheControl> {
    let (mut max_age, mut s_maxage) = (None, None);

    // There might be several Cache-Control headers, all of them count
    for hdr in resp.headers().get_all(CACHE_CONTROL) {
        // Do not cache if we can't read what we're asked for:
        // the header isn't readable or has an unterminated quoted string.
        let Some(directives) = hdr.to_str().ok().and_then(split_directives) else {
            return Some(CacheControl::NoCache);
        };

        // Iterate over the key-value pairs (or just keys)
        for directive in directives {
            let (k, v) = {
                let mut split = directive.splitn(2, '=').map(str::trim);
                (split.next().unwrap_or_default(), split.next())
            };

            if ["no-cache", "no-store", "private"]
                .iter()
                .any(|x| k.eq_ignore_ascii_case(x))
            {
                return Some(CacheControl::NoCache);
            }

            let secs = v.and_then(|x| {
                let x = x
                    .strip_prefix('"')
                    .and_then(|x| x.strip_suffix('"'))
                    .unwrap_or(x);
                x.parse::<u64>().ok()
            });
            if k.eq_ignore_ascii_case("s-maxage") {
                s_maxage = s_maxage.or(secs);
            } else if k.eq_ignore_ascii_case("max-age") {
                max_age = max_age.or(secs);
            }
        }
    }

    s_maxage
        .or(max_age)
        .map(|v| CacheControl::MaxAge(Duration::from_secs(v)))
}

/// Checks if the response can be shared between the requests with the same cache key
/// as far as its `Vary` header goes.
/// It can't if it varies on anything outside of `allowed`, i.e. on headers that
/// aren't part of the cache key (e.g. `Cookie` or `*`).
fn vary_allows_sharing(headers: &HeaderMap, allowed: &[HeaderName]) -> bool {
    headers.get_all(VARY).iter().all(|hdr| {
        hdr.to_str().is_ok_and(|hdr| {
            hdr.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .all(|x| allowed.iter().any(|y| x.eq_ignore_ascii_case(y.as_str())))
        })
    })
}

/// Extracts TTL from the Entry
struct Expirer<K: KeyExtractor>(PhantomData<K>);

impl<K: KeyExtractor> Expiry<K::Key, Arc<Entry>> for Expirer<K> {
    fn expire_after_create(
        &self,
        _key: &K::Key,
        value: &Arc<Entry>,
        created_at: Instant,
    ) -> Option<Duration> {
        Some(value.expires - created_at)
    }

    /// The entry might be replaced before it expires (e.g. refreshed early by x-fetch),
    /// then it expires as per the new value, instead of keeping the old value's deadline
    fn expire_after_update(
        &self,
        _key: &K::Key,
        value: &Arc<Entry>,
        updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.expires - updated_at)
    }
}

/// Builds a cache using some overridable defaults
pub struct CacheBuilder<K: KeyExtractor, B: Bypasser> {
    key_extractor: K,
    bypasser: Option<B>,
    opts: Opts,
    registry: Registry,
}

impl<K: KeyExtractor> CacheBuilder<K, NoopBypasser> {
    /// Create new `CacheBuilder`
    pub fn new(key_extractor: K) -> Self {
        Self {
            key_extractor,
            bypasser: None,
            opts: Opts::default(),
            registry: Registry::new(),
        }
    }
}

impl<K: KeyExtractor, B: Bypasser> CacheBuilder<K, B> {
    /// Create new `CacheBuilder` with a bypasser
    pub fn new_with_bypasser(key_extractor: K, bypasser: B) -> Self {
        Self {
            key_extractor,
            bypasser: Some(bypasser),
            opts: Opts::default(),
            registry: Registry::new(),
        }
    }

    /// Sets the cache size. Default 128MB.
    pub const fn cache_size(mut self, v: u64) -> Self {
        self.opts.cache_size = v;
        self
    }

    /// Sets the maximum entry size. Default 16MB.
    ///
    /// It covers the response body along with the estimated memory taken by the headers,
    /// the extensions & the entry itself (~1KB), and so does the cache size.
    pub const fn max_item_size(mut self, v: usize) -> Self {
        self.opts.max_item_size = v;
        self
    }

    /// Sets the default cache entry TTL. Default 10 sec.
    pub const fn ttl(mut self, v: Duration) -> Self {
        self.opts.ttl = v;
        self
    }

    /// Sets the maximum cache entry TTL that can be overriden by `Cache-Control` header. Default 1 day.
    pub const fn max_ttl(mut self, v: Duration) -> Self {
        self.opts.max_ttl = v;
        self
    }

    /// Sets the cache lock timeout. Default 5 sec.
    ///
    /// The concurrent requests for the same key that miss the cache wait up to this long
    /// for the first one to populate it. Requests for the keys that keep giving
    /// uncacheable responses don't wait.
    pub const fn lock_timeout(mut self, v: Duration) -> Self {
        self.opts.lock_timeout = v;
        self
    }

    /// Sets the body reading timeout. Default 1 min.
    pub const fn body_timeout(mut self, v: Duration) -> Self {
        self.opts.body_timeout = v;
        self
    }

    /// Sets the beta term of X-Fetch algorithm. Default 0.0
    pub const fn xfetch_beta(mut self, v: f64) -> Self {
        self.opts.xfetch_beta = v;
        self
    }

    /// Sets cacheable methods. Defaults to only GET.
    pub fn methods(mut self, v: &[Method]) -> Self {
        self.opts.methods = v.into();
        self
    }

    /// Whether to obey the TTL from `Cache-Control` headers in the *response*. Defaults to false.
    ///
    /// When enabled, `s-maxage` or `max-age` override the default TTL, and a zero one
    /// prevents caching.
    ///
    /// Regardless of this setting, responses with `no-store`, `no-cache` or `private`
    /// (or an unreadable `Cache-Control`) are never stored, and requests with credentials
    /// (see [`Self::credential_headers`]) bypass the cache. Neither are the responses
    /// that have `Set-Cookie` or `Vary` on any header not covered by the cache key
    /// (see [`KeyExtractor::vary_headers`]) stored, nor partial responses
    /// (`206` or `Content-Range`) unless the request has `Range` and it's covered by the key.
    pub const fn obey_cache_control(mut self, v: bool) -> Self {
        self.opts.obey_cache_control = v;
        self
    }

    /// Sets additional request headers that carry the caller's credentials,
    /// e.g. the API keys or tokens of the application. Default none.
    ///
    /// Requests that have any of them bypass the cache (no lookup & no store), the same way
    /// as the requests with `Authorization`, `Proxy-Authorization` or `Cookie` always do.
    pub fn credential_headers(mut self, v: &[HeaderName]) -> Self {
        self.opts.credential_headers = v.into();
        self
    }

    /// Sets the metrics registry to use.
    pub fn registry(mut self, v: &Registry) -> Self {
        self.registry = v.clone();
        self
    }

    /// Try to build the cache from this builder
    pub fn build(self) -> Result<Cache<K, B>, CacheError> {
        Cache::new(self.opts, self.key_extractor, self.bypasser, &self.registry)
    }
}

/// HTTP Cache
pub struct Cache<K: KeyExtractor, B: Bypasser = NoopBypasser> {
    store: MokaCache<K::Key, Arc<Entry>, RandomState>,
    locks: MokaCache<K::Key, Arc<KeyLock>, RandomState>,
    key_extractor: K,
    bypasser: Option<B>,
    metrics: Metrics,
    opts: Opts,
}

/// Memory taken by each cache entry regardless of its response: the entry itself and the
/// cache's bookkeeping (~0.45KB), with room for the spare capacity of its header map,
/// which is up to ~0.65KB for the small maps that weren't cloned.
const ENTRY_OVERHEAD: usize = 1024;

/// Memory taken by each header value besides its name & value bytes: the header map's bucket
/// & index (with the spare capacity), the shared representations of the name & the value
/// and the allocator's overhead. It's ~70-210 bytes, depending on whether the names repeat.
const HEADER_OVERHEAD: usize = 256;

/// Memory assumed to be taken by each response extension, since they're type-erased & can't
/// be measured (except for the reason phrase, which is weighed on top of it).
/// Extensions are stored along with the response, so they must stay small (e.g. request
/// metadata), larger ones should be removed before the response reaches the cache.
const EXTENSION_OVERHEAD: usize = 512;

/// Conservatively estimates the memory taken by a cache entry with the given response parts.
/// The wire size of the headers is way below their memory footprint, which would let
/// the responses with lots of tiny headers take many times more memory than the cache size.
fn weigh_response<K: KeyExtractor>(
    headers: &HeaderMap,
    extensions: &Extensions,
    body_size: usize,
) -> usize {
    let headers_size = headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.len() + HEADER_OVERHEAD)
        .fold(0usize, usize::saturating_add);

    // The upstream controls the size of the non-canonical reason phrase that Hyper stores
    let reason_size = extensions
        .get::<ReasonPhrase>()
        .map_or(0, |x| x.as_bytes().len());

    (size_of::<K::Key>() + ENTRY_OVERHEAD)
        .saturating_add(headers_size)
        .saturating_add(extensions.len().saturating_mul(EXTENSION_OVERHEAD))
        .saturating_add(reason_size)
        .saturating_add(body_size)
}

/// Copies the header values into allocations of their own, and the header map into one sized
/// for them, since a map keeps all the capacity it ever had (e.g. for the headers removed from
/// it since), which the weight doesn't account for. The order, duplicates & sensitivity of
/// the values are preserved.
fn own_headers(headers: &mut HeaderMap) {
    let copy = |v: &HeaderValue| {
        // The value is valid already, so copying it can't fail
        HeaderValue::from_bytes(v.as_bytes()).map_or_else(
            |_| v.clone(),
            |mut x| {
                x.set_sensitive(v.is_sensitive());
                x
            },
        )
    };

    let rebuilt = HeaderMap::try_with_capacity(headers.keys_len()).and_then(|mut map| {
        for (k, v) in headers.iter() {
            map.try_append(k, copy(v))?;
        }
        Ok(map)
    });

    match rebuilt {
        // A clone has no spare capacity for its entries, unlike the map built above
        #[allow(clippy::redundant_clone)]
        Ok(map) => *headers = map.clone(),

        // Building it might fail for a map close to its maximum size (e.g. on the hash
        // collisions), which has little spare capacity anyway: copy the values in place then.
        Err(_) => {
            for v in headers.values_mut() {
                let x = copy(v);
                *v = x;
            }
        }
    }
}

/// Copies the parts of the response that might point into larger upstream buffers
/// (e.g. the read buffer of the HTTP client holding the whole response head)
/// or have spare capacity into allocations of their own, so that the cache entry
/// doesn't keep those alive beyond its weight.
fn own_response(mut parts: Parts, body: &Bytes) -> Response<Bytes> {
    own_headers(&mut parts.headers);

    if let Some(x) = parts.extensions.get::<ReasonPhrase>() {
        match ReasonPhrase::try_from(x.as_bytes()) {
            Ok(x) => parts.extensions.insert(x),
            Err(_) => parts.extensions.remove::<ReasonPhrase>(),
        };
    }

    Response::from_parts(parts, Bytes::copy_from_slice(body))
}

fn weigh_entry<K: KeyExtractor>(_k: &K::Key, v: &Arc<Entry>) -> u32 {
    let r = &v.response;

    // Saturate instead of wrapping around, so that a huge entry isn't taken for a small one
    weigh_response::<K>(r.headers(), r.extensions(), r.body().len())
        .try_into()
        .unwrap_or(u32::MAX)
}

impl<K: KeyExtractor + 'static, B: Bypasser + 'static> Cache<K, B> {
    /// Create new `Cache`
    pub fn new(
        opts: Opts,
        key_extractor: K,
        bypasser: Option<B>,
        registry: &Registry,
    ) -> Result<Self, CacheError> {
        if opts.max_item_size as u64 >= opts.cache_size {
            return Err(CacheError::Other(
                "Cache item size should be less than whole cache size".into(),
            ));
        }

        // Entries are weighed with u32, larger ones would be taken for smaller than they are
        if u32::try_from(opts.max_item_size).is_err() {
            return Err(CacheError::Other(
                "Cache item size should fit into 32 bits".into(),
            ));
        }

        // Every entry weighs at least as much as an empty one, so a smaller limit would bypass all
        let min_item_size = weigh_response::<K>(&HeaderMap::new(), &Extensions::new(), 0);
        if opts.max_item_size < min_item_size {
            return Err(CacheError::Other(format!(
                "Cache item size should be at least {min_item_size} bytes (the weight of an empty entry)"
            )));
        }

        if opts.ttl > opts.max_ttl {
            return Err(CacheError::Other("TTL should be <= max TTL".into()));
        }

        Ok(Self {
            store: MokaCacheBuilder::new(opts.cache_size)
                .expire_after(Expirer::<K>(PhantomData))
                .weigher(weigh_entry::<K>)
                .build_with_hasher(RandomState::default()),

            // The params of the lock cache are somewhat arbitrary, maybe needs tuning
            locks: MokaCacheBuilder::new(32768)
                .time_to_idle(Duration::from_secs(60))
                .build_with_hasher(RandomState::default()),

            key_extractor,
            bypasser,
            metrics: Metrics::new(registry),

            opts,
        })
    }

    /// Looks up the given entry
    pub fn get(&self, key: &K::Key, now: Instant, beta: f64) -> Option<(Response, i64)> {
        let val = self.store.get(key)?;

        // Run x-fetch if configured and simulate the cache miss if we need to refresh the entry
        if val.need_to_refresh(now, beta) {
            self.metrics.x_fetch.inc();
            return None;
        }

        Some(val.to_response(now))
    }

    /// Insert a new entry into the cache, replacing the existing one.
    /// The response is copied, so that the entry doesn't keep alive the larger buffers
    /// that its parts might point into. A response that weighs more than the max item size
    /// isn't stored (like a fetched one), but it still removes the existing entry.
    pub fn insert(
        &self,
        key: K::Key,
        now: Instant,
        ttl: Duration,
        delta: Duration,
        response: Response<Bytes>,
    ) {
        // Check it before making the copy, which might be huge otherwise
        if weigh_response::<K>(
            response.headers(),
            response.extensions(),
            response.body().len(),
        ) > self.opts.max_item_size
        {
            self.store.invalidate(&key);
            return;
        }

        self.metrics.ttl.observe(ttl.as_secs_f64());

        let (parts, body) = response.into_parts();
        let response = own_response(parts, &body);

        self.store.insert(
            key,
            Arc::new(Entry {
                response,
                delta: delta.as_secs_f64(),
                expires: now + ttl,
            }),
        );
    }

    /// Process the HTTP request
    pub async fn process_request(
        &self,
        request: Request,
        next: Next,
    ) -> Result<Response, CacheError> {
        let now = Instant::now();
        let (cache_status, response) = self.process_inner(now, request, next).await?;

        // Record metrics
        let cache_status_str: &'static str = (&cache_status).into();
        let cache_bypass_reason_str: &'static str = match cache_status.clone() {
            CacheStatus::Bypass(v) => v.into_str(),
            _ => "none",
        };

        let labels = &[cache_status_str, cache_bypass_reason_str];

        self.metrics.requests_count.with_label_values(labels).inc();
        self.metrics
            .requests_duration
            .with_label_values(labels)
            .observe(now.elapsed().as_secs_f64());

        Ok(cache_status.with_response(response))
    }

    async fn process_inner(
        &self,
        now: Instant,
        request: Request,
        next: Next,
    ) -> Result<(CacheStatus<B::BypassReason>, Response), CacheError> {
        // Check if we have bypasser configured
        if let Some(b) = &self.bypasser {
            // Run it
            if let Ok(v) = b.bypass(&request) {
                // If it decided to bypass - return the custom reason
                if let Some(r) = v {
                    return Ok((
                        CacheStatus::Bypass(CacheBypassReason::Custom(r)),
                        next.run(request).await,
                    ));
                }
            } else {
                return Ok((
                    CacheStatus::Bypass(CacheBypassReason::UnableToRunBypasser),
                    next.run(request).await,
                ));
            }
        }

        // Check the method
        if !self.opts.methods.contains(request.method()) {
            return Ok((
                CacheStatus::Bypass(CacheBypassReason::MethodNotCacheable),
                next.run(request).await,
            ));
        }

        // Requests with credentials get responses that are specific to the caller,
        // so they're neither served from the cache nor stored there.
        if CREDENTIAL_HEADERS
            .iter()
            .chain(&self.opts.credential_headers)
            .any(|x| request.headers().contains_key(x))
        {
            return Ok((
                CacheStatus::Bypass(CacheBypassReason::Credentials),
                next.run(request).await,
            ));
        }

        // The response might depend on the request body, which isn't part of the key,
        // so requests with a body are neither served from the cache nor stored there.
        // This also keeps the clients from holding the lock below while sending a body slowly.
        if !request.body().is_end_stream() {
            return Ok((
                CacheStatus::Bypass(CacheBypassReason::RequestBody),
                next.run(request).await,
            ));
        }

        // Whether the response is partial or full depends on `If-Range`, so unless it's part
        // of the key, a partial response stored for the same range might be served to a request
        // that needs the full one (or vice versa).
        if request.headers().contains_key(IF_RANGE)
            && !self.key_extractor.vary_headers().contains(&IF_RANGE)
        {
            return Ok((
                CacheStatus::Bypass(CacheBypassReason::IfRange),
                next.run(request).await,
            ));
        }

        // Use cached response if found
        let Ok(key) = self.key_extractor.extract(&request) else {
            return Ok((
                CacheStatus::Bypass(CacheBypassReason::UnableToExtractKey),
                next.run(request).await,
            ));
        };

        // Conditional requests might get a response specific to them (e.g. `304 Not Modified`),
        // so they don't fetch it on behalf of the others: they're served the cached response
        // (also when it's filled while they wait for the lock), but they don't refresh entries,
        // don't hold the lock while passed to the backend, and their responses aren't stored.
        let conditional = CONDITIONAL_HEADERS
            .iter()
            .any(|x| request.headers().contains_key(x));

        // Serve the entry if there's one, unless x-fetch decides to refresh it early
        let refresh = match self.store.get(&key) {
            Some(v) if !conditional && v.need_to_refresh(now, self.opts.xfetch_beta) => Some(v),
            Some(v) => {
                let (v, ttl_left) = v.to_response(now);
                return Ok((CacheStatus::Hit(ttl_left), v));
            }
            None => None,
        };

        // Get synchronization lock to handle parallel requests
        let lock = self
            .locks
            .get_with_by_ref(&key, || Arc::new(KeyLock::default()));

        // Holds the guard (if we got one) so that it stays locked across the
        // backend call & cache insert below, actually serializing concurrent
        // requests for the same key instead of releasing it immediately.
        let mut guard = None;

        if let Some(entry) = refresh {
            // x-fetch decided to refresh the entry early, while it's still valid, so there's
            // no need to wait for the lock: if another request holds it (likely refreshing
            // the entry already), serve the entry. Otherwise hold the lock while refreshing,
            // so that the other requests that x-fetch picks meanwhile are served the entry too.
            let Ok(g) = lock.mutex.try_lock() else {
                let (v, ttl_left) = entry.to_response(now);
                return Ok((CacheStatus::Hit(ttl_left), v));
            };

            // Another request might have refreshed the entry & released the lock since we've
            // looked it up, then serve the new entry instead of refreshing it again.
            if let Some(v) = self.store.get(&key)
                && !Arc::ptr_eq(&v, &entry)
            {
                let (v, ttl_left) = v.to_response(now);
                return Ok((CacheStatus::Hit(ttl_left), v));
            }
            self.metrics.x_fetch.inc();

            // Hold it even if the responses are uncacheable (e.g. the backend is failing),
            // so that the entry is refreshed one request at a time while it's still served.
            guard = Some(g);
        } else if !lock.is_uncacheable() {
            // Coalesce the request with the others for the same key,
            // unless the key is known to give uncacheable responses: there's nothing to wait for.
            select! {
                // Only one parallel request should execute and populate the cache.
                // Other requests will wait for the lock to be released and get results from the cache.
                g = lock.mutex.lock() => {
                    guard = Some(g);
                }

                // We proceed with the request as is if takes too long to get the lock
                _ = sleep(self.opts.lock_timeout) => {}
            }

            // Record prometheus metrics for the time spent waiting for the lock
            self.metrics
                .lock_await
                .with_label_values(&[if guard.is_some() { "yes" } else { "no" }])
                .observe(now.elapsed().as_secs_f64());

            // Check again the cache in case some other request filled it
            // while we were waiting for the lock
            if let Some((v, ttl_left)) = self.get(&key, now, 0.0) {
                return Ok((CacheStatus::Hit(ttl_left), v));
            }

            // The responses we waited for turned out to be uncacheable: release the lock right
            // away to let the other waiting requests go on in parallel instead of one at a time.
            // The same goes for a conditional request, since it can't populate the cache.
            if lock.is_uncacheable() || conditional {
                guard = None;
            }
        }

        // Even a full response to a conditional request isn't stored: it wasn't fetched
        // under the lock, so it could replace a newer response stored meanwhile.
        if conditional {
            return Ok((
                CacheStatus::Bypass(CacheBypassReason::Conditional),
                next.run(request).await,
            ));
        }

        // Otherwise pass the request forward
        let now = Instant::now();
        let result = self.pass_request(request, next).await;

        // Keep track of the uncacheable responses, before the lock is released below.
        // Only the request holding the lock counts them, the others weren't coalesced anyway.
        // The count is capped at the threshold, since the early refreshes hold the lock past it.
        if matches!(result, Ok(ResponseType::Fetched(..))) {
            lock.uncacheable.store(0, Ordering::Relaxed);
        } else if guard.is_some() {
            let _ = lock
                .uncacheable
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |x| {
                    (x < UNCACHEABLE_THRESHOLD).then_some(x + 1)
                });
        }

        let result = match result? {
            // If the body was fetched - cache it
            ResponseType::Fetched(v, ttl) => {
                let delta = now.elapsed();
                self.insert(key, now + delta, ttl, delta, v.clone());

                let ttl = ttl.as_secs();
                let (mut parts, body) = v.into_parts();
                set_header(&mut parts.headers, &X_CACHE_TTL, ttl.into());
                let response = Response::from_parts(parts, Body::from(body));
                (CacheStatus::Miss(ttl as i64), response)
            }

            // Otherwise just pass it up
            ResponseType::Streamed(v, reason) => (CacheStatus::Bypass(reason), v),
        };

        // Release the lock only now that the cache has been populated (or the
        // request has been fully handled), so that other requests waiting on
        // it actually observe a filled cache instead of racing to the backend.
        drop(guard);

        Ok(result)
    }

    // Passes the request down the line and conditionally fetches the response body
    async fn pass_request(
        &self,
        request: Request,
        next: Next,
    ) -> Result<ResponseType<B::BypassReason>, CacheError> {
        // A partial response can be shared only between the requests for the same range,
        // i.e. when the request asks for one & `Range` is part of the cache key.
        let range_in_key = request.headers().contains_key(RANGE)
            && self.key_extractor.vary_headers().contains(&RANGE);

        // Execute the response & get the headers
        let response = next.run(request).await;

        // Do not cache non-2xx responses
        if !response.status().is_success() {
            return Ok(ResponseType::Streamed(
                response,
                CacheBypassReason::HTTPError,
            ));
        }

        // Do not cache partial responses unless they're stored under the key of their range,
        // otherwise they'd be served to the requests for the full content (or other ranges).
        let is_partial = response.status() == StatusCode::PARTIAL_CONTENT
            || response.headers().contains_key(CONTENT_RANGE);
        if is_partial && !range_in_key {
            return Ok(ResponseType::Streamed(
                response,
                CacheBypassReason::PartialContent,
            ));
        }

        // Do not cache responses that set cookies: they're specific to the caller
        // and replaying them would hand one client's cookie to another.
        if response.headers().contains_key(SET_COOKIE) {
            return Ok(ResponseType::Streamed(
                response,
                CacheBypassReason::SetCookie,
            ));
        }

        // Do not cache responses that vary on request headers which aren't in the cache key
        if !vary_allows_sharing(response.headers(), self.key_extractor.vary_headers()) {
            return Ok(ResponseType::Streamed(response, CacheBypassReason::Vary));
        }

        // Extract content length from the response header if there's one
        let body_size = response.body().size_hint().exact().map(|x| x as usize);

        // Do not cache responses that have no known size (probably streaming etc)
        let Some(body_size) = body_size else {
            return Ok(ResponseType::Streamed(
                response,
                CacheBypassReason::SizeUnknown,
            ));
        };

        // Do not cache items larger than configured
        if body_size > self.opts.max_item_size {
            return Ok(ResponseType::Streamed(
                response,
                CacheBypassReason::BodyTooBig,
            ));
        }

        // Nor the ones that would take more than that along with their headers.
        // It's the same weight as the cache accounts for, so that the headers count as well.
        if weigh_response::<K>(response.headers(), response.extensions(), body_size)
            > self.opts.max_item_size
        {
            return Ok(ResponseType::Streamed(
                response,
                CacheBypassReason::EntryTooBig,
            ));
        }

        let ttl = match infer_ttl(&response) {
            // Do not cache if a shared cache must not store the response (e.g. it's `private`).
            // That's obeyed regardless of `obey_cache_control`, which only governs the TTL.
            Some(CacheControl::NoCache) => None,

            // Use TTL from max-age while capping it to max_ttl if requested to obey it,
            // zero means the response is stale right away so it's not cached
            Some(CacheControl::MaxAge(v)) if self.opts.obey_cache_control => {
                (!v.is_zero()).then(|| v.min(self.opts.max_ttl))
            }

            // Otherwise use default
            _ => Some(self.opts.ttl),
        };

        let Some(ttl) = ttl else {
            return Ok(ResponseType::Streamed(
                response,
                CacheBypassReason::CacheControl,
            ));
        };

        // Read the response body into a buffer
        let (parts, body) = response.into_parts();
        let body = buffer_body(body, body_size, self.opts.body_timeout)
            .await
            .map_err(|e| match e {
                HttpError::BodyTooBig => CacheError::FetchBodyTooBig,
                HttpError::BodyTimedOut => CacheError::FetchBodyTimeout,
                _ => CacheError::FetchBody(e.to_string()),
            })?;

        Ok(ResponseType::Fetched(
            Response::from_parts(parts, body),
            ttl,
        ))
    }
}

#[async_trait]
impl<K: KeyExtractor, B: Bypasser> Run for Cache<K, B> {
    async fn run(&self, _: CancellationToken) -> Result<(), anyhow::Error> {
        self.store.run_pending_tasks();
        self.metrics.memory.set(self.store.weighted_size() as i64);
        self.metrics.entries.set(self.store.entry_count() as i64);
        Ok(())
    }
}

#[cfg(test)]
impl<K: KeyExtractor + 'static, B: Bypasser + 'static> Cache<K, B> {
    pub fn housekeep(&self) {
        self.store.run_pending_tasks();
        self.locks.run_pending_tasks();
    }

    pub fn size(&self) -> u64 {
        self.store.weighted_size()
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u64 {
        self.store.entry_count()
    }

    pub fn clear(&self) {
        self.store.invalidate_all();
        self.locks.invalidate_all();
        self.housekeep();
    }
}

/// Request headers that [`KeyExtractorUriRange`] includes in the key.
///
/// Canisters choose the content encoding based on `Accept-Encoding` (often without `Vary`),
/// and might reflect `Origin` in CORS headers, so the responses differ between their values.
/// `If-Range` makes the request a range one upstream, even without `Range`.
/// CORS preflight headers are absent in regular requests, they're included so that
/// the responses with a common `Vary: Origin, Access-Control-Request-Method,
/// Access-Control-Request-Headers` can still be cached.
static KEY_HEADERS: [HeaderName; 6] = [
    RANGE,
    IF_RANGE,
    ACCEPT_ENCODING,
    ORIGIN,
    ACCESS_CONTROL_REQUEST_METHOD,
    ACCESS_CONTROL_REQUEST_HEADERS,
];

/// Feeds a length-prefixed field into the hash, so that the adjacent fields can't run into each other
fn hash_field(hash: &mut Sha1, field: &[u8]) {
    hash.update((field.len() as u64).to_le_bytes());
    hash.update(field);
}

/// Feeds the count of the values followed by the values into the hash,
/// so that no values & a single empty value differ
fn hash_values<I>(hash: &mut Sha1, values: I)
where
    I: IntoIterator + Copy,
    I::Item: AsRef<[u8]>,
{
    hash.update((values.into_iter().count() as u64).to_le_bytes());
    for v in values {
        hash_field(hash, v.as_ref());
    }
}

/// Feeds the hosts that the request names into the hash, as received: each `X-Forwarded-Host`
/// and `Host` value, and the URI authority (with the port or whatever follows `:`).
///
/// The request is routed by just one of them, reduced to the host (see `extract_authority`),
/// but they all reach the backend, which might build the response for any of them
/// (e.g. absolute links). So only the requests that name the same hosts can share the key.
///
/// The URI authority stands for `Host` in HTTP/2 (`:authority`) and in the absolute-form
/// requests, so it's taken as the `Host` value if it's the same as the single `Host`.
/// Without `Host`, the gateways fill in the host that the request is routed by
/// (`routed_host`), which might be canonicalized (e.g. ic-gateway lowercases it and strips
/// the trailing dot). So then it's taken as the `Host` value only if it's that host in either
/// form, otherwise it could share the key with a request whose backend gets another `Host`.
/// This way the regular requests for a host share the key regardless of the HTTP version.
fn hash_hosts<T>(hash: &mut Sha1, request: &Request<T>, routed_host: &[u8]) {
    hash_values(hash, &request.headers().get_all(X_FORWARDED_HOST));

    let hosts = request.headers().get_all(HOST);
    let authority = request.uri().authority().map(|x| x.as_str().as_bytes());

    let mut values = hosts.iter().map(HeaderValue::as_bytes);
    let authority_is_host = authority.is_some_and(|a| match (values.next(), values.next()) {
        (Some(x), None) => x == a,
        (None, _) => {
            a == routed_host && !a.ends_with(b".") && !a.iter().any(u8::is_ascii_uppercase)
        }
        _ => false,
    });

    if authority_is_host {
        hash_values(hash, authority);
        hash_values(hash, None::<&[u8]>);
    } else {
        hash_values(hash, &hosts);
        hash_values(hash, authority);
    }
}

/// Key extractor that is keyed by method, authority, path & query and the values of
/// `Range`, `If-Range`, `Accept-Encoding`, `Origin` and CORS preflight request headers.
///
/// Also by all the hosts that the request names (see `hash_hosts`), not just the one
/// that it's routed by.
#[derive(Clone, Debug)]
pub struct KeyExtractorUriRange;

impl KeyExtractor for KeyExtractorUriRange {
    type Key = [u8; 20];

    fn extract<T>(&self, request: &Request<T>) -> Result<Self::Key, CacheError> {
        let authority = extract_authority(request)
            .ok_or_else(|| CacheError::ExtractKey("no authority found".into()))?
            .as_bytes();
        let paq = request
            .uri()
            .path_and_query()
            .ok_or_else(|| CacheError::ExtractKey("no path_and_query found".into()))?
            .as_str()
            .as_bytes();

        // Compute a composite hash
        let mut hash = Sha1::new();
        hash_field(&mut hash, request.method().as_str().as_bytes());
        hash_field(&mut hash, authority);
        hash_field(&mut hash, paq);

        // Each header is represented by the count of its values followed by the values,
        // so that the absent header & a header with an empty value differ.
        for name in &KEY_HEADERS {
            hash_values(&mut hash, &request.headers().get_all(name));
        }

        hash_hosts(&mut hash, request, authority);

        Ok(hash.finalize().into())
    }

    fn vary_headers(&self) -> &[HeaderName] {
        &KEY_HEADERS
    }
}

#[cfg(test)]
mod tests {
    use crate::{hname, http::headers::full_header_map, hval};

    use super::*;

    use axum::{
        Router,
        body::to_bytes,
        extract::State,
        middleware::from_fn_with_state,
        response::IntoResponse,
        routing::{get, post},
    };
    use std::{collections::HashSet, sync::atomic::AtomicUsize};

    use http::{
        HeaderValue, Request, Response, StatusCode, Uri,
        header::{ACCESS_CONTROL_ALLOW_ORIGIN, CONTENT_ENCODING, CONTENT_LENGTH, COOKIE},
    };
    use sha1::Digest;
    use tower::{Service, ServiceExt};

    #[derive(Clone, Debug)]
    pub struct KeyExtractorTest;

    impl KeyExtractor for KeyExtractorTest {
        type Key = [u8; 20];

        fn extract<T>(&self, request: &Request<T>) -> Result<Self::Key, CacheError> {
            let paq = request
                .uri()
                .path_and_query()
                .ok_or_else(|| CacheError::ExtractKey("no path_and_query found".into()))?
                .as_str()
                .as_bytes();

            let hash: [u8; 20] = sha1::Sha1::new().chain_update(paq).finalize().into();
            Ok(hash)
        }
    }

    /// Includes `Range` in the key, but not `If-Range`
    #[derive(Clone, Debug)]
    pub struct KeyExtractorRange;

    impl KeyExtractor for KeyExtractorRange {
        type Key = [u8; 20];

        fn extract<T>(&self, request: &Request<T>) -> Result<Self::Key, CacheError> {
            let mut hash = Sha1::new();
            hash_field(&mut hash, request.uri().path().as_bytes());

            let values = request.headers().get_all(RANGE);
            hash.update((values.iter().count() as u64).to_le_bytes());
            for v in values {
                hash_field(&mut hash, v.as_bytes());
            }

            Ok(hash.finalize().into())
        }

        fn vary_headers(&self) -> &[HeaderName] {
            static HEADERS: [HeaderName; 1] = [RANGE];
            &HEADERS
        }
    }

    // Entries weigh at least ~1KB on their own, along with their headers
    const MAX_ITEM_SIZE: usize = 4096;
    const MAX_CACHE_SIZE: u64 = 131072;
    const PROXY_LOCK_TIMEOUT: Duration = Duration::from_secs(1);

    async fn dispatch_get_request(router: &mut Router, uri: String) -> Option<CacheStatus> {
        let req = Request::get(uri).body(Body::from("")).unwrap();
        let result = router.call(req).await.unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        result.extensions().get::<CacheStatus>().cloned()
    }

    async fn handler(_request: Request<Body>) -> impl IntoResponse {
        "test_body"
    }

    async fn handler_proxy_cache_lock(request: Request<Body>) -> impl IntoResponse {
        if request.uri().path().contains("slow_response") {
            sleep(2 * PROXY_LOCK_TIMEOUT).await;
        } else if request.uri().path().contains("medium_response") {
            // Slower than an instant response but well within the lock timeout,
            // so concurrent requests actually have to wait on the lock rather
            // than falling through via the lock-wait timeout (as "slow_response"
            // does) or completing so fast that scheduling luck alone produces
            // a single miss (as "fast_response" does). This is the only case
            // that actually exercises the lock holding across the backend call.
            sleep(PROXY_LOCK_TIMEOUT / 4).await;
        }

        "test_body"
    }

    /// Reads the request body first (like the IC handler does), then takes as long as
    /// "medium_response" above. The response sets a cookie, so it can't be cached,
    /// if the request asks for a new session.
    async fn handler_proxy_cache_lock_cookie(request: Request<Body>) -> Response<Body> {
        let (parts, body) = request.into_parts();
        let _ = to_bytes(body, usize::MAX).await;
        sleep(PROXY_LOCK_TIMEOUT / 4).await;

        if parts.headers.contains_key("x-new-session") {
            ([(SET_COOKIE, "session=foo")], "test_body").into_response()
        } else {
            "test_body".into_response()
        }
    }

    /// Sends concurrent GET requests with an optional header,
    /// returns their cache statuses & the time it took for all of them to complete
    async fn dispatch_concurrent(
        app: &Router,
        uri: &'static str,
        count: usize,
        header: Option<(HeaderName, &'static str)>,
    ) -> (Vec<CacheStatus>, Duration) {
        let start = tokio::time::Instant::now();

        let tasks = (0..count)
            .map(|_| {
                let (app, header) = (app.clone(), header.clone());
                tokio::spawn(async move {
                    let mut req = Request::get(uri).body(Body::empty()).unwrap();
                    if let Some((k, v)) = header {
                        req.headers_mut().insert(k, HeaderValue::from_static(v));
                    }

                    let result = app.oneshot(req).await.unwrap();
                    assert_eq!(result.status(), StatusCode::OK);
                    result.extensions().get::<CacheStatus>().cloned().unwrap()
                })
            })
            .collect::<Vec<_>>();

        let mut statuses = vec![];
        for task in tasks {
            statuses.push(task.await.unwrap());
        }

        (statuses, start.elapsed())
    }

    /// Sends concurrent GET requests with the given headers,
    /// returns their response statuses, cache statuses & bodies
    async fn dispatch_concurrent_full(
        app: &Router,
        uri: &'static str,
        count: usize,
        headers: &[(HeaderName, &'static str)],
    ) -> Vec<(StatusCode, CacheStatus, Bytes)> {
        let tasks = (0..count)
            .map(|_| {
                let (app, headers) = (app.clone(), headers.to_vec());
                tokio::spawn(async move {
                    let mut req = Request::get(uri).body(Body::empty()).unwrap();
                    for (k, v) in headers {
                        req.headers_mut().append(k, HeaderValue::from_static(v));
                    }

                    let result = app.oneshot(req).await.unwrap();
                    let status = result.status();
                    let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
                    let body = to_bytes(result.into_body(), usize::MAX).await.unwrap();
                    (status, cache_status, body)
                })
            })
            .collect::<Vec<_>>();

        let mut results = vec![];
        for task in tasks {
            results.push(task.await.unwrap());
        }

        results
    }

    /// Counts the misses & hits among the given cache statuses
    fn count_misses_hits(statuses: &[CacheStatus]) -> (usize, usize) {
        (
            statuses
                .iter()
                .filter(|x| matches!(x, CacheStatus::Miss(_)))
                .count(),
            statuses
                .iter()
                .filter(|x| matches!(x, CacheStatus::Hit(_)))
                .count(),
        )
    }

    async fn handler_too_big(_request: Request<Body>) -> impl IntoResponse {
        "a".repeat(MAX_ITEM_SIZE + 1)
    }

    /// Returns an empty body with lots of tiny headers, whose wire size fits
    /// the maximum item size, unlike the memory they take
    async fn handler_many_headers(_request: Request<Body>) -> Response<Body> {
        let mut response = Response::new(Body::empty());
        for _ in 0..MAX_ITEM_SIZE / 8 {
            response.headers_mut().append("a", hval!(""));
        }
        response
    }

    async fn handler_cache_control_max_age_1d(_request: Request<Body>) -> impl IntoResponse {
        [(CACHE_CONTROL, "max-age=86400")]
    }

    async fn handler_cache_control_max_age_7d(_request: Request<Body>) -> impl IntoResponse {
        [(CACHE_CONTROL, "max-age=604800")]
    }

    async fn handler_cache_control_max_age_0(_request: Request<Body>) -> impl IntoResponse {
        [(CACHE_CONTROL, "max-age=0")]
    }

    async fn handler_cache_control_no_cache(_request: Request<Body>) -> impl IntoResponse {
        [(CACHE_CONTROL, "no-cache")]
    }

    async fn handler_cache_control_no_store(_request: Request<Body>) -> impl IntoResponse {
        [(CACHE_CONTROL, "no-store")]
    }

    async fn handler_cache_control_private(_request: Request<Body>) -> impl IntoResponse {
        [(CACHE_CONTROL, "max-age=60, private")]
    }

    /// Returns the credentials of the request so that the tests can tell whose response they got
    fn credentials(request: &Request<Body>) -> String {
        [
            "cookie",
            "authorization",
            "proxy-authorization",
            "x-api-key",
        ]
        .iter()
        .filter_map(|x| request.headers().get(*x))
        .filter_map(|x| x.to_str().ok())
        .collect::<Vec<_>>()
        .join(",")
    }

    async fn handler_echo(request: Request<Body>) -> impl IntoResponse {
        credentials(&request)
    }

    async fn handler_echo_body(request: Request<Body>) -> Bytes {
        to_bytes(request.into_body(), usize::MAX).await.unwrap()
    }

    /// Counts the requests, takes as long as "medium_response" below
    async fn handler_count(State(count): State<Arc<AtomicUsize>>) -> String {
        sleep(PROXY_LOCK_TIMEOUT / 4).await;
        (count.fetch_add(1, Ordering::SeqCst) + 1).to_string()
    }

    /// Same as above, but only the first request succeeds
    async fn handler_count_failing(State(count): State<Arc<AtomicUsize>>) -> Response<Body> {
        sleep(PROXY_LOCK_TIMEOUT / 4).await;
        match count.fetch_add(1, Ordering::SeqCst) {
            0 => "1".into_response(),
            _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }

    /// Takes as long as "medium_response" below to fail
    async fn handler_unavailable(_request: Request<Body>) -> StatusCode {
        sleep(PROXY_LOCK_TIMEOUT / 4).await;
        StatusCode::SERVICE_UNAVAILABLE
    }

    /// Takes as long as "medium_response" below, answers the conditional requests with `304`
    async fn handler_conditional(request: Request<Body>) -> Response<Body> {
        sleep(PROXY_LOCK_TIMEOUT / 4).await;
        if request.headers().contains_key(IF_NONE_MATCH) {
            StatusCode::NOT_MODIFIED.into_response()
        } else {
            "test_body".into_response()
        }
    }

    /// Per-user response that is marked as such in every way possible
    async fn handler_per_user(request: Request<Body>) -> impl IntoResponse {
        let user = credentials(&request);

        (
            [
                (CACHE_CONTROL, "private, max-age=60".to_string()),
                (VARY, "Cookie".to_string()),
                (SET_COOKIE, format!("session={user}")),
            ],
            user,
        )
    }

    async fn handler_set_cookie(request: Request<Body>) -> impl IntoResponse {
        let user = credentials(&request);
        ([(SET_COOKIE, format!("session={user}"))], user)
    }

    async fn handler_vary_cookie(request: Request<Body>) -> impl IntoResponse {
        ([(VARY, "Accept-Encoding, Cookie")], credentials(&request))
    }

    async fn handler_vary_star(request: Request<Body>) -> impl IntoResponse {
        ([(VARY, "*")], credentials(&request))
    }

    async fn handler_vary_key_headers(request: Request<Body>) -> impl IntoResponse {
        ([(VARY, "Accept-Encoding, origin")], credentials(&request))
    }

    /// Chooses the content encoding the way asset canisters do: from `Accept-Encoding`, w/o `Vary`
    async fn handler_encoding(request: Request<Body>) -> Response<Body> {
        let accepts_br = request
            .headers()
            .get(ACCEPT_ENCODING)
            .and_then(|x| x.to_str().ok())
            .is_some_and(|x| x.split(',').any(|x| x.trim().eq_ignore_ascii_case("br")));

        if accepts_br {
            let mut response = Response::new(Body::from("br"));
            response.headers_mut().insert(CONTENT_ENCODING, hval!("br"));
            response
        } else {
            Response::new(Body::from("identity"))
        }
    }

    async fn handler_encoding_vary(request: Request<Body>) -> Response<Body> {
        let mut response = handler_encoding(request).await;
        response
            .headers_mut()
            .insert(VARY, hval!("Accept-Encoding"));
        response
    }

    /// Reflects the `Origin` in the CORS headers
    async fn handler_reflect_origin(request: Request<Body>) -> impl IntoResponse {
        let origin = request
            .headers()
            .get(ORIGIN)
            .cloned()
            .unwrap_or_else(|| hval!("null"));

        (
            [
                (ACCESS_CONTROL_ALLOW_ORIGIN, origin),
                (VARY, hval!("Origin")),
            ],
            "body",
        )
    }

    async fn handler_path(request: Request<Body>) -> String {
        request.uri().path().to_string()
    }

    /// Returns a response whose header map is full, with an `X-Cache-TTL` of its own
    async fn handler_full_headers(_request: Request<Body>) -> Response<Body> {
        let mut response = Response::new(Body::from("full"));
        *response.headers_mut() = full_header_map(&[
            // Otherwise axum adds Content-Length itself, which would panic on its own
            (CONTENT_LENGTH, hval!("4")),
            (X_CACHE_TTL, hval!("31337")),
        ]);
        response
    }

    /// Serves a chunked asset the way `ic-http-gateway-protocol` does: a request with
    /// `Range` or `If-Range` gets the first chunk as `206`, the others get the full content.
    async fn handler_chunked(request: Request<Body>) -> Response<Body> {
        let headers = request.headers();
        if !headers.contains_key(RANGE) && !headers.contains_key(IF_RANGE) {
            return Response::new(Body::from("0123456789"));
        }

        let mut response = Response::new(Body::from("01234"));
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
        response
            .headers_mut()
            .insert(CONTENT_RANGE, hval!("bytes 0-4/10"));
        response
    }

    async fn handler_content_range_200(_request: Request<Body>) -> impl IntoResponse {
        ([(CONTENT_RANGE, "bytes 0-4/10")], "01234")
    }

    /// Lists the hosts that the backend gets, as a backend building links from them would see
    /// them: the `Host` values and the `X-Forwarded-Host` values.
    /// Without `Host`, the host that the request is routed by is filled in, canonicalized
    /// the way ic-gateway does it (lowercase, no trailing dot).
    fn backend_hosts<T>(request: &Request<T>) -> String {
        let values = |name| {
            request
                .headers()
                .get_all(name)
                .iter()
                .map(|x| String::from_utf8_lossy(x.as_bytes()).into_owned())
                .collect::<Vec<_>>()
        };

        let mut hosts = values(HOST);
        if hosts.is_empty()
            && let Some(v) = extract_authority(request)
        {
            hosts.push(v.strip_suffix('.').unwrap_or(v).to_ascii_lowercase());
        }

        format!("host={hosts:?} xfh={:?}", values(X_FORWARDED_HOST))
    }

    async fn handler_hosts(request: Request<Body>) -> String {
        backend_hosts(&request)
    }

    /// Sends a GET request with given headers, returns the response status, cache status & body
    async fn dispatch_with_headers(
        router: &mut Router,
        uri: &str,
        headers: &[(HeaderName, &'static str)],
    ) -> (StatusCode, CacheStatus, String) {
        let mut req = Request::get(uri).body(Body::from("")).unwrap();
        for (k, v) in headers {
            req.headers_mut().append(k, HeaderValue::from_static(v));
        }

        let result = router.call(req).await.unwrap();
        let status = result.status();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        let body = to_bytes(result.into_body(), usize::MAX).await.unwrap();

        (
            status,
            cache_status,
            String::from_utf8_lossy(&body).to_string(),
        )
    }

    /// Sends a GET request with an optional header, returns the cache status, response headers & body
    async fn dispatch_with_header(
        router: &mut Router,
        uri: &str,
        header: Option<(HeaderName, &'static str)>,
    ) -> (CacheStatus, HeaderMap, String) {
        let mut req = Request::get(uri).body(Body::from("")).unwrap();
        if let Some((k, v)) = header {
            req.headers_mut().insert(k, HeaderValue::from_static(v));
        }

        let result = router.call(req).await.unwrap();
        assert_eq!(result.status(), StatusCode::OK);

        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        let (parts, body) = result.into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap().to_vec();

        (
            cache_status,
            parts.headers,
            String::from_utf8_lossy(&body).to_string(),
        )
    }

    async fn middleware<K: KeyExtractor>(
        State(cache): State<Arc<Cache<K>>>,
        request: Request<Body>,
        next: Next,
    ) -> impl IntoResponse {
        cache
            .process_request(request, next)
            .await
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }

    #[test]
    fn test_bypass_reason_serialize() {
        #[derive(Debug, Clone, Display, PartialEq, Eq, IntoStaticStr)]
        #[strum(serialize_all = "snake_case")]
        enum CustomReasonTest {
            Bar,
        }
        impl CustomBypassReason for CustomReasonTest {}

        let a: CacheBypassReason<CustomReasonTest> =
            CacheBypassReason::Custom(CustomReasonTest::Bar);
        let txt = a.into_str();
        assert_eq!(txt, "bar");

        let a: CacheBypassReason<CustomReasonTest> = CacheBypassReason::BodyTooBig;
        let txt = a.into_str();
        assert_eq!(txt, "body_too_big");

        let a: CacheBypassReason<CustomReasonTest> = CacheBypassReason::EntryTooBig;
        let txt = a.into_str();
        assert_eq!(txt, "entry_too_big");
    }

    #[test]
    fn test_weigh_response() {
        let weigh = weigh_response::<KeyExtractorTest>;
        let base = weigh(&HeaderMap::new(), &Extensions::new(), 0);
        assert!(base >= ENTRY_OVERHEAD);

        // Each header value counts with its overhead, not just its wire size
        let mut headers = HeaderMap::new();
        for _ in 0..1000 {
            headers.append("a", hval!(""));
        }
        let size = weigh(&headers, &Extensions::new(), 0);
        assert_eq!(size, base + 1000 * (1 + HEADER_OVERHEAD));

        // And so do the extensions
        let mut extensions = Extensions::new();
        extensions.insert(1u8);
        extensions.insert("foo");
        let size = weigh(&HeaderMap::new(), &extensions, 0);
        assert_eq!(size, base + 2 * EXTENSION_OVERHEAD);

        // The reason phrase counts with its size on top of that, since it comes from upstream
        let mut extensions = Extensions::new();
        extensions.insert(ReasonPhrase::try_from("a".repeat(1000)).unwrap());
        let size = weigh(&HeaderMap::new(), &extensions, 0);
        assert_eq!(size, base + EXTENSION_OVERHEAD + 1000);

        // The body counts as is
        assert_eq!(
            weigh(&HeaderMap::new(), &Extensions::new(), 100),
            base + 100
        );

        // A huge entry saturates instead of wrapping around
        assert_eq!(
            weigh(&headers, &extensions, usize::MAX - base / 2),
            usize::MAX
        );

        let response = Response::new(Bytes::new());
        let entry = Arc::new(Entry {
            response,
            delta: 0.0,
            expires: Instant::now(),
        });
        assert_eq!(
            weigh_entry::<KeyExtractorTest>(&[0; 20], &entry),
            base as u32
        );
    }

    #[test]
    fn test_key_extractor_uri_range() {
        let x = KeyExtractorUriRange;

        // Baseline
        let mut req = Request::new("foo");
        *req.uri_mut() = Uri::from_static("http://foo.bar.baz:80/foo/bar?abc=1");
        let key1 = x.extract(&req).unwrap();

        // Make sure that changing authority/path/query changes the key
        let mut req = Request::new("foo");
        *req.uri_mut() = Uri::from_static("http://foo.bar.baz:80/foo/bar?abc=2");
        let key2 = x.extract(&req).unwrap();
        assert_ne!(key1, key2);

        let mut req = Request::new("foo");
        *req.uri_mut() = Uri::from_static("http://foo.bar.baz:80/foo/ba?abc=1");
        let key2 = x.extract(&req).unwrap();
        assert_ne!(key1, key2);

        let mut req = Request::new("foo");
        *req.uri_mut() = Uri::from_static("http://foo.bar.ba:80/foo/bar?abc=1");
        let key2 = x.extract(&req).unwrap();
        assert_ne!(key1, key2);

        // Make sure that changing schema doesn't affect the key
        let mut req = Request::new("foo");
        *req.uri_mut() = Uri::from_static("https://foo.bar.baz:80/foo/bar?abc=1");
        let key2 = x.extract(&req).unwrap();
        assert_eq!(key1, key2);

        // Make sure that adding Range header changes the key
        let mut req = Request::new("foo");
        *req.uri_mut() = Uri::from_static("http://foo.bar.baz:80/foo/bar?abc=1");
        (*req.headers_mut()).insert(RANGE, hval!("1000-2000"));
        let key2 = x.extract(&req).unwrap();
        assert_ne!(key1, key2);

        // Range value can't make the request look like the one for another path
        let mut req = Request::new("foo");
        *req.uri_mut() = Uri::from_static("http://foo.bar.baz/main.js");
        let key_path = x.extract(&req).unwrap();
        let mut req = Request::new("foo");
        *req.uri_mut() = Uri::from_static("http://foo.bar.baz/");
        req.headers_mut().insert(RANGE, hval!("main.js"));
        assert_ne!(key_path, x.extract(&req).unwrap());

        // Computes the key of a request for the given URI with an optional Range header
        let key_range = |uri: &'static str, range: Option<&'static str>| {
            let mut req = Request::new("foo");
            *req.uri_mut() = Uri::from_static(uri);
            if let Some(v) = range {
                req.headers_mut().insert(RANGE, HeaderValue::from_static(v));
            }
            x.extract(&req).unwrap()
        };

        // A path prefix plus the rest of the path in Range doesn't collide with the full path
        assert_ne!(
            key_range("http://foo.bar.baz/app.js", None),
            key_range("http://foo.bar.baz/a", Some("pp.js")),
        );

        // The boundary between the path and Range can't be shifted when both carry Range
        assert_ne!(
            key_range("http://foo.bar.baz/app", Some(".js")),
            key_range("http://foo.bar.baz/a", Some("pp.js")),
        );
        assert_ne!(
            key_range("http://foo.bar.baz/a?b", Some("=1")),
            key_range("http://foo.bar.baz/a?b=1", Some("")),
        );

        // Different methods give different keys
        let mut req = Request::new("foo");
        *req.uri_mut() = Uri::from_static("http://foo.bar.baz:80/foo/bar?abc=1");
        *req.method_mut() = Method::HEAD;
        assert_ne!(key1, x.extract(&req).unwrap());

        // Computes the key of the baseline request with given headers added
        let key = |headers: &[(&HeaderName, &'static str)]| {
            let mut req = Request::new("foo");
            *req.uri_mut() = Uri::from_static("http://foo.bar.baz:80/foo/bar?abc=1");
            for &(k, v) in headers {
                req.headers_mut().append(k, HeaderValue::from_static(v));
            }
            x.extract(&req).unwrap()
        };
        assert_eq!(key(&[]), key1);

        // Headers outside of the key don't affect it
        assert_eq!(key(&[(&COOKIE, "foo")]), key1);

        // If-Range w/o Range makes the request a range one upstream, so it changes the key
        assert_ne!(key(&[(&IF_RANGE, "\"etag\"")]), key1);

        let mut keys = HashSet::new();
        for name in &KEY_HEADERS {
            // Different values give different keys, same values give the same key
            assert_ne!(key(&[(name, "foo")]), key1, "{name}");
            assert_ne!(key(&[(name, "foo")]), key(&[(name, "bar")]), "{name}");
            assert_eq!(key(&[(name, "foo")]), key(&[(name, "foo")]), "{name}");

            // Absent header differs from the empty one
            assert_ne!(key(&[(name, "")]), key1, "{name}");

            // All the values of a header are considered
            assert_ne!(
                key(&[(name, "foo"), (name, "bar")]),
                key(&[(name, "foo")]),
                "{name}"
            );

            keys.insert(key(&[(name, "foo")]));
        }

        // The same value in different headers gives different keys
        assert_eq!(keys.len(), KEY_HEADERS.len());

        // Values can't move between the adjacent headers
        assert_ne!(
            key(&[(&ACCEPT_ENCODING, "foo"), (&ORIGIN, "")]),
            key(&[(&ACCEPT_ENCODING, ""), (&ORIGIN, "foo")]),
        );
    }

    #[test]
    fn test_key_extractor_uri_range_hosts() {
        let x = KeyExtractorUriRange;

        // Computes the key of a request for the given URI with given headers
        let key_bytes = |uri: &'static str, headers: &[(&HeaderName, &[u8])]| {
            let mut req = Request::new("foo");
            *req.uri_mut() = Uri::from_static(uri);
            for &(k, v) in headers {
                req.headers_mut()
                    .append(k, HeaderValue::from_bytes(v).unwrap());
            }
            x.extract(&req).unwrap()
        };
        let key = |uri: &'static str, headers: &[(&HeaderName, &'static str)]| {
            let headers = headers
                .iter()
                .map(|&(k, v)| (k, v.as_bytes()))
                .collect::<Vec<_>>();
            key_bytes(uri, &headers)
        };

        // A regular HTTP/1.1 request
        let plain = key("/foo", &[(&HOST, "example.com")]);

        // The URI authority stands for `Host`, so the regular HTTP/2 (`:authority` w/o `Host`)
        // and absolute-form requests share the key with it
        assert_eq!(key("http://example.com/foo", &[]), plain);
        assert_eq!(key("https://example.com/foo", &[]), plain);
        assert_eq!(
            key("http://example.com/foo", &[(&HOST, "example.com")]),
            plain
        );

        // The requests that are routed to the same host, but name the other hosts to the backend
        // (or the same one differently), don't share the key with it
        let mismatched = [
            // `X-Forwarded-Host` takes precedence over `Host`
            key(
                "/foo",
                &[(&X_FORWARDED_HOST, "example.com"), (&HOST, "evil.com")],
            ),
            // As well as `:authority` or the absolute-form URI
            key("http://example.com/foo", &[(&HOST, "evil.com")]),
            key("http://example.com/foo", &[(&HOST, "example.com:443")]),
            // Without `Host` the backend gets the routed host, not the URI authority
            key("http://evil.com/foo", &[(&X_FORWARDED_HOST, "example.com")]),
            // Only the first value is routed by
            key("/foo", &[(&HOST, "example.com"), (&HOST, "evil.com")]),
            key("/foo", &[(&HOST, "example.com"), (&HOST, "example.com")]),
            key(
                "http://example.com/foo",
                &[(&HOST, "example.com"), (&HOST, "example.com")],
            ),
            key(
                "/foo",
                &[
                    (&X_FORWARDED_HOST, "example.com"),
                    (&X_FORWARDED_HOST, "evil.com"),
                    (&HOST, "example.com"),
                ],
            ),
            // Whatever follows `:` is dropped when routing
            key("/foo", &[(&HOST, "example.com:evil")]),
            key("/foo", &[(&HOST, "example.com:443")]),
            key("/foo", &[(&HOST, "example.com:")]),
            key("http://example.com:8443/foo", &[]),
            // And so is the userinfo of the URI authority
            key("http://evil@example.com/foo", &[]),
            // Even the same host in `X-Forwarded-Host` reaches the backend as an extra header
            key(
                "/foo",
                &[(&X_FORWARDED_HOST, "example.com"), (&HOST, "example.com")],
            ),
            key("/foo", &[(&X_FORWARDED_HOST, "example.com")]),
            // Absent & empty `Host` differ
            key("/foo", &[(&X_FORWARDED_HOST, "example.com"), (&HOST, "")]),
            key("http://example.com/foo", &[(&HOST, "")]),
        ];

        let mut keys = HashSet::from([plain]);
        for (i, v) in mismatched.iter().enumerate() {
            assert_ne!(*v, plain, "{i}");
            keys.insert(*v);
        }
        // They don't share the key with each other either
        assert_eq!(keys.len(), mismatched.len() + 1);

        // Values can't move between `X-Forwarded-Host`, `Host` & the URI authority
        assert_ne!(
            key(
                "/foo",
                &[(&X_FORWARDED_HOST, "example.com"), (&HOST, "evil.com")]
            ),
            key(
                "/foo",
                &[
                    (&X_FORWARDED_HOST, "example.com"),
                    (&X_FORWARDED_HOST, "evil.com")
                ]
            ),
        );
        assert_ne!(
            key("http://example.com/foo", &[(&HOST, "evil.com")]),
            key("/foo", &[(&HOST, "example.com"), (&HOST, "evil.com")]),
        );

        // Behind a proxy that sets `X-Forwarded-Host` (e.g. ic-http-lb) the URI authority might
        // not be the routed host. Without `Host` the backend gets the routed host instead,
        // so it doesn't share the key with the same request that has the authority as `Host`.
        let routed = key("http://evil.com/foo", &[(&X_FORWARDED_HOST, "example.com")]);
        let forwarded = key(
            "http://evil.com/foo",
            &[(&X_FORWARDED_HOST, "example.com"), (&HOST, "evil.com")],
        );
        assert_ne!(routed, forwarded);
        // The latter gives the backend the same hosts as the HTTP/1.1 request with that `Host`
        assert_eq!(
            forwarded,
            key(
                "/foo",
                &[(&X_FORWARDED_HOST, "example.com"), (&HOST, "evil.com")]
            )
        );
        // And the authority that is the routed host is still taken as `Host` without one
        assert_eq!(
            key(
                "http://example.com/foo",
                &[(&X_FORWARDED_HOST, "example.com")]
            ),
            key(
                "/foo",
                &[(&X_FORWARDED_HOST, "example.com"), (&HOST, "example.com")]
            )
        );

        // The routed host might be filled in canonicalized (lowercase, no trailing dot),
        // so a URI authority that isn't canonical isn't taken as `Host` without one
        assert_ne!(
            key("http://Example.com/foo", &[]),
            key("/foo", &[(&HOST, "Example.com")])
        );
        assert_ne!(
            key("http://example.com./foo", &[]),
            key("/foo", &[(&HOST, "example.com.")])
        );
        // Unless it's the `Host` as well
        assert_eq!(
            key("http://Example.com/foo", &[(&HOST, "Example.com")]),
            key("/foo", &[(&HOST, "Example.com")])
        );

        // The same inputs give the same key, also the ones that aren't valid UTF-8
        assert_eq!(
            key(
                "/foo",
                &[(&X_FORWARDED_HOST, "example.com"), (&HOST, "evil.com")]
            ),
            key(
                "/foo",
                &[(&X_FORWARDED_HOST, "example.com"), (&HOST, "evil.com")]
            ),
        );
        let invalid = [
            (&X_FORWARDED_HOST, &b"example.com"[..]),
            (&HOST, &b"\xffevil.com"[..]),
        ];
        assert_eq!(key_bytes("/foo", &invalid), key_bytes("/foo", &invalid));
        assert_ne!(
            key_bytes("/foo", &invalid),
            key("/foo", &[(&X_FORWARDED_HOST, "example.com")])
        );
        assert_ne!(
            key_bytes("/foo", &[(&HOST, b"example.com"), (&HOST, b"\xffevil.com")]),
            plain
        );
    }

    #[test]
    fn test_infer_ttl() {
        let mut req = Response::new(());

        assert_eq!(infer_ttl(&req), None);

        // Don't cache
        req.headers_mut().insert(CACHE_CONTROL, hval!("no-cache"));
        assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache));

        req.headers_mut().insert(CACHE_CONTROL, hval!("no-store"));
        assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache));

        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("no-store, no-cache"));
        assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache));

        // Order doesn't matter, directives that forbid caching always win
        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("no-store, no-cache, max-age=1"));
        assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache));

        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("max-age=1, no-store, no-cache"));
        assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache));

        // Private responses must not be stored by a shared cache
        for v in [
            "private",
            "Private",
            "private, max-age=60",
            "max-age=60, private",
            "max-age=60,private",
            "public, max-age=60, PRIVATE",
            "private=\"set-cookie\", max-age=60",
        ] {
            req.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static(v));
            assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache), "{v}");
        }

        // All Cache-Control headers are considered, not only the first one
        req.headers_mut().insert(CACHE_CONTROL, hval!("max-age=60"));
        req.headers_mut().append(CACHE_CONTROL, hval!("private"));
        assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache));

        // Unreadable header forbids caching
        req.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_bytes(b"max-age=60\xff").unwrap(),
        );
        assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache));

        // s-maxage takes precedence over max-age in any order
        for v in ["s-maxage=5, max-age=60", "max-age=60, S-MaxAge=5"] {
            req.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static(v));
            assert_eq!(
                infer_ttl(&req),
                Some(CacheControl::MaxAge(Duration::from_secs(5))),
                "{v}"
            );
        }

        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("s-maxage=0, max-age=60"));
        assert_eq!(infer_ttl(&req), Some(CacheControl::MaxAge(Duration::ZERO)));

        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("s-maxage=foo, max-age=60"));
        assert_eq!(
            infer_ttl(&req),
            Some(CacheControl::MaxAge(Duration::from_secs(60)))
        );

        // Quoted values are accepted
        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("s-maxage=\"0\", max-age=60"));
        assert_eq!(infer_ttl(&req), Some(CacheControl::MaxAge(Duration::ZERO)));

        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("s-maxage=\"5\", max-age=60"));
        assert_eq!(
            infer_ttl(&req),
            Some(CacheControl::MaxAge(Duration::from_secs(5)))
        );

        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("max-age=\"60\""));
        assert_eq!(
            infer_ttl(&req),
            Some(CacheControl::MaxAge(Duration::from_secs(60)))
        );

        // Unterminated quoted string makes the header malformed, which forbids caching
        for v in [
            "max-age=\"60",
            "max-age=60\"",
            "max-age=\"",
            "max-age=60, ext=\"abc, private",
            "max-age=60, ext=\"abc\\\"",
        ] {
            req.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static(v));
            assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache), "{v}");
        }

        // Commas inside quoted strings don't separate directives
        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("max-age=0, ext=\"x,s-maxage=600,y\""));
        assert_eq!(infer_ttl(&req), Some(CacheControl::MaxAge(Duration::ZERO)));

        for v in [
            "max-age=60, ext=\"a,s-maxage=5\"",
            "max-age=60, ext=\"a, private, b\"",
            "ext=\"no-store\", max-age=60",
        ] {
            req.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static(v));
            assert_eq!(
                infer_ttl(&req),
                Some(CacheControl::MaxAge(Duration::from_secs(60))),
                "{v}"
            );
        }

        // Escaped quotes don't terminate the quoted string
        req.headers_mut().insert(
            CACHE_CONTROL,
            hval!("max-age=0, ext=\"a\\\",s-maxage=600,\\\"b\""),
        );
        assert_eq!(infer_ttl(&req), Some(CacheControl::MaxAge(Duration::ZERO)));

        // Qualified forms with a list of fields still forbid caching
        req.headers_mut().insert(
            CACHE_CONTROL,
            hval!("no-cache=\"Set-Cookie, Foo\", max-age=60"),
        );
        assert_eq!(infer_ttl(&req), Some(CacheControl::NoCache));

        // Max-age
        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("max-age=86400"));
        assert_eq!(
            infer_ttl(&req),
            Some(CacheControl::MaxAge(Duration::from_secs(86400)))
        );
        req.headers_mut().insert(CACHE_CONTROL, hval!("max-age=0"));
        assert_eq!(infer_ttl(&req), Some(CacheControl::MaxAge(Duration::ZERO)));

        req.headers_mut()
            .insert(CACHE_CONTROL, hval!("max-age=foo"));
        assert_eq!(infer_ttl(&req), None);

        req.headers_mut().insert(CACHE_CONTROL, hval!("max-age="));
        assert_eq!(infer_ttl(&req), None);

        req.headers_mut().insert(CACHE_CONTROL, hval!("max-age=-1"));
        assert_eq!(infer_ttl(&req), None);

        // Empty
        req.headers_mut().insert(CACHE_CONTROL, hval!(""));
        assert_eq!(infer_ttl(&req), None);

        // Broken
        req.headers_mut()
            .insert(CACHE_CONTROL, hval!(", =foobar, "));
        assert_eq!(infer_ttl(&req), None);
    }

    #[test]
    fn test_cache_creation_errors() {
        let cache = CacheBuilder::new(KeyExtractorTest)
            .cache_size(1)
            .max_item_size(2)
            .build();
        assert!(cache.is_err());

        let cache = CacheBuilder::new(KeyExtractorTest)
            .ttl(Duration::from_secs(2))
            .max_ttl(Duration::from_secs(1))
            .build();
        assert!(cache.is_err());

        // Entries are weighed with u32, so the larger ones can't be accounted for
        if let Ok(v) = usize::try_from(u64::from(u32::MAX) + 1) {
            let cache = CacheBuilder::new(KeyExtractorTest)
                .cache_size(u64::MAX)
                .max_item_size(v)
                .build();
            assert!(cache.is_err());
        }

        let cache = CacheBuilder::new(KeyExtractorTest)
            .cache_size(u64::MAX)
            .max_item_size(u32::MAX as usize)
            .build();
        assert!(cache.is_ok());

        // No entry fits into a limit below the weight of an empty one
        let min = weigh_response::<KeyExtractorTest>(&HeaderMap::new(), &Extensions::new(), 0);
        let cache = CacheBuilder::new(KeyExtractorTest)
            .max_item_size(min - 1)
            .build();
        assert!(cache.is_err());

        let cache = CacheBuilder::new(KeyExtractorTest)
            .max_item_size(min)
            .build();
        assert!(cache.is_ok());
    }

    #[tokio::test]
    async fn test_cache_bypass() {
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .max_item_size(MAX_ITEM_SIZE)
                .build()
                .unwrap(),
        );

        let mut app = Router::new()
            .route("/", post(handler))
            .route("/", get(handler))
            .route("/too_big", get(handler_too_big))
            .route("/many_headers", get(handler_many_headers))
            .route("/echo_body", get(handler_echo_body))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        // Sends a GET request with the given body, returns the cache status & response body
        async fn get_with_body(app: &mut Router, body: &'static str) -> (CacheStatus, String) {
            let req = Request::get("/echo_body").body(Body::from(body)).unwrap();
            let result = app.call(req).await.unwrap();
            assert_eq!(result.status(), StatusCode::OK);

            let status = result.extensions().get::<CacheStatus>().cloned().unwrap();
            let body = to_bytes(result.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&body).to_string())
        }

        // Requests with a body are not stored, since their response might depend on it
        let (cache_status, body) = get_with_body(&mut app, "token=alice").await;
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::RequestBody)
        );
        assert_eq!(body, "token=alice");
        cache.housekeep();
        assert_eq!(cache.len(), 0);

        // So the requests w/o a body don't get their response
        let (cache_status, body) = get_with_body(&mut app, "").await;
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        assert_eq!(body, "");
        cache.housekeep();
        assert_eq!(cache.len(), 1);

        // Nor are they served from the cache
        let (cache_status, body) = get_with_body(&mut app, "token=bob").await;
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::RequestBody)
        );
        assert_eq!(body, "token=bob");

        let (cache_status, body) = get_with_body(&mut app, "").await;
        assert!(matches!(cache_status, CacheStatus::Hit(_)));
        assert_eq!(body, "");
        cache.clear();

        // Test only GET requests are cached.
        let req = Request::post("/").body(Body::from("")).unwrap();
        let result = app.call(req).await.unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(cache.len(), 0);
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::MethodNotCacheable)
        );

        // Test non-2xx response are not cached
        let req = Request::get("/non_existing_path")
            .body(Body::empty())
            .unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(result.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::HTTPError)
        );
        assert_eq!(cache.len(), 0);

        // Test body too big
        let req = Request::get("/too_big").body(Body::empty()).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::BodyTooBig)
        );
        assert_eq!(result.status(), StatusCode::OK);
        assert_eq!(cache.len(), 0);

        // Test empty body with too many headers: they're counted along with the body
        let req = Request::get("/many_headers").body(Body::empty()).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::EntryTooBig)
        );
        assert_eq!(result.status(), StatusCode::OK);
        assert_eq!(
            result.headers().get_all("a").iter().count(),
            MAX_ITEM_SIZE / 8
        );
        cache.housekeep();
        assert_eq!(cache.len(), 0);
    }

    #[tokio::test]
    async fn test_cache_owns_entries() {
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .max_item_size(MAX_ITEM_SIZE)
                .build()
                .unwrap(),
        );

        // Upstream response parts might point into a larger buffer (e.g. the read buffer
        // of the HTTP client), like the header values, the body & the reason phrase here
        let buf = Bytes::from(vec![b'a'; 65536]);
        // The handler takes it, so that it doesn't keep it alive itself
        let slot = Arc::new(std::sync::Mutex::new(Some(buf.clone())));
        let mut app = Router::new()
            .route(
                "/",
                get(move || {
                    let buf = slot.lock().unwrap().take().unwrap();
                    async move {
                        let mut response = Response::new(Body::from(buf.slice(0..4)));
                        let value = HeaderValue::from_maybe_shared(buf.slice(4..8)).unwrap();
                        response.headers_mut().insert("x-foo", value.clone());
                        response.headers_mut().append("x-foo", value);
                        let reason = ReasonPhrase::try_from(buf.slice(8..12)).unwrap();
                        response.extensions_mut().insert(reason);
                        response
                    }
                }),
            )
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let (cache_status, headers, body) = dispatch_with_header(&mut app, "/", None).await;
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        assert_eq!(headers.get_all("x-foo").iter().count(), 2);
        assert_eq!(body, "aaaa");
        cache.housekeep();
        assert_eq!(cache.len(), 1);

        // The entry has copies of its own, so it doesn't keep the whole buffer alive.
        // The response passed on is the upstream one, which is gone once it's been sent.
        drop(headers);
        assert!(buf.is_unique());

        // And it's served as is
        let req = Request::get("/").body(Body::empty()).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert!(matches!(cache_status, CacheStatus::Hit(_)));
        assert_eq!(
            result
                .extensions()
                .get::<ReasonPhrase>()
                .unwrap()
                .as_bytes(),
            b"aaaa"
        );
        assert_eq!(result.headers().get_all("x-foo").iter().count(), 2);
        assert_eq!(
            to_bytes(result.into_body(), usize::MAX).await.unwrap(),
            "aaaa"
        );
    }

    #[test]
    fn test_cache_insert_owns_entries() {
        let cache = CacheBuilder::new(KeyExtractorTest).build().unwrap();

        // The parts of a directly inserted response might point into a larger buffer as well
        let buf = Bytes::from(
            (0..65536u32)
                .map(|i| b'a' + (i % 26) as u8)
                .collect::<Vec<_>>(),
        );
        let mut response = Response::new(buf.slice(0..4));
        // And its header map might have a lot more capacity than its headers need
        let mut headers = HeaderMap::with_capacity(1000);
        let value = HeaderValue::from_maybe_shared(buf.slice(4..8)).unwrap();
        let mut sensitive = HeaderValue::from_maybe_shared(buf.slice(12..16)).unwrap();
        sensitive.set_sensitive(true);
        headers.append("x-foo", value.clone());
        headers.append("x-foo", sensitive);
        headers.append("x-bar", value);
        *response.headers_mut() = headers;
        let reason = ReasonPhrase::try_from(buf.slice(8..12)).unwrap();
        response.extensions_mut().insert(reason);

        let ttl = Duration::from_secs(10);
        cache.insert([0; 20], Instant::now(), ttl, Duration::ZERO, response);

        // The entry has copies of its own, so it doesn't keep the whole buffer alive
        assert!(buf.is_unique());

        // In a header map sized for its headers, which are kept in order along with their sensitivity
        let entry = cache.store.get(&[0; 20]).unwrap();
        let headers = entry.response.headers();
        assert!(headers.capacity() < 64);
        let foo = headers
            .get_all("x-foo")
            .iter()
            .map(|v| (v.as_bytes(), v.is_sensitive()))
            .collect::<Vec<_>>();
        assert_eq!(foo, [(&b"efgh"[..], false), (&b"mnop"[..], true)]);
        assert_eq!(headers.get("x-bar").unwrap(), "efgh");
        let reason = entry.response.extensions().get::<ReasonPhrase>().unwrap();
        assert_eq!(reason.as_bytes(), b"ijkl");
        assert_eq!(&entry.response.body()[..], b"abcd");

        // The values of a header map at its maximum size are copied as well
        let value = HeaderValue::from_maybe_shared(buf.slice(4..8)).unwrap();
        let mut headers = full_header_map(&[(hname!("x-foo"), value)]);
        let (len, capacity) = (headers.len(), headers.capacity());
        own_headers(&mut headers);
        assert!(buf.is_unique());
        assert_eq!(headers.get("x-foo").unwrap(), "efgh");
        assert_eq!((headers.len(), headers.capacity()), (len, capacity));
    }

    #[test]
    fn test_cache_insert_too_big() {
        let cache = CacheBuilder::new(KeyExtractorTest)
            .max_item_size(MAX_ITEM_SIZE)
            .build()
            .unwrap();

        let insert = |body_size| {
            let response = Response::new(Bytes::from(vec![b'a'; body_size]));
            let ttl = Duration::from_secs(10);
            cache.insert([0; 20], Instant::now(), ttl, Duration::ZERO, response);
        };
        let stored = || cache.store.get(&[0; 20]).is_some();

        // The weight of the entry counts, not just its body size
        let min = weigh_response::<KeyExtractorTest>(&HeaderMap::new(), &Extensions::new(), 0);
        insert(MAX_ITEM_SIZE - min);
        assert!(stored());

        // A heavier one isn't stored, and it doesn't leave the existing entry in its place
        insert(MAX_ITEM_SIZE - min + 1);
        assert!(!stored());
    }

    #[tokio::test]
    async fn test_cache_full_headers() {
        // Default cache & item sizes, since the full header map alone weighs megabytes
        let cache = Arc::new(CacheBuilder::new(KeyExtractorTest).build().unwrap());

        let mut app = Router::new()
            .route("/full", get(handler_full_headers))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        // There's no room for X-Cache-TTL, so the response is passed on without it
        // instead of panicking, and the upstream one isn't passed on in its place.
        let (cache_status, headers, body) = dispatch_with_header(&mut app, "/full", None).await;
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        assert!(headers.get(X_CACHE_TTL).is_none());
        assert!(headers.contains_key("x-fill-0"));
        assert_eq!(body, "full");
        cache.housekeep();
        assert_eq!(cache.len(), 1);

        // Same when it's served from the cache
        let (cache_status, headers, body) = dispatch_with_header(&mut app, "/full", None).await;
        assert!(matches!(cache_status, CacheStatus::Hit(_)));
        assert!(headers.get(X_CACHE_TTL).is_none());
        assert!(headers.contains_key("x-fill-0"));
        assert_eq!(body, "full");
    }

    #[test]
    fn test_cache_get_full_headers() {
        let cache = CacheBuilder::new(KeyExtractorTest).build().unwrap();

        let mut response = Response::new(Bytes::from_static(b"full"));
        *response.headers_mut() = full_header_map(&[(X_CACHE_TTL, hval!("31337"))]);

        let now = Instant::now();
        let ttl = Duration::from_secs(10);
        cache.insert([0; 20], now, ttl, Duration::ZERO, response);

        let (response, ttl_left) = cache.get(&[0; 20], now, 0.0).unwrap();
        assert_eq!(ttl_left, 10);
        assert!(response.headers().get(X_CACHE_TTL).is_none());
    }

    #[test]
    fn test_cache_replace_entry() {
        let cache = CacheBuilder::new(KeyExtractorTest).build().unwrap();
        let (short, long) = (Duration::from_millis(200), Duration::from_secs(3600));

        let insert = |ttl, body: &'static str| {
            let response = Response::new(Bytes::from_static(body.as_bytes()));
            cache.insert([0; 20], Instant::now(), ttl, Duration::ZERO, response);
        };
        let get = || cache.get(&[0; 20], Instant::now(), 0.0);

        // An entry replaced (e.g. refreshed) with one that expires sooner expires as per the new one
        insert(long, "old");
        insert(short, "fresh");
        std::thread::sleep(2 * short);
        assert!(get().is_none());

        // And the same goes for the one that expires later
        insert(short, "old");
        insert(long, "fresh");
        std::thread::sleep(2 * short);
        let (response, ttl_left) = get().unwrap();
        assert_eq!(response.into_body().size_hint().exact(), Some(5));
        assert!(ttl_left > 3500, "{ttl_left}");
    }

    #[tokio::test]
    async fn test_cache_hit() {
        let ttl = Duration::from_millis(1500);

        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .cache_size(MAX_CACHE_SIZE)
                .max_item_size(MAX_ITEM_SIZE)
                .ttl(ttl)
                .build()
                .unwrap(),
        );

        let mut app = Router::new()
            .route("/{key}", get(handler))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        // First request doesn't hit the cache, but is stored in the cache
        let req = Request::get("/1").body(Body::from("")).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        cache.housekeep();
        assert_eq!(cache.len(), 1);

        // Next request doesn't hit the cache, but is stored in the cache
        let req = Request::get("/2").body(Body::from("")).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        cache.housekeep();
        assert_eq!(cache.len(), 2);

        // Next request hits the cache
        let req = Request::get("/1").body(Body::from("")).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert!(matches!(cache_status, CacheStatus::Hit(_)));
        let (_, body) = result.into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap().to_vec();
        let body = String::from_utf8_lossy(&body);
        assert_eq!("test_body", body);
        cache.housekeep();
        assert_eq!(cache.len(), 2);

        // Next request hits again
        let req = Request::get("/2").body(Body::from("")).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert!(matches!(cache_status, CacheStatus::Hit(_)));
        let (_, body) = result.into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap().to_vec();
        let body = String::from_utf8_lossy(&body);
        assert_eq!("test_body", body);
        cache.housekeep();
        assert_eq!(cache.len(), 2);

        // After ttl, request doesn't hit the cache anymore
        sleep(ttl + Duration::from_millis(300)).await;
        cache.housekeep();
        let req = Request::get("/1").body(Body::from("")).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert!(matches!(cache_status, CacheStatus::Miss(_)));

        // Before cache_size limit is reached all requests should be stored in cache.
        cache.clear();
        let req_count = 50;
        // First dispatch round, all requests miss cache.
        for idx in 0..req_count {
            let status = dispatch_get_request(&mut app, format!("/{idx}")).await;
            assert!(matches!(status, Some(CacheStatus::Miss(_))));
        }
        // Second dispatch round, all requests hit the cache.
        for idx in 0..req_count {
            let status = dispatch_get_request(&mut app, format!("/{idx}")).await;
            assert!(matches!(status, Some(CacheStatus::Hit(_))));
        }

        // Once cache_size limit is reached some requests should be evicted.
        cache.clear();
        let req_count = 500;
        // First dispatch round, all cache misses.
        for idx in 0..req_count {
            let status = dispatch_get_request(&mut app, format!("/{idx}")).await;
            assert!(matches!(status, Some(CacheStatus::Miss(_))));
        }

        // Second dispatch round, some requests hit the cache, some don't
        let mut count_misses = 0;
        let mut count_hits = 0;
        for idx in 0..req_count {
            let status = dispatch_get_request(&mut app, format!("/{idx}")).await;
            if matches!(status, Some(CacheStatus::Miss(_))) {
                count_misses += 1;
            } else if matches!(status, Some(CacheStatus::Hit(_))) {
                count_hits += 1;
            }
        }
        assert!(count_misses > 0);
        assert!(count_hits > 0);
        cache.housekeep();
        let entry_size = cache.size() / cache.len();

        // Make sure cache size limit was reached.
        // Check that adding one more entry to the cache would overflow its max capacity.
        assert!(MAX_CACHE_SIZE > cache.size());
        assert!(MAX_CACHE_SIZE < cache.size() + entry_size);
    }

    #[tokio::test]
    async fn test_cache_control() {
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .obey_cache_control(true)
                .build()
                .unwrap(),
        );

        let mut app = Router::new()
            .route("/", get(handler))
            .route(
                "/cache_control_no_store",
                get(handler_cache_control_no_store),
            )
            .route(
                "/cache_control_no_cache",
                get(handler_cache_control_no_cache),
            )
            .route(
                "/cache_control_max_age_1d",
                get(handler_cache_control_max_age_1d),
            )
            .route(
                "/cache_control_max_age_7d",
                get(handler_cache_control_max_age_7d),
            )
            .route("/cache_control_private", get(handler_cache_control_private))
            .route(
                "/cache_control_max_age_0",
                get(handler_cache_control_max_age_0),
            )
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        // Cache-Control no-cache
        let req = Request::get("/cache_control_no_cache")
            .body(Body::empty())
            .unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::CacheControl)
        );
        assert_eq!(result.status(), StatusCode::OK);
        cache.housekeep();
        assert_eq!(cache.len(), 0);

        // Cache-Control max-age=0
        let (status, _, _) = dispatch_with_header(&mut app, "/cache_control_max_age_0", None).await;
        assert_eq!(status, CacheStatus::Bypass(CacheBypassReason::CacheControl));
        cache.housekeep();
        assert_eq!(cache.len(), 0);

        // Cache-Control private (even with max-age in front of it)
        let req = Request::get("/cache_control_private")
            .body(Body::empty())
            .unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::CacheControl)
        );
        assert_eq!(result.status(), StatusCode::OK);
        cache.housekeep();
        assert_eq!(cache.len(), 0);

        // Cache-Control no-store
        let req = Request::get("/cache_control_no_store")
            .body(Body::empty())
            .unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::CacheControl)
        );
        assert_eq!(result.status(), StatusCode::OK);
        cache.housekeep();
        assert_eq!(cache.len(), 0);

        // Cache-Control max-age 1 day
        let req = Request::get("/cache_control_max_age_1d")
            .body(Body::empty())
            .unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        let ttl = result
            .headers()
            .get(X_CACHE_TTL)
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        assert_eq!(ttl, 86400);
        assert_eq!(result.status(), StatusCode::OK);
        cache.housekeep();
        assert_eq!(cache.len(), 1);

        // Cache-Control max-age 7 days should still be capped to 1 day
        let req = Request::get("/cache_control_max_age_7d")
            .body(Body::empty())
            .unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        let ttl = result
            .headers()
            .get(X_CACHE_TTL)
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        assert_eq!(ttl, 86400);
        assert_eq!(result.status(), StatusCode::OK);
        cache.housekeep();
        assert_eq!(cache.len(), 2);

        // w/o Cache-Control we should get a default 10s TTL
        let req = Request::get("/").body(Body::empty()).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        let ttl = result
            .headers()
            .get(X_CACHE_TTL)
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        assert_eq!(ttl, 10);
        assert_eq!(result.status(), StatusCode::OK);
        cache.housekeep();
        assert_eq!(cache.len(), 3);

        // Test when we do not obey
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .obey_cache_control(false)
                .build()
                .unwrap(),
        );

        let mut app = Router::new()
            .route("/", get(handler))
            .route(
                "/cache_control_no_store",
                get(handler_cache_control_no_store),
            )
            .route(
                "/cache_control_no_cache",
                get(handler_cache_control_no_cache),
            )
            .route(
                "/cache_control_max_age_1d",
                get(handler_cache_control_max_age_1d),
            )
            .route(
                "/cache_control_max_age_7d",
                get(handler_cache_control_max_age_7d),
            )
            .route("/cache_control_private", get(handler_cache_control_private))
            .route(
                "/cache_control_max_age_0",
                get(handler_cache_control_max_age_0),
            )
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        // Directives that forbid storing the response are obeyed anyway
        for uri in [
            "/cache_control_no_cache",
            "/cache_control_no_store",
            "/cache_control_private",
        ] {
            let (status, _, _) = dispatch_with_header(&mut app, uri, None).await;
            assert_eq!(
                status,
                CacheStatus::Bypass(CacheBypassReason::CacheControl),
                "{uri}"
            );
        }
        cache.housekeep();
        assert_eq!(cache.len(), 0);

        // But the TTL isn't, even a zero one
        let (status, headers, _) =
            dispatch_with_header(&mut app, "/cache_control_max_age_0", None).await;
        assert!(matches!(status, CacheStatus::Miss(_)));
        assert_eq!(headers.get(X_CACHE_TTL).unwrap(), "10");
        cache.housekeep();
        assert_eq!(cache.len(), 1);

        // Cache-Control max-age 1 day
        let req = Request::get("/cache_control_max_age_1d")
            .body(Body::empty())
            .unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        let ttl = result
            .headers()
            .get(X_CACHE_TTL)
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        assert_eq!(ttl, 10);
        assert_eq!(result.status(), StatusCode::OK);
        cache.housekeep();
        assert_eq!(cache.len(), 2);

        // w/o Cache-Control we should get a default 10s TTL
        let req = Request::get("/").body(Body::empty()).unwrap();
        let result = app.call(req).await.unwrap();
        let cache_status = result.extensions().get::<CacheStatus>().cloned().unwrap();
        let ttl = result
            .headers()
            .get(X_CACHE_TTL)
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        assert_eq!(ttl, 10);
        assert_eq!(result.status(), StatusCode::OK);
        cache.housekeep();
        assert_eq!(cache.len(), 3);
    }

    #[test]
    fn test_vary_allows_sharing() {
        let mut headers = HeaderMap::new();
        assert!(vary_allows_sharing(&headers, &KEY_HEADERS));
        assert!(vary_allows_sharing(&headers, &[]));

        // Headers that are in the key
        for v in [
            "",
            "Accept-Encoding",
            "accept-encoding, Origin",
            "Range",
            "Origin,Access-Control-Request-Method, Access-Control-Request-Headers, ",
        ] {
            headers.insert(VARY, HeaderValue::from_static(v));
            assert!(vary_allows_sharing(&headers, &KEY_HEADERS), "{v}");
        }

        // Anything else makes the response specific to the request
        for v in [
            "*",
            "Cookie",
            "cookie",
            "Authorization",
            "User-Agent",
            "Accept-Encoding, Cookie",
            "Accept-Encoding, *",
        ] {
            headers.insert(VARY, HeaderValue::from_static(v));
            assert!(!vary_allows_sharing(&headers, &KEY_HEADERS), "{v}");
        }

        // Headers are allowed only if they're in the key
        headers.insert(VARY, hval!("Accept-Encoding"));
        assert!(!vary_allows_sharing(&headers, &[]));
        assert!(!vary_allows_sharing(&headers, &[ORIGIN]));
        headers.insert(VARY, hval!(""));
        assert!(vary_allows_sharing(&headers, &[]));

        // All Vary headers are considered, not only the first one
        headers.insert(VARY, hval!("Accept-Encoding"));
        headers.append(VARY, hval!("Cookie"));
        assert!(!vary_allows_sharing(&headers, &KEY_HEADERS));

        // Unreadable header
        headers.insert(VARY, HeaderValue::from_bytes(b"Origin\xff").unwrap());
        assert!(!vary_allows_sharing(&headers, &KEY_HEADERS));
    }

    #[tokio::test]
    async fn test_cache_per_user_responses() {
        // These protections don't depend on whether we obey Cache-Control or not
        for obey_cache_control in [true, false] {
            let x_api_key = HeaderName::from_static("x-api-key");
            let cache = Arc::new(
                CacheBuilder::new(KeyExtractorTest)
                    .obey_cache_control(obey_cache_control)
                    .credential_headers(std::slice::from_ref(&x_api_key))
                    .build()
                    .unwrap(),
            );

            let mut app = Router::new()
                .route("/echo", get(handler_echo))
                .route("/per_user", get(handler_per_user))
                .route("/set_cookie", get(handler_set_cookie))
                .route("/vary_cookie", get(handler_vary_cookie))
                .route("/vary_star", get(handler_vary_star))
                .route("/vary_key_headers", get(handler_vary_key_headers))
                .layer(from_fn_with_state(Arc::clone(&cache), middleware));

            // Two users with different sessions request the same URL one after another,
            // each of them should get their own response & cookie.
            for user in ["alice", "bob"] {
                let (status, headers, body) =
                    dispatch_with_header(&mut app, "/per_user", Some((COOKIE, user))).await;
                assert_eq!(status, CacheStatus::Bypass(CacheBypassReason::Credentials));
                assert_eq!(body, user);
                assert_eq!(headers.get(SET_COOKIE).unwrap(), &format!("session={user}"));
            }

            // Response with Set-Cookie is never stored, even if the request has no credentials
            for uri in ["/per_user", "/set_cookie"] {
                let (status, headers, _) = dispatch_with_header(&mut app, uri, None).await;
                assert_eq!(
                    status,
                    CacheStatus::Bypass(CacheBypassReason::SetCookie),
                    "{uri}"
                );
                assert_eq!(headers.get(SET_COOKIE).unwrap(), "session=", "{uri}");
            }

            // Response that varies on something that's not in the cache key is never stored
            for uri in ["/vary_cookie", "/vary_star"] {
                let (status, _, _) = dispatch_with_header(&mut app, uri, None).await;
                assert_eq!(
                    status,
                    CacheStatus::Bypass(CacheBypassReason::Vary),
                    "{uri}"
                );
            }

            cache.housekeep();
            assert_eq!(cache.len(), 0);

            // Requests with credentials, the built-in ones & the configured one.
            // The upstream echoes them w/o marking the response as specific to the caller.
            let credentials = [
                (AUTHORIZATION, "Bearer alice"),
                (PROXY_AUTHORIZATION, "Basic YWxpY2U6"),
                (COOKIE, "session=alice"),
                (x_api_key, "alice-key"),
            ];

            // Their responses are not stored
            for (name, value) in credentials.clone() {
                let (status, _, body) =
                    dispatch_with_header(&mut app, "/echo", Some((name.clone(), value))).await;
                assert_eq!(
                    status,
                    CacheStatus::Bypass(CacheBypassReason::Credentials),
                    "{name}"
                );
                assert_eq!(body, value, "{name}");
                cache.housekeep();
                assert_eq!(cache.len(), 0, "{name}");
            }

            // Anonymous request doesn't get the response of an authorized one & gets cached
            let (status, _, body) = dispatch_with_header(&mut app, "/echo", None).await;
            assert!(matches!(status, CacheStatus::Miss(_)));
            assert_eq!(body, "");
            cache.housekeep();
            assert_eq!(cache.len(), 1);

            // Requests with credentials aren't served from the cache either
            for (name, value) in credentials {
                let (status, _, body) =
                    dispatch_with_header(&mut app, "/echo", Some((name.clone(), value))).await;
                assert_eq!(
                    status,
                    CacheStatus::Bypass(CacheBypassReason::Credentials),
                    "{name}"
                );
                assert_eq!(body, value, "{name}");
            }

            // ... and they don't replace the cached anonymous response
            let (status, _, body) = dispatch_with_header(&mut app, "/echo", None).await;
            assert!(matches!(status, CacheStatus::Hit(_)));
            assert_eq!(body, "");

            // The test key extractor doesn't include any headers in the key,
            // so even the headers that the URI one includes prevent caching
            let (status, _, _) = dispatch_with_header(&mut app, "/vary_key_headers", None).await;
            assert_eq!(status, CacheStatus::Bypass(CacheBypassReason::Vary));
            cache.housekeep();
            assert_eq!(cache.len(), 1);
        }
    }

    #[tokio::test]
    async fn test_cache_varying_requests() {
        let cache = Arc::new(CacheBuilder::new(KeyExtractorUriRange).build().unwrap());

        let mut app = Router::new()
            .route("/encoding", get(handler_encoding))
            .route("/encoding_vary", get(handler_encoding_vary))
            .route("/origin", get(handler_reflect_origin))
            .route("/", get(handler_path))
            .route("/main.js", get(handler_path))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        // Each client gets an encoding that it accepts, whether the response declares Vary or not
        let encodings = [("gzip, deflate, br", "br"), ("gzip", "identity")];
        for uri in [
            "http://example.com/encoding",
            "http://example.com/encoding_vary",
        ] {
            for (accept, expected) in encodings {
                let (status, _, body) =
                    dispatch_with_header(&mut app, uri, Some((ACCEPT_ENCODING, accept))).await;
                assert!(matches!(status, CacheStatus::Miss(_)), "{uri} {accept}");
                assert_eq!(body, expected, "{uri} {accept}");
            }

            // Repeated requests are served from the cache, each with its own encoding
            for (accept, expected) in encodings {
                let (status, headers, body) =
                    dispatch_with_header(&mut app, uri, Some((ACCEPT_ENCODING, accept))).await;
                assert!(matches!(status, CacheStatus::Hit(_)), "{uri} {accept}");
                assert_eq!(body, expected, "{uri} {accept}");
                assert_eq!(
                    headers.get(CONTENT_ENCODING).and_then(|x| x.to_str().ok()),
                    (expected == "br").then_some("br"),
                    "{uri} {accept}"
                );
            }
        }

        // CORS headers that reflect the Origin aren't replayed to other origins
        let origins = ["https://a.example", "https://b.example"];
        for origin in origins {
            let (status, headers, _) = dispatch_with_header(
                &mut app,
                "http://example.com/origin",
                Some((ORIGIN, origin)),
            )
            .await;
            assert!(matches!(status, CacheStatus::Miss(_)), "{origin}");
            assert_eq!(headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), origin);
        }

        for origin in origins {
            let (status, headers, _) = dispatch_with_header(
                &mut app,
                "http://example.com/origin",
                Some((ORIGIN, origin)),
            )
            .await;
            assert!(matches!(status, CacheStatus::Hit(_)), "{origin}");
            assert_eq!(headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), origin);
        }

        // Range value can't make the response land under the key of another path
        let (status, _, body) =
            dispatch_with_header(&mut app, "http://example.com/", Some((RANGE, "main.js"))).await;
        assert!(matches!(status, CacheStatus::Miss(_)));
        assert_eq!(body, "/");

        let (status, _, body) =
            dispatch_with_header(&mut app, "http://example.com/main.js", None).await;
        assert!(matches!(status, CacheStatus::Miss(_)));
        assert_eq!(body, "/main.js");

        cache.housekeep();
        assert_eq!(cache.len(), 8);
    }

    #[tokio::test]
    async fn test_cache_host_inputs() {
        let cache = Arc::new(CacheBuilder::new(KeyExtractorUriRange).build().unwrap());

        let mut app = Router::new()
            .route("/hosts", get(handler_hosts))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        /// Sends a request for the URI with given headers, returns its cache status.
        /// Checks that it got the response built for the hosts it names to the backend,
        /// whether it was served from the cache or not.
        async fn send(
            app: &mut Router,
            uri: &'static str,
            headers: &[(HeaderName, &'static str)],
        ) -> CacheStatus {
            let mut req = Request::get(uri).body(Body::empty()).unwrap();
            for (k, v) in headers {
                req.headers_mut().append(k, HeaderValue::from_static(v));
            }
            let expected = backend_hosts(&req);

            let result = app.call(req).await.unwrap();
            assert_eq!(result.status(), StatusCode::OK);
            let status = result.extensions().get::<CacheStatus>().cloned().unwrap();
            let body = to_bytes(result.into_body(), usize::MAX).await.unwrap();
            assert_eq!(body, expected, "{uri} {headers:?}");

            status
        }

        // The regular HTTP/1.1 & HTTP/2 (`:authority` w/o `Host`) requests
        let h1: (&str, &[(HeaderName, &str)]) = ("/hosts", &[(HOST, "example.com")]);
        let h2: (&str, &[(HeaderName, &str)]) = ("http://example.com/hosts", &[]);

        // The requests that are routed to the same host & path,
        // but name another host (or the same one differently) to the backend
        let mismatched: [(&str, &[(HeaderName, &str)]); 7] = [
            (
                "/hosts",
                &[(X_FORWARDED_HOST, "example.com"), (HOST, "evil.com")],
            ),
            ("http://example.com/hosts", &[(HOST, "evil.com")]),
            ("/hosts", &[(HOST, "example.com:evil")]),
            ("/hosts", &[(HOST, "example.com:8443")]),
            ("/hosts", &[(HOST, "example.com"), (HOST, "evil.com")]),
            (
                "/hosts",
                &[
                    (X_FORWARDED_HOST, "example.com"),
                    (X_FORWARDED_HOST, "evil.com"),
                    (HOST, "example.com"),
                ],
            ),
            (
                "/hosts",
                &[(X_FORWARDED_HOST, "example.com"), (HOST, "example.com")],
            ),
        ];

        for (uri, headers) in mismatched {
            cache.clear();

            // The mismatched request doesn't fill the entry of the regular ones...
            assert!(matches!(
                send(&mut app, uri, headers).await,
                CacheStatus::Miss(_)
            ));
            assert!(matches!(
                send(&mut app, h1.0, h1.1).await,
                CacheStatus::Miss(_)
            ));

            // ... nor is it served from it, but from its own one
            assert!(matches!(
                send(&mut app, uri, headers).await,
                CacheStatus::Hit(_)
            ));

            // The regular requests still hit, regardless of the HTTP version
            assert!(matches!(
                send(&mut app, h1.0, h1.1).await,
                CacheStatus::Hit(_)
            ));
            assert!(matches!(
                send(&mut app, h2.0, h2.1).await,
                CacheStatus::Hit(_)
            ));
        }

        // All of them mixed: the entry of each one is filled with the response built
        // for the hosts it names, & served only to the requests that name the same
        cache.clear();
        for round in 0..2 {
            for (uri, headers) in [h1, h2].into_iter().chain(mismatched) {
                let status = send(&mut app, uri, headers).await;
                if round > 0 {
                    assert!(matches!(status, CacheStatus::Hit(_)), "{uri} {headers:?}");
                }
            }
        }

        cache.housekeep();
        assert_eq!(cache.len(), 1 + mismatched.len() as u64);

        // The pairs of requests that are routed to the same host, with the same URI authority,
        // one without `Host` (so the routed host is filled in, canonicalized), the other with
        // the authority as `Host`. Neither fills the entry that the other is served from.
        type Req<'a> = (&'static str, &'a [(HeaderName, &'static str)]);
        let pairs: [(Req, Req); 3] = [
            // Behind a proxy that sets `X-Forwarded-Host`, e.g. ic-http-lb
            (
                (
                    "http://evil.com/hosts",
                    &[(X_FORWARDED_HOST, "example.com")],
                ),
                (
                    "http://evil.com/hosts",
                    &[(X_FORWARDED_HOST, "example.com"), (HOST, "evil.com")],
                ),
            ),
            (
                ("http://Example.com/hosts", &[]),
                ("http://Example.com/hosts", &[(HOST, "Example.com")]),
            ),
            (
                ("http://example.com./hosts", &[]),
                ("http://example.com./hosts", &[(HOST, "example.com.")]),
            ),
        ];

        for (a, b) in pairs.into_iter().flat_map(|(a, b)| [(a, b), (b, a)]) {
            cache.clear();

            for (uri, headers) in [a, b] {
                let status = send(&mut app, uri, headers).await;
                assert!(matches!(status, CacheStatus::Miss(_)), "{uri} {headers:?}");
            }
            for (uri, headers) in [a, b] {
                let status = send(&mut app, uri, headers).await;
                assert!(matches!(status, CacheStatus::Hit(_)), "{uri} {headers:?}");
            }
        }
    }

    #[tokio::test]
    async fn test_cache_partial_content() {
        let cache = Arc::new(CacheBuilder::new(KeyExtractorUriRange).build().unwrap());

        let mut app = Router::new()
            .route("/chunked", get(handler_chunked))
            .route("/content_range_200", get(handler_content_range_200))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let uri = "http://example.com/chunked";
        let common = [
            (ACCEPT_ENCODING, "gzip, deflate, br"),
            (ORIGIN, "https://a.example"),
        ];
        let with = |extra: &[(HeaderName, &'static str)]| [&common[..], extra].concat();

        // If-Range w/o Range gets the first chunk, which isn't stored
        let (status, cache_status, body) =
            dispatch_with_headers(&mut app, uri, &with(&[(IF_RANGE, "\"etag\"")])).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::PartialContent)
        );
        assert_eq!(body, "01234");
        cache.housekeep();
        assert_eq!(cache.len(), 0);

        // So the plain request with the same headers gets the full content, then from the cache
        for hit in [false, true] {
            let (status, cache_status, body) = dispatch_with_headers(&mut app, uri, &common).await;
            assert_eq!(status, StatusCode::OK, "{hit}");
            assert!(
                matches!(
                    (hit, cache_status),
                    (false, CacheStatus::Miss(_)) | (true, CacheStatus::Hit(_))
                ),
                "{hit}"
            );
            assert_eq!(body, "0123456789", "{hit}");
        }

        // Partial response to the request with Range is stored under the key of that range
        let range = with(&[(RANGE, "bytes=0-4")]);
        for hit in [false, true] {
            let (status, cache_status, body) = dispatch_with_headers(&mut app, uri, &range).await;
            assert_eq!(status, StatusCode::PARTIAL_CONTENT, "{hit}");
            assert!(
                matches!(
                    (hit, cache_status),
                    (false, CacheStatus::Miss(_)) | (true, CacheStatus::Hit(_))
                ),
                "{hit}"
            );
            assert_eq!(body, "01234", "{hit}");
        }

        // ... & doesn't affect the plain request
        let (status, cache_status, body) = dispatch_with_headers(&mut app, uri, &common).await;
        assert_eq!(status, StatusCode::OK);
        assert!(matches!(cache_status, CacheStatus::Hit(_)));
        assert_eq!(body, "0123456789");

        // Range with If-Range doesn't share the entry with the Range alone
        let (status, cache_status, _) = dispatch_with_headers(
            &mut app,
            uri,
            &with(&[(RANGE, "bytes=0-4"), (IF_RANGE, "\"etag\"")]),
        )
        .await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert!(matches!(cache_status, CacheStatus::Miss(_)));

        // Content-Range makes the response partial whatever its status
        let (status, cache_status, _) =
            dispatch_with_headers(&mut app, "http://example.com/content_range_200", &common).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::PartialContent)
        );

        cache.housekeep();
        assert_eq!(cache.len(), 3);

        // Partial responses aren't stored if Range isn't part of the key
        let cache = Arc::new(CacheBuilder::new(KeyExtractorTest).build().unwrap());
        let mut app = Router::new()
            .route("/chunked", get(handler_chunked))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let (status, cache_status, body) =
            dispatch_with_headers(&mut app, "/chunked", &[(RANGE, "bytes=0-4")]).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::PartialContent)
        );
        assert_eq!(body, "01234");

        let (status, cache_status, body) = dispatch_with_headers(&mut app, "/chunked", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(matches!(cache_status, CacheStatus::Miss(_)));
        assert_eq!(body, "0123456789");

        // If the key covers Range but not If-Range, partial responses are stored under
        // the key of their range...
        let cache = Arc::new(CacheBuilder::new(KeyExtractorRange).build().unwrap());
        let mut app = Router::new()
            .route("/chunked", get(handler_chunked))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let range = [(RANGE, "bytes=0-4")];
        for hit in [false, true] {
            let (status, cache_status, body) =
                dispatch_with_headers(&mut app, "/chunked", &range).await;
            assert_eq!(status, StatusCode::PARTIAL_CONTENT, "{hit}");
            assert!(
                matches!(
                    (hit, cache_status),
                    (false, CacheStatus::Miss(_)) | (true, CacheStatus::Hit(_))
                ),
                "{hit}"
            );
            assert_eq!(body, "01234", "{hit}");
        }

        // ... but the requests for the same range with If-Range bypass the cache:
        // they need the full content instead if their validator doesn't match.
        let (_, cache_status, _) = dispatch_with_headers(
            &mut app,
            "/chunked",
            &[(RANGE, "bytes=0-4"), (IF_RANGE, "\"old\"")],
        )
        .await;
        assert_eq!(
            cache_status,
            CacheStatus::Bypass(CacheBypassReason::IfRange)
        );
        cache.housekeep();
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_proxy_cache_lock() {
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .lock_timeout(PROXY_LOCK_TIMEOUT)
                .build()
                .unwrap(),
        );

        let app = Router::new()
            .route("/{key}", get(handler_proxy_cache_lock))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let req_count = 50;
        // Expected cache misses/hits for fast/medium/slow responses, respectively.
        let expected_misses = [1, 1, req_count];
        let expected_hits = [req_count - 1, req_count - 1, 0];
        for (idx, uri) in ["/fast_response", "/medium_response", "/slow_response"]
            .iter()
            .enumerate()
        {
            let mut tasks = vec![];
            // Dispatch requests simultaneously.
            for _ in 0..req_count {
                let app = app.clone();
                tasks.push(tokio::spawn(async move {
                    let req = Request::get(*uri).body(Body::from("")).unwrap();
                    let result = app.oneshot(req).await.unwrap();
                    assert_eq!(result.status(), StatusCode::OK);
                    result.extensions().get::<CacheStatus>().cloned()
                }));
            }
            let mut count_hits = 0;
            let mut count_misses = 0;
            for task in tasks {
                task.await
                    .map(|res| match res {
                        Some(CacheStatus::Hit(_)) => count_hits += 1,
                        Some(CacheStatus::Miss(_)) => count_misses += 1,
                        _ => panic!("Unexpected cache status"),
                    })
                    .expect("failed to complete task");
            }
            assert_eq!(count_hits, expected_hits[idx]);
            assert_eq!(count_misses, expected_misses[idx]);
            cache.housekeep();
            cache.clear();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_proxy_cache_lock_uncacheable() {
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .lock_timeout(PROXY_LOCK_TIMEOUT)
                .build()
                .unwrap(),
        );

        let app = Router::new()
            .route("/{key}", get(handler_proxy_cache_lock_cookie))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let req_count = 50;
        let backend_time = PROXY_LOCK_TIMEOUT / 4;
        let new_session = Some((HeaderName::from_static("x-new-session"), "1"));
        let set_cookie = CacheStatus::Bypass(CacheBypassReason::SetCookie);

        // The requests wait only for the first two: once their responses turn out to be
        // uncacheable, the rest go on in parallel instead of one at a time until the lock times out.
        let (statuses, elapsed) =
            dispatch_concurrent(&app, "/key", req_count, new_session.clone()).await;
        assert!(statuses.iter().all(|x| *x == set_cookie));
        assert!(elapsed <= 3 * backend_time, "took {elapsed:?}");

        // The key is known to be uncacheable now, so the requests aren't coalesced at all
        let (statuses, elapsed) =
            dispatch_concurrent(&app, "/key", req_count, new_session.clone()).await;
        assert!(statuses.iter().all(|x| *x == set_cookie));
        assert!(elapsed < 2 * backend_time, "took {elapsed:?}");

        // A cacheable response is still stored
        let (statuses, _) = dispatch_concurrent(&app, "/key", 1, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, 0));

        // And it makes the requests coalesced again once the entry is gone
        cache.store.invalidate_all();
        cache.store.run_pending_tasks();

        let (statuses, elapsed) = dispatch_concurrent(&app, "/key", req_count, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, req_count - 1));
        assert!(elapsed < 2 * backend_time, "took {elapsed:?}");

        // A single uncacheable response might be specific to its request, so it doesn't release
        // the waiting requests to the backend: the next one takes over the lock & populates the cache.
        let leader = tokio::spawn({
            let app = app.clone();
            let new_session = new_session.clone();
            async move { dispatch_concurrent(&app, "/key2", 1, new_session).await }
        });
        sleep(backend_time / 10).await;

        let (statuses, elapsed) = dispatch_concurrent(&app, "/key2", req_count, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, req_count - 1));
        assert!(elapsed < 2 * backend_time, "took {elapsed:?}");
        assert_eq!(leader.await.unwrap().0, vec![set_cookie]);
    }

    #[tokio::test(start_paused = true)]
    async fn test_proxy_cache_lock_request_body() {
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .lock_timeout(PROXY_LOCK_TIMEOUT)
                .build()
                .unwrap(),
        );

        let app = Router::new()
            .route("/{key}", get(handler_proxy_cache_lock_cookie))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let req_count = 50;
        let backend_time = PROXY_LOCK_TIMEOUT / 4;

        // A request whose body never arrives gets to the handler first
        let body = Body::from_stream(futures::stream::pending::<Result<Bytes, std::io::Error>>());
        let req = Request::get("/key").body(body).unwrap();
        let stalled = tokio::spawn(app.clone().oneshot(req));
        sleep(backend_time / 10).await;

        // It doesn't hold the other requests for the same key, they're still coalesced
        let (statuses, elapsed) = dispatch_concurrent(&app, "/key", req_count, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, req_count - 1));
        assert!(elapsed < 2 * backend_time, "took {elapsed:?}");

        assert!(!stalled.is_finished());
        stalled.abort();

        // Requests with a body that complete only after the cache is populated bypass it
        let late = (0..2)
            .map(|_| {
                let body = Body::from_stream(futures::stream::once(async move {
                    sleep(2 * backend_time).await;
                    Ok::<_, std::io::Error>(Bytes::from_static(b"foo"))
                }));
                let req = Request::get("/key2").body(body).unwrap();
                tokio::spawn(app.clone().oneshot(req))
            })
            .collect::<Vec<_>>();
        sleep(backend_time / 10).await;

        let (statuses, _) = dispatch_concurrent(&app, "/key2", req_count, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, req_count - 1));

        for req in late {
            let result = req.await.unwrap().unwrap();
            assert_eq!(
                result.extensions().get::<CacheStatus>(),
                Some(&CacheStatus::Bypass(CacheBypassReason::RequestBody))
            );
        }

        // They don't stop the coalescing for the key once the entry is gone
        cache.store.invalidate_all();
        cache.store.run_pending_tasks();

        let (statuses, elapsed) = dispatch_concurrent(&app, "/key2", req_count, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, req_count - 1));
        assert!(elapsed < 2 * backend_time, "took {elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn test_xfetch_refresh() {
        // Beta is so high that x-fetch decides to refresh the entry on every lookup
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .lock_timeout(PROXY_LOCK_TIMEOUT)
                .xfetch_beta(1e300)
                .build()
                .unwrap(),
        );

        let count = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/{key}", get(handler_count))
            .with_state(Arc::clone(&count))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let req_count = 50;
        let backend_time = PROXY_LOCK_TIMEOUT / 4;

        // Populate the cache
        let (statuses, _) = dispatch_concurrent(&app, "/key", 1, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, 0));

        // One request refreshes the entry, the others are served the entry meanwhile w/o waiting
        let (mut misses, mut hits) = (0, 0);
        for (_, status, body) in dispatch_concurrent_full(&app, "/key", req_count, &[]).await {
            match (status, body) {
                (CacheStatus::Miss(_), body) if body == "2" => misses += 1,
                (CacheStatus::Hit(_), body) if body == "1" => hits += 1,
                x => panic!("unexpected {x:?}"),
            }
        }
        assert_eq!((misses, hits), (1, req_count - 1));
        assert_eq!(count.load(Ordering::SeqCst), 2);

        // The entry is refreshed
        let entry_key = KeyExtractorTest
            .extract(&Request::get("/key").body(()).unwrap())
            .unwrap();
        let (response, _) = cache.get(&entry_key, Instant::now(), 0.0).unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body, "2");

        // Conditional requests aren't picked to refresh it, since they might not get a full response
        let results =
            dispatch_concurrent_full(&app, "/key", 1, &[(IF_NONE_MATCH, "\"etag\"")]).await;
        assert!(matches!(
            results[0],
            (StatusCode::OK, CacheStatus::Hit(_), _)
        ));
        assert_eq!(count.load(Ordering::SeqCst), 2);

        // The next request picked by x-fetch refreshes it again
        let (statuses, elapsed) = dispatch_concurrent(&app, "/key", 1, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, 0));
        assert!(elapsed >= backend_time, "took {elapsed:?}");
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn test_xfetch_refresh_failing() {
        // Beta is so high that x-fetch decides to refresh the entry on every lookup
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .lock_timeout(PROXY_LOCK_TIMEOUT)
                .xfetch_beta(1e300)
                .build()
                .unwrap(),
        );

        let count = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/{key}", get(handler_count_failing))
            .with_state(Arc::clone(&count))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let req_count = 50;

        // Populate the cache
        let (statuses, _) = dispatch_concurrent(&app, "/key", 1, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, 0));

        // While the backend is failing, the entry is still refreshed one request at a time,
        // also once its responses are known to be uncacheable, & the others are served the entry
        for i in 1..=2 * UNCACHEABLE_THRESHOLD as usize {
            let mut failed = 0;
            for (status, cache_status, body) in
                dispatch_concurrent_full(&app, "/key", req_count, &[]).await
            {
                match (status, cache_status) {
                    (StatusCode::SERVICE_UNAVAILABLE, CacheStatus::Bypass(reason)) => {
                        assert_eq!(reason, CacheBypassReason::HTTPError);
                        failed += 1;
                    }
                    (StatusCode::OK, CacheStatus::Hit(_)) => assert_eq!(body, "1"),
                    x => panic!("unexpected {x:?}"),
                }
            }

            assert_eq!(failed, 1, "{i}");
            assert_eq!(count.load(Ordering::SeqCst), i + 1, "{i}");
        }

        // The count of the uncacheable responses doesn't go past the threshold
        let entry_key = KeyExtractorTest
            .extract(&Request::get("/key").body(()).unwrap())
            .unwrap();
        let lock = cache.locks.get(&entry_key).unwrap();
        assert_eq!(
            lock.uncacheable.load(Ordering::Relaxed),
            UNCACHEABLE_THRESHOLD
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_proxy_cache_lock_conditional() {
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .lock_timeout(PROXY_LOCK_TIMEOUT)
                .build()
                .unwrap(),
        );

        let app = Router::new()
            .route("/{key}", get(handler_conditional))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let req_count = 50;
        let backend_time = PROXY_LOCK_TIMEOUT / 4;
        let conditional = [(IF_NONE_MATCH, "\"etag\"")];

        // Conditional requests on a cold cache don't hold the lock, so they aren't passed
        // to the backend one at a time
        let start = tokio::time::Instant::now();
        let results = dispatch_concurrent_full(&app, "/key", req_count, &conditional).await;
        let elapsed = start.elapsed();
        assert!(elapsed < 2 * backend_time, "took {elapsed:?}");
        for (status, cache_status, _) in results {
            assert_eq!(status, StatusCode::NOT_MODIFIED);
            assert_eq!(
                cache_status,
                CacheStatus::Bypass(CacheBypassReason::Conditional)
            );
        }

        // And their 304s don't stop the coalescing for the key
        let (statuses, elapsed) = dispatch_concurrent(&app, "/key", req_count, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, req_count - 1));
        assert!(elapsed < 2 * backend_time, "took {elapsed:?}");

        // They're served the cached response, also when it's filled while they wait for the lock
        let leader = tokio::spawn({
            let app = app.clone();
            async move { dispatch_concurrent(&app, "/key2", 1, None).await }
        });
        sleep(backend_time / 10).await;

        for (status, cache_status, _) in
            dispatch_concurrent_full(&app, "/key2", req_count, &conditional).await
        {
            assert_eq!(status, StatusCode::OK);
            assert!(matches!(cache_status, CacheStatus::Hit(_)));
        }
        assert_eq!(count_misses_hits(&leader.await.unwrap().0), (1, 0));

        // Their responses aren't stored even if they're full, since they weren't fetched
        // under the lock & could replace a newer response stored meanwhile
        let since = [(IF_MODIFIED_SINCE, "Wed, 21 Oct 2015 07:28:00 GMT")];
        let results = dispatch_concurrent_full(&app, "/key3", 1, &since).await;
        assert_eq!(results[0].0, StatusCode::OK);
        assert_eq!(
            results[0].1,
            CacheStatus::Bypass(CacheBypassReason::Conditional)
        );

        let (statuses, _) = dispatch_concurrent(&app, "/key3", 1, None).await;
        assert_eq!(count_misses_hits(&statuses), (1, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn test_proxy_cache_lock_failing() {
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorTest)
                .lock_timeout(PROXY_LOCK_TIMEOUT)
                .build()
                .unwrap(),
        );

        let app = Router::new()
            .route("/{key}", get(handler_unavailable))
            .layer(from_fn_with_state(Arc::clone(&cache), middleware));

        let req_count = 50;
        let backend_time = PROXY_LOCK_TIMEOUT / 4;

        // Errors are uncacheable responses too, so while the backend is failing the requests
        // aren't passed to it one at a time, each waiting for the previous one to fail first.
        for _ in 0..2 {
            let start = tokio::time::Instant::now();
            let results = dispatch_concurrent_full(&app, "/key", req_count, &[]).await;
            let elapsed = start.elapsed();
            assert!(elapsed <= 3 * backend_time, "took {elapsed:?}");

            for (status, cache_status, _) in results {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(
                    cache_status,
                    CacheStatus::Bypass(CacheBypassReason::HTTPError)
                );
            }
        }
    }

    #[test]
    fn test_xfetch() {
        let now = Instant::now();
        let reqs = 10000;

        let entry = Entry {
            response: Response::builder().body(Bytes::new()).unwrap(),
            delta: 0.5,
            expires: now + Duration::from_secs(60),
        };

        // Check close to expiration
        let now2 = now + Duration::from_secs(58);
        let mut refresh = 0;
        for _ in 0..reqs {
            if entry.need_to_refresh(now2, 1.5) {
                refresh += 1;
            }
        }

        assert!(refresh > 550 && refresh < 800);

        // Check mid-expiration with small beta
        let now2 = now + Duration::from_secs(30);
        let mut refresh = 0;
        for _ in 0..reqs {
            if entry.need_to_refresh(now2, 1.0) {
                refresh += 1;
            }
        }

        assert_eq!(refresh, 0);

        // Check mid-expiration with high beta
        let now2 = now + Duration::from_secs(30);
        let mut refresh = 0;
        for _ in 0..reqs {
            if entry.need_to_refresh(now2, 10.0) {
                refresh += 1;
            }
        }

        assert!(refresh > 8);
    }
}

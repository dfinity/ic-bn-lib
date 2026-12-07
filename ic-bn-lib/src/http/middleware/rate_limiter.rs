use std::{
    future::ready,
    hash::Hash,
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Error, anyhow};
use arc_swap::ArcSwap;
use axum::{extract::Request, response::IntoResponse, response::Response};
use bytes::Bytes;
use futures::future::BoxFuture;
use governor::{
    Quota,
    clock::{Clock, DefaultClock, Reference},
    middleware::NoOpMiddleware,
    nanos::Nanos,
    state::{
        InMemoryState, NotKeyed, StateStore,
        keyed::{DashMapStateStore, ShrinkableKeyedStateStore},
    },
};
use http::{HeaderName, HeaderValue, StatusCode, header::RETRY_AFTER};
use tower::{Layer, Service};
use tracing::warn;

use crate::{constant_time_eq, hname, http::middleware::RemoteAddr};

pub const BYPASS_TOKEN_HEADER: HeaderName = hname!("x-ratelimit-bypass-token");

/// IPv6 prefix length that `IpKeyExtractor` groups addresses by. A single client usually
/// controls at least a /64, so keying on the full address would give it unlimited buckets.
pub const IPV6_PREFIX_LEN: u32 = 64;

/// Default maximum number of keys a rate limiter tracks.
///
/// Once reached, requests with keys that are not tracked yet are metered by a coarser key
/// (see `KeyExtractor::aggregates`), and share a single bucket only when there's none,
/// so they're limited rather than exempt.
/// As many of each coarser key are tracked, so a limiter holds up to this many times the
/// number of aggregates plus one buckets.
pub const MAX_KEYS: usize = 1_000_000;

/// Function giving a coarser key that an untracked key is metered by
pub type AggregateFn<K> = fn(&K) -> K;

/// Coarser keys an untracked key is metered by, from the finest
pub type Aggregates<K> = &'static [AggregateFn<K>];

/// Coarser keys for `ip_rate_limit_key` keys: their IPv4 /24 or IPv6 /48, then /16 or /32.
/// This way, while the store is full, one network's addresses don't share a bucket with
/// everyone else's but only with their own network's.
pub(crate) const IP_AGGREGATES: Aggregates<IpAddr> =
    &[|ip| ip_prefix(*ip, 24, 48), |ip| ip_prefix(*ip, 16, 32)];

fn ip_prefix(ip: IpAddr, v4_len: u32, v6_len: u32) -> IpAddr {
    match ip {
        IpAddr::V4(v) => IpAddr::V4((v.to_bits() & (u32::MAX << (32 - v4_len))).into()),
        IpAddr::V6(v) => IpAddr::V6((v.to_bits() & (u128::MAX << (128 - v6_len))).into()),
    }
}

/// `DashMap`-backed keyed state store that tracks at most `max_keys` keys. When it is full,
/// untracked keys are metered by their aggregate in the `coarser` store, which is bounded the
/// same way, or against one shared `overflow` bucket when there's no coarser store.
pub(crate) struct BoundedStateStore<K: Hash + Eq + Clone> {
    map: DashMapStateStore<K>,
    /// Number of keys in `map`, so that the capacity check doesn't lock every shard.
    /// It is only changed under the lock of the shard being inserted into or swept.
    count: AtomicUsize,
    overflow: InMemoryState,
    max_keys: usize,
    /// Number of requests from untracked keys since the last sweep
    overflowed: AtomicU64,
    /// Function giving the aggregate of a key, and the store of the aggregates
    coarser: Option<(AggregateFn<K>, Box<Self>)>,
}

impl<K: Hash + Eq + Clone> BoundedStateStore<K> {
    /// Creates a store with `max_keys` keys at each level of `aggregates`
    pub(crate) fn new(max_keys: usize, aggregates: Aggregates<K>) -> Self {
        Self {
            map: DashMapStateStore::default(),
            count: AtomicUsize::new(0),
            overflow: InMemoryState::default(),
            max_keys,
            overflowed: AtomicU64::new(0),
            coarser: aggregates
                .split_first()
                .map(|(f, rest)| (*f, Box::new(Self::new(max_keys, rest)))),
        }
    }

    // Not `measure_and_replace` itself, since recursing with `&F` would instantiate it endlessly.
    // `inherit` tells if a new key starts from its aggregate's state, only for client keys.
    fn measure<T, F, E>(&self, key: &K, f: &F, inherit: bool) -> Result<T, E>
    where
        F: Fn(Option<Nanos>) -> Result<(T, Nanos), E>,
    {
        if let Some(v) = self.map.get(key) {
            return v.measure_and_replace(&NotKeyed::NonKey, f);
        }

        // While holding the entry's lock, reserve a slot so that the bound is exact, or charge
        // the aggregate if there's none. Holding the lock means that a concurrent request
        // for the same key can't take a slot freed by a sweep before this one charged it.
        let v = match self.map.entry(key.clone()).or_try_insert_with(|| {
            // `fetch_update` is deprecated in favour of `try_update`, which older toolchains lack
            #[allow(deprecated)]
            let reserved = self
                .count
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                    (c < self.max_keys).then_some(c + 1)
                })
                .is_ok();
            if !reserved {
                self.overflowed.fetch_add(1, Ordering::Relaxed);
                return Err(match &self.coarser {
                    Some((agg, c)) => c.measure(&agg(key), f, false),
                    None => self.overflow.measure_and_replace(&NotKeyed::NonKey, f),
                });
            }

            // A new client key starts from its aggregate's state, even if its first request is
            // then rejected, so that a client that has just used it doesn't get a full burst on
            // top once a slot frees up. Coarser buckets aren't inherited, nor the shared overflow
            // one, and aggregates start fresh, as other networks may have depleted them.
            let state = InMemoryState::default();
            let agg_tat = self
                .coarser
                .as_ref()
                .filter(|_| inherit)
                .and_then(|(agg, c)| c.map.get(&agg(key)).and_then(|v| tat(&v)));
            if let Some(t) = agg_tat {
                let _: Result<(), ()> =
                    state.measure_and_replace(&NotKeyed::NonKey, |_| Ok(((), t)));
            }
            Ok(state)
        }) {
            Ok(v) => v,
            Err(overflow_result) => return overflow_result,
        };

        v.measure_and_replace(&NotKeyed::NonKey, f)
    }
}

/// Reads a bucket's theoretical arrival time without changing it, `None` meaning a fresh bucket
fn tat(state: &InMemoryState) -> Option<Nanos> {
    state
        .measure_and_replace(&NotKeyed::NonKey, Err::<((), Nanos), _>)
        .err()
        .flatten()
}

impl<K: Hash + Eq + Clone> StateStore for BoundedStateStore<K> {
    type Key = K;

    fn measure_and_replace<T, F, E>(&self, key: &Self::Key, f: F) -> Result<T, E>
    where
        F: Fn(Option<Nanos>) -> Result<(T, Nanos), E>,
    {
        self.measure(key, &f, true)
    }
}

impl<K: Hash + Eq + Clone> ShrinkableKeyedStateStore<K> for BoundedStateStore<K> {
    fn retain_recent(&self, drop_below: Nanos) {
        // Drop the buckets that have refilled, like `DashMapStateStore` does
        self.map.retain(|_, v| {
            let keep = tat(v).is_some_and(|t| t > drop_below);
            if !keep {
                self.count.fetch_sub(1, Ordering::Relaxed);
            }
            keep
        });

        // Sweeps run at most every few seconds, which rate-limits this
        let n = self.overflowed.swap(0, Ordering::Relaxed);
        if n > 0 {
            warn!(
                "Rate limiter: {} keys tracked out of {} at most, {n} requests from untracked keys since the last sweep were metered by {}",
                self.len(),
                self.max_keys,
                if self.coarser.is_some() {
                    "their aggregate"
                } else {
                    "one shared bucket"
                }
            );
        }

        if let Some((_, c)) = &self.coarser {
            c.retain_recent(drop_below);
        }
    }

    fn shrink_to_fit(&self) {
        self.map.shrink_to_fit();
        if let Some((_, c)) = &self.coarser {
            c.shrink_to_fit();
        }
    }

    fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The `governor` rate limiter type that backs this middleware, generic over the clock so
/// that tests can inject `governor::clock::FakeRelativeClock` instead of the real-time
/// default clock.
pub(crate) type GovRateLimiter<K, C> =
    governor::RateLimiter<K, BoundedStateStore<K>, C, NoOpMiddleware<<C as Clock>::Instant>>;

/// Removes refilled buckets from the limiter from time to time, and sooner when it is full so
/// that new keys don't stay on the overflow bucket. The sweep walks the whole map, so it runs
/// off the request path, and only from the caller that wins the `last_cleanup` timestamp swap.
pub(crate) fn sweep_if_due<K, C>(
    limiter: &Arc<GovRateLimiter<K, C>>,
    last_cleanup: &ArcSwap<C::Instant>,
    max_keys: usize,
) where
    K: Hash + Eq + Clone + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
{
    /// Stale entries cleanup interval - 5 minutes
    const CLEANUP_INTERVAL: Nanos = Nanos::new(300_000_000_000);
    /// Cleanup interval while the store is full - 5 seconds
    const CLEANUP_INTERVAL_FULL: Nanos = Nanos::new(5_000_000_000);

    let now = limiter.clock().now();
    let last = last_cleanup.load();
    let since = now.duration_since(**last);
    if !(since > CLEANUP_INTERVAL || (since > CLEANUP_INTERVAL_FULL && limiter.len() >= max_keys)) {
        return;
    }

    if !Arc::ptr_eq(&last_cleanup.compare_and_swap(&last, Arc::new(now)), &last) {
        return;
    }

    let limiter = limiter.clone();
    let sweep = move || {
        limiter.retain_recent();
        limiter.shrink_to_fit();
    };
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn_blocking(sweep);
    } else {
        // No Tokio runtime: use a plain thread. If it fails, a later sweep catches up.
        let _ = std::thread::Builder::new().spawn(sweep);
    }
}

/// Converts an IP address into a per-client rate-limiting key.
///
/// IPv4 addresses are used as is (IPv4-mapped IPv6 ones are converted to IPv4),
/// IPv6 addresses are truncated to their `IPV6_PREFIX_LEN` prefix since a single
/// client usually controls the whole prefix.
pub const fn ip_rate_limit_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) => IpAddr::V6(Ipv6Addr::from_bits(
            v.to_bits() & (u128::MAX << (128 - IPV6_PREFIX_LEN)),
        )),
        v4 => v4,
    }
}

/// Converts a `governor` wait-time into a whole-second `Retry-After` value. Rounds down, but
/// never advertises less than 1 second.
fn retry_after_seconds(wait_time: Duration) -> u32 {
    std::cmp::max(wait_time.as_secs(), 1) as u32
}

/// Extracts a rate-limiting key from the request. Returns `None` if a key cannot be
/// determined, in which case the request is rejected rather than let through unlimited.
pub trait KeyExtractor: Clone + Send + Sync + 'static {
    type Key: Clone + Eq + Hash + Send + Sync + 'static;

    fn extract<B>(&self, req: &Request<B>) -> Option<Self::Key>;

    /// Functions giving coarser keys, from the finest, that requests with keys not tracked
    /// because the limiter is full are metered by, each with its own bucket. Without any,
    /// they all share a single bucket.
    ///
    /// They're chained: the first one gets the extracted key, and each next one the key
    /// returned by the previous one, when that one is not tracked either.
    fn aggregates() -> Aggregates<Self::Key> {
        &[]
    }
}

/// Decides if the rate-limiting for the given request should be bypassed
pub trait Bypasser: Clone + Send + Sync + 'static {
    fn should_bypass<B>(&self, req: &Request<B>) -> bool;
}

/// Extracts an IP from the request as a rate-limiting key.
/// IPv4 addresses are used as is (IPv4-mapped IPv6 ones are converted to IPv4),
/// IPv6 addresses are truncated to their `IPV6_PREFIX_LEN` prefix.
#[derive(Clone)]
pub struct IpKeyExtractor;

impl KeyExtractor for IpKeyExtractor {
    type Key = IpAddr;

    fn extract<B>(&self, req: &Request<B>) -> Option<Self::Key> {
        req.extensions()
            .get::<RemoteAddr>()
            .map(|x| ip_rate_limit_key(x.0))
    }

    fn aggregates() -> Aggregates<Self::Key> {
        IP_AGGREGATES
    }
}

/// Extracts a constant key so that all requests share a single rate-limiting bucket
#[derive(Clone)]
pub struct GlobalKeyExtractor;

impl KeyExtractor for GlobalKeyExtractor {
    type Key = ();

    fn extract<B>(&self, _req: &Request<B>) -> Option<Self::Key> {
        Some(())
    }
}

/// Bypasser implementation that checks for a token in the request header `x-ratelimit-bypass-token`.
/// An empty token never matches, so it never bypasses.
#[derive(Clone)]
pub struct TokenBypasser(Bytes);

impl TokenBypasser {
    pub fn new(token: impl Into<Bytes>) -> Self {
        Self(token.into())
    }
}

impl Bypasser for TokenBypasser {
    fn should_bypass<B>(&self, req: &Request<B>) -> bool {
        req.headers()
            .get(BYPASS_TOKEN_HEADER)
            .map(|x| x.as_bytes())
            .is_some_and(|x| constant_time_eq(x, &self.0))
    }
}

/// Default Bypasser implementation that never bypasses any requests
#[derive(Clone)]
pub struct NeverBypasser;

impl Bypasser for NeverBypasser {
    fn should_bypass<B>(&self, _req: &Request<B>) -> bool {
        false
    }
}

struct RateLimiterState<K: KeyExtractor, R, BP: Bypasser = NeverBypasser, C: Clock = DefaultClock> {
    key_extractor: K,
    limiter: Arc<GovRateLimiter<K::Key, C>>,
    rate_limited_response: R,
    bypasser: BP,
    last_cleanup: ArcSwap<C::Instant>,
    max_keys: usize,
}

/// Ratelimiter that implements Tower Service
#[derive(Clone)]
pub struct RateLimiter<S, K: KeyExtractor, R, BP: Bypasser = NeverBypasser, C: Clock = DefaultClock>
{
    state: Arc<RateLimiterState<K, R, BP, C>>,
    inner: S,
}

/// Implement Tower Service for RateLimiter
impl<S, K, R, BP, C> Service<Request> for RateLimiter<S, K, R, BP, C>
where
    S: Service<Request, Response = Response> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    K: KeyExtractor,
    R: IntoResponse + Clone + Send + Sync + 'static,
    BP: Bypasser,
    C: Clock + Send + Sync + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request) -> Self::Future {
        // Check that bypasser is configured and tells us to bypass
        let bypass = self.state.bypasser.should_bypass(&request);

        // Clean up stale entries from time to time
        sweep_if_due(
            &self.state.limiter,
            &self.state.last_cleanup,
            self.state.max_keys,
        );

        // If bypassing - call the wrapped service directly
        if bypass {
            let fut = self.inner.call(request);
            return Box::pin(fut);
        }

        // Fail if we can't determine a rate-limiting key for the request
        let Some(key) = self.state.key_extractor.extract(&request) else {
            let response = (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to extract rate limiting key",
            )
                .into_response();

            return Box::pin(ready(Ok(response)));
        };

        match self.state.limiter.check_key(&key) {
            Ok(()) => Box::pin(self.inner.call(request)),

            Err(not_until) => {
                let wait_time = not_until.wait_time_from(self.state.limiter.clock().now());
                let retry_secs = retry_after_seconds(wait_time);

                let mut response = self.state.rate_limited_response.clone().into_response();
                let header_value =
                    HeaderValue::from_maybe_shared(Bytes::from(retry_secs.to_string())).unwrap();
                response.headers_mut().insert(RETRY_AFTER, header_value);

                Box::pin(ready(Ok(response)))
            }
        }
    }
}

/// Layer usable as an Axum middleware
#[derive(Clone, derive_new::new)]
pub struct RateLimiterLayer<
    K: KeyExtractor,
    R,
    BP: Bypasser = NeverBypasser,
    C: Clock = DefaultClock,
> {
    state: Arc<RateLimiterState<K, R, BP, C>>,
}

impl<S, K, R, BP, C> Layer<S> for RateLimiterLayer<K, R, BP, C>
where
    S: Clone,
    K: KeyExtractor,
    R: IntoResponse + Clone + Send + Sync + 'static,
    BP: Bypasser,
    C: Clock + Send + Sync + 'static,
{
    type Service = RateLimiter<S, K, R, BP, C>;

    fn layer(&self, inner: S) -> Self::Service {
        RateLimiter {
            inner,
            state: self.state.clone(),
        }
    }
}

/// Create unkeyed rate-limiter
pub fn layer_global<R: IntoResponse + Clone + Send + Sync + 'static, BP: Bypasser>(
    rps: u32,
    burst_size: u32,
    rate_limited_response: R,
    bypasser: BP,
) -> Result<RateLimiterLayer<GlobalKeyExtractor, R, BP>, Error> {
    layer(
        rps,
        burst_size,
        GlobalKeyExtractor,
        rate_limited_response,
        bypasser,
    )
}

/// Create ratelimiter keyed by IP
pub fn layer_by_ip<R: IntoResponse + Clone + Send + Sync + 'static, BP: Bypasser>(
    rps: u32,
    burst_size: u32,
    rate_limited_response: R,
    bypasser: BP,
) -> Result<RateLimiterLayer<IpKeyExtractor, R, BP>, Error> {
    layer(
        rps,
        burst_size,
        IpKeyExtractor,
        rate_limited_response,
        bypasser,
    )
}

/// Create a ratelimiter with a provided key extractor
pub fn layer<K: KeyExtractor, R: IntoResponse + Clone + Send + Sync + 'static, BP: Bypasser>(
    rps: u32,
    burst_size: u32,
    key_extractor: K,
    rate_limited_response: R,
    bypasser: BP,
) -> Result<RateLimiterLayer<K, R, BP>, Error> {
    layer_with_max_keys(
        rps,
        burst_size,
        key_extractor,
        rate_limited_response,
        bypasser,
        MAX_KEYS,
    )
}

/// Create a ratelimiter with a provided key extractor that tracks at most `max_keys` keys,
/// and as many of each of the extractor's aggregates
pub fn layer_with_max_keys<
    K: KeyExtractor,
    R: IntoResponse + Clone + Send + Sync + 'static,
    BP: Bypasser,
>(
    rps: u32,
    burst_size: u32,
    key_extractor: K,
    rate_limited_response: R,
    bypasser: BP,
    max_keys: usize,
) -> Result<RateLimiterLayer<K, R, BP>, Error> {
    if max_keys == 0 {
        return Err(anyhow!("max keys is zero"));
    }

    layer_with_clock(
        rps,
        burst_size,
        key_extractor,
        rate_limited_response,
        bypasser,
        DefaultClock::default(),
        max_keys,
    )
}

/// Create a ratelimiter with a provided key extractor and clock. This custom clock is there so
/// that tests can supply a `FakeRelativeClock` and drive the rate limiter's
/// time deterministically, without depending on real wall-clock delays.
fn layer_with_clock<
    K: KeyExtractor,
    R: IntoResponse + Clone + Send + Sync + 'static,
    BP: Bypasser,
    C: Clock,
>(
    rps: u32,
    burst_size: u32,
    key_extractor: K,
    rate_limited_response: R,
    bypasser: BP,
    clock: C,
    max_keys: usize,
) -> Result<RateLimiterLayer<K, R, BP, C>, Error> {
    let period = Duration::from_secs(1)
        .checked_div(rps)
        .ok_or_else(|| anyhow!("RPS is zero"))?;

    let burst = NonZeroU32::new(burst_size).ok_or_else(|| anyhow!("burst size is zero"))?;

    let quota = Quota::with_period(period)
        .ok_or_else(|| anyhow!("period is zero"))?
        .allow_burst(burst);

    let store = BoundedStateStore::new(max_keys, K::aggregates());
    let limiter = Arc::new(GovRateLimiter::<K::Key, C>::new(quota, store, clock));
    let last_cleanup = ArcSwap::new(limiter.clock().now().into());

    Ok(RateLimiterLayer {
        state: Arc::new(RateLimiterState {
            key_extractor,
            limiter,
            rate_limited_response,
            bypasser,
            last_cleanup,
            max_keys,
        }),
    })
}

#[cfg(test)]
mod test {
    use super::*;

    use axum::{
        Router,
        body::{Body, to_bytes},
        extract::Request,
        response::IntoResponse,
        routing::post,
    };
    use governor::clock::FakeRelativeClock;
    use http::{Method, StatusCode};
    use std::str::FromStr;
    use tower::Service;

    async fn handler(_request: Request<Body>) -> impl IntoResponse {
        "test_call"
    }

    async fn send_request(
        router: &mut Router,
        ip: &str,
    ) -> Result<http::Response<Body>, std::convert::Infallible> {
        let mut request = Request::post("/").body(Body::from("".to_string())).unwrap();
        request
            .extensions_mut()
            .insert(RemoteAddr(IpAddr::from_str(ip).unwrap()));
        router.call(request).await
    }

    /// Sends a request without a key, which triggers a due sweep but leaves the store
    /// untouched, and waits for the background sweep to empty the store
    async fn sweep(router: &mut Router, limiter: &GovRateLimiter<IpAddr, FakeRelativeClock>) {
        let request = Request::post("/").body(Body::empty()).unwrap();
        router.call(request).await.unwrap();
        for _ in 0..500 {
            if limiter.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("sweep didn't empty the store");
    }

    fn retry_after_header(response: &http::Response<Body>) -> u32 {
        response
            .headers()
            .get(http::header::RETRY_AFTER)
            .expect("Retry-After header missing on 429 response")
            .to_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    #[test]
    fn test_retry_after_seconds() {
        // Rounds down, but never below 1 second
        assert_eq!(retry_after_seconds(Duration::from_millis(0)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(500)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(999)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1000)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1999)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(2000)), 2);
        assert_eq!(retry_after_seconds(Duration::from_millis(2999)), 2);
        assert_eq!(retry_after_seconds(Duration::from_secs(10)), 10);
    }

    #[test]
    fn test_layer_rejects_zero_rps() {
        assert!(
            layer(
                0,
                5,
                IpKeyExtractor,
                (StatusCode::TOO_MANY_REQUESTS, "foo"),
                NeverBypasser,
            )
            .is_err()
        );
    }

    #[test]
    fn test_layer_rejects_zero_burst_size() {
        assert!(
            layer(
                5,
                0,
                IpKeyExtractor,
                (StatusCode::TOO_MANY_REQUESTS, "foo"),
                NeverBypasser,
            )
            .is_err()
        );
    }

    // Uses a `FakeRelativeClock` so token refills are driven by explicit
    // advances rather than sleeps
    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_rps_limit() {
        let rps = 5;
        let burst_size = 5; // how many requests can go through at once (without delay)
        let period = Duration::from_secs(1) / rps; // time for one token to refill

        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            rps,
            burst_size,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            MAX_KEYS,
        )
        .expect("failed to build middleware");

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Initial burst of 5 requests should succeed and fills full burst capacity
        for _ in 0..5 {
            let result = send_request(&mut app, "1.1.1.1").await.unwrap();
            assert_eq!(result.status(), StatusCode::OK);
        }

        // For 6th request no tokens left => 429
        let result = send_request(&mut app, "1.1.1.1").await.unwrap();
        assert_eq!(result.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(retry_after_header(&result), 1);

        // Advance the fake clock by exactly one token's worth of time (no real waiting)
        clock.advance(period);
        let result = send_request(&mut app, "1.1.1.1").await.unwrap();
        assert_eq!(result.status(), StatusCode::OK);

        // Bucket is empty again, request should fail
        let result = send_request(&mut app, "1.1.1.1").await.unwrap();
        assert_eq!(result.status(), StatusCode::TOO_MANY_REQUESTS);

        // Advance for 2 tokens to be available, next 2 requests succeed
        clock.advance(2 * period);
        for _ in 0..2 {
            let result = send_request(&mut app, "1.1.1.1").await.unwrap();
            assert_eq!(result.status(), StatusCode::OK);
        }

        // Bucket is empty again, request should fail
        let result = send_request(&mut app, "1.1.1.1").await.unwrap();
        assert_eq!(result.status(), StatusCode::TOO_MANY_REQUESTS);

        // Advance for 5 tokens (full burst), next 5 requests succeed
        clock.advance(5 * period);
        for _ in 0..5 {
            let result = send_request(&mut app, "1.1.1.1").await.unwrap();
            assert_eq!(result.status(), StatusCode::OK);
        }

        // Bucket is empty again, requests should fail
        for _ in 0..2 {
            let result = send_request(&mut app, "1.1.1.1").await.unwrap();
            assert_eq!(result.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_retry_after_decreases_as_clock_advances() {
        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            1,
            1,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            MAX_KEYS,
        )
        .expect("failed to build middleware");

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Consume the only token
        let result = send_request(&mut app, "1.1.1.1").await.unwrap();
        assert_eq!(result.status(), StatusCode::OK);

        // Full period (1s) remaining
        let result = send_request(&mut app, "1.1.1.1").await.unwrap();
        assert_eq!(result.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(retry_after_header(&result), 1);

        // Once the period has fully elapsed the token is available again
        clock.advance(Duration::from_secs(1));
        let result = send_request(&mut app, "1.1.1.1").await.unwrap();
        assert_eq!(result.status(), StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_per_key_independence() {
        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            1,
            1,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            MAX_KEYS,
        )
        .expect("failed to build middleware");

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // IP A consumes its only token and gets rate-limited
        assert_eq!(
            send_request(&mut app, "1.1.1.1").await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            send_request(&mut app, "1.1.1.1").await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // IP B has its own independent bucket and is unaffected
        assert_eq!(
            send_request(&mut app, "2.2.2.2").await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            send_request(&mut app, "2.2.2.2").await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_returns_server_error() {
        let rps = 1;
        let burst_size = 1;

        let rate_limiter_mw = layer(
            rps,
            burst_size,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
        )
        .expect("failed to build middleware");

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Send request without connection info, i.e. without ip address.
        let request = Request::post("/").body(Body::from("".to_string())).unwrap();
        let result = app.call(request).await.unwrap();

        assert_eq!(result.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(result.into_body(), 1024).await.unwrap().to_vec();
        assert_eq!(body, b"Unable to extract rate limiting key");
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_bypass_token() {
        let rate_limiter_mw = layer(
            1,
            10,
            GlobalKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            TokenBypasser::new("top_secret_token"),
        )
        .expect("failed to build middleware");

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // First 10 pass
        for _ in 0..10 {
            let req = Request::builder()
                .method(Method::POST)
                .body(Body::empty())
                .unwrap();
            let res = app.call(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        // Then all blocked
        for _ in 0..100 {
            let req = Request::builder()
                .method(Method::POST)
                .body(Body::empty())
                .unwrap();
            let res = app.call(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        }

        // But pass with a token
        for _ in 0..100 {
            let req = Request::builder()
                .method(Method::POST)
                .header(BYPASS_TOKEN_HEADER, "top_secret_token")
                .body(Body::empty())
                .unwrap();
            let res = app.call(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        // And doesn't work with a bad token
        for _ in 0..100 {
            let req = Request::builder()
                .method(Method::POST)
                .header(BYPASS_TOKEN_HEADER, "not_very_secret")
                .body(Body::empty())
                .unwrap();
            let res = app.call(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_empty_bypass_token_never_bypasses() {
        // The fake clock never advances, so the bucket can't refill mid-test
        let rate_limiter_mw = layer_with_clock(
            1,
            1,
            GlobalKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            TokenBypasser::new(""),
            FakeRelativeClock::default(),
            MAX_KEYS,
        )
        .expect("failed to build middleware");

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Use up the burst
        let req = Request::post("/").body(Body::empty()).unwrap();
        assert_eq!(app.call(req).await.unwrap().status(), StatusCode::OK);

        // An empty, an arbitrary or no header at all: all rate-limited
        for token in [Some(""), Some("foo"), None] {
            let mut req = Request::post("/");
            if let Some(v) = token {
                req = req.header(BYPASS_TOKEN_HEADER, v);
            }
            let res = app.call(req.body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS, "{token:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_cleans_up_stale_entries() {
        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            1,
            1,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            MAX_KEYS,
        )
        .expect("failed to build middleware");

        // Keep a handle to the underlying governor limiter so we can observe how many
        // keys it's tracking, independently of the middleware wrapping it.
        let state = rate_limiter_mw.state.clone();
        let limiter = &state.limiter;

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Two distinct keys get tracked in the limiter's state
        send_request(&mut app, "1.1.1.1").await.unwrap();
        send_request(&mut app, "2.2.2.2").await.unwrap();
        assert_eq!(limiter.len(), 2);

        // Advancing by less than the cleanup interval (10 minutes) leaves stale
        // entries in place, even though their buckets have long since refilled.
        clock.advance(Duration::from_secs(60));
        send_request(&mut app, "3.3.3.3").await.unwrap();
        assert_eq!(limiter.len(), 3);

        // Once the cleanup interval has elapsed, the next request triggers a background
        // sweep that drops entries indistinguishable from a fresh bucket -- i.e. all three
        // previously-seen keys.
        clock.advance(Duration::from_secs(600));
        sweep(&mut app, limiter).await;
        send_request(&mut app, "4.4.4.4").await.unwrap();
        assert_eq!(limiter.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_groups_ipv6_by_prefix() {
        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            1,
            3,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            MAX_KEYS,
        )
        .expect("failed to build middleware");

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Different addresses in the same /64 draw from one bucket, exactly
        // like the same number of requests from a single address would
        for ip in ["2001:db8::1", "2001:db8::ffff:2", "2001:db8::abcd:0:0:3"] {
            assert_eq!(
                send_request(&mut app, ip).await.unwrap().status(),
                StatusCode::OK
            );
        }
        assert_eq!(
            send_request(&mut app, "2001:db8::4")
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // Another /64 has its own bucket
        assert_eq!(
            send_request(&mut app, "2001:db8:0:1::1")
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // IPv4 is unchanged, and an IPv4-mapped address shares the IPv4 bucket
        for _ in 0..3 {
            assert_eq!(
                send_request(&mut app, "1.1.1.1").await.unwrap().status(),
                StatusCode::OK
            );
        }
        assert_eq!(
            send_request(&mut app, "::ffff:1.1.1.1")
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            send_request(&mut app, "1.1.1.2").await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_bounds_tracked_keys() {
        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            1,
            1,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            2,
        )
        .expect("failed to build middleware");

        let state = rate_limiter_mw.state.clone();
        let limiter = &state.limiter;

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Fill up the store
        for ip in ["1.1.1.1", "2.2.2.2"] {
            assert_eq!(
                send_request(&mut app, ip).await.unwrap().status(),
                StatusCode::OK
            );
        }

        // New keys are not tracked, they share the bucket of their /24 or /48 instead
        for ip in ["3.3.3.3", "4.4.4.4"] {
            assert_eq!(
                send_request(&mut app, ip).await.unwrap().status(),
                StatusCode::OK
            );
        }
        for ip in ["3.3.3.4", "4.4.4.4"] {
            assert_eq!(
                send_request(&mut app, ip).await.unwrap().status(),
                StatusCode::TOO_MANY_REQUESTS
            );
        }

        // Then, as there can be 2 of those too, of their /16 or /32
        for ip in ["5.5.5.5", "2001:db8::1"] {
            assert_eq!(
                send_request(&mut app, ip).await.unwrap().status(),
                StatusCode::OK
            );
        }
        assert_eq!(
            send_request(&mut app, "5.5.6.6").await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // And finally of a single shared bucket
        assert_eq!(
            send_request(&mut app, "6.6.6.6").await.unwrap().status(),
            StatusCode::OK
        );
        for ip in ["7.7.7.7", "2001:db9::1"] {
            assert_eq!(
                send_request(&mut app, ip).await.unwrap().status(),
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        assert_eq!(limiter.len(), 2);

        // Tracked keys keep their own buckets
        assert_eq!(
            send_request(&mut app, "1.1.1.1").await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        clock.advance(Duration::from_secs(1));
        assert_eq!(
            send_request(&mut app, "1.1.1.1").await.unwrap().status(),
            StatusCode::OK
        );

        // While full, a sweep runs well before the regular interval and drops the refilled
        // buckets, so new keys get their own buckets again
        clock.advance(Duration::from_secs(10));
        sweep(&mut app, limiter).await;

        assert_eq!(
            send_request(&mut app, "7.7.7.7").await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(limiter.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_promoted_key_keeps_overflow_debt() {
        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            1,
            1,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            1,
        )
        .expect("failed to build middleware");

        let state = rate_limiter_mw.state.clone();
        let limiter = &state.limiter;

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Fill the store, then use the bucket of its /24 from another key
        assert_eq!(
            send_request(&mut app, "1.1.1.1").await.unwrap().status(),
            StatusCode::OK
        );
        clock.advance(Duration::from_secs(2));
        assert_eq!(
            send_request(&mut app, "2.2.2.2").await.unwrap().status(),
            StatusCode::OK
        );

        // A sweep frees the slot, but the key that just used its /24's bucket
        // doesn't get a fresh burst on top of it
        limiter.retain_recent();
        assert!(limiter.is_empty());
        for _ in 0..2 {
            assert_eq!(
                send_request(&mut app, "2.2.2.2").await.unwrap().status(),
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        assert_eq!(limiter.len(), 1);

        clock.advance(Duration::from_secs(1));
        assert_eq!(
            send_request(&mut app, "2.2.2.2").await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_new_key_ignores_others_debt() {
        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            1,
            2,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            1,
        )
        .expect("failed to build middleware");

        let state = rate_limiter_mw.state.clone();
        let limiter = &state.limiter;

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Fill the store, then deplete the shared bucket of the last level
        assert_eq!(
            send_request(&mut app, "1.1.1.1").await.unwrap().status(),
            StatusCode::OK
        );
        clock.advance(Duration::from_millis(1500));
        for (ip, status) in [
            ("2.2.2.2", StatusCode::OK),
            ("3.3.3.3", StatusCode::OK),
            ("4.4.4.4", StatusCode::OK),
            ("5.5.5.5", StatusCode::OK),
            ("6.6.6.6", StatusCode::TOO_MANY_REQUESTS),
        ] {
            assert_eq!(send_request(&mut app, ip).await.unwrap().status(), status);
        }

        // Once a slot frees up, an unrelated client gets a full bucket
        clock.advance(Duration::from_millis(500));
        limiter.retain_recent();
        assert!(limiter.is_empty());
        for status in [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            assert_eq!(
                send_request(&mut app, "7.7.7.7").await.unwrap().status(),
                status
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_new_aggregate_ignores_coarser_debt() {
        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            1,
            1,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            1,
        )
        .expect("failed to build middleware");

        let state = rate_limiter_mw.state.clone();
        let limiter = &state.limiter;

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        // Fill the client and /24 levels, then deplete a /16's bucket
        for ip in ["1.1.1.1", "2.2.2.2"] {
            assert_eq!(
                send_request(&mut app, ip).await.unwrap().status(),
                StatusCode::OK
            );
        }
        clock.advance(Duration::from_millis(1500));
        assert_eq!(
            send_request(&mut app, "3.3.3.3").await.unwrap().status(),
            StatusCode::OK
        );

        // A sweep frees the client and /24 slots while the /16's bucket is still depleted
        clock.advance(Duration::from_millis(500));
        limiter.retain_recent();
        assert!(limiter.is_empty());
        assert_eq!(
            send_request(&mut app, "9.9.9.9").await.unwrap().status(),
            StatusCode::OK
        );

        // Another /24 of that /16 gets a fresh bucket, still shared within the /24
        assert_eq!(
            send_request(&mut app, "3.3.4.4").await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            send_request(&mut app, "3.3.4.5").await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[test]
    fn test_bounded_store_aggregates_when_full() {
        let store = BoundedStateStore::new(100, IP_AGGREGATES);
        // Allows 2 requests per bucket
        let check = |ip: &str| {
            store
                .measure_and_replace(&ip_rate_limit_key(ip.parse().unwrap()), |v| {
                    let n = v.map_or(0, u64::from);
                    if n < 2 {
                        Ok(((), Nanos::from(n + 1)))
                    } else {
                        Err(())
                    }
                })
                .is_ok()
        };

        // A single /48 holds the whole store
        let passed = (0..10_000)
            .filter(|i| check(&format!("2001:db8:0:{i:x}::1")))
            .count();
        // 100 tracked /64s, then all the others on the /48's bucket
        assert_eq!(passed, 100 + 2);

        // Clients in it remain limited
        assert!(!check("2001:db8:0:ffff::1"));

        // Unrelated clients get their usual quota
        for ip in ["2001:db8:1::1", "2001:db9::1", "1.2.3.4", "5.6.7.8"] {
            assert!(check(ip), "{ip}");
            assert!(check(ip), "{ip}");
            assert!(!check(ip), "{ip}");
        }

        // The store remains bounded, the aggregates' use counted
        let (_, l1) = store.coarser.as_ref().unwrap();
        let (_, l2) = l1.coarser.as_ref().unwrap();
        assert_eq!(store.map.len(), 100);
        assert_eq!(l1.map.len(), 5);
        assert_eq!(l2.map.len(), 0);
        assert_eq!(store.overflowed.load(Ordering::Relaxed), 9_900 + 1 + 4 * 3);
    }

    #[test]
    fn test_bounded_store_concurrent_accounting() {
        const AGGREGATES: Aggregates<u32> = &[|k| k / 100];
        let store = BoundedStateStore::new(100, AGGREGATES);

        // Insert distinct keys from several threads while another one keeps sweeping
        std::thread::scope(|s| {
            for t in 0..8u32 {
                let store = &store;
                s.spawn(move || {
                    for i in 0..10_000 {
                        let _: Result<(), ()> = store
                            .measure_and_replace(&(t * 10_000 + i), |_| Ok(((), Nanos::from(1))));
                    }
                });
            }

            s.spawn(|| {
                for _ in 0..1_000 {
                    store.retain_recent(Nanos::from(1));
                }
            });
        });

        // The count matches the map and the bound is never exceeded, at any level
        let (_, coarser) = store.coarser.as_ref().unwrap();
        for s in [&store, coarser] {
            assert_eq!(s.count.load(Ordering::Relaxed), s.map.len());
            assert!(s.map.len() <= 100);
        }
    }

    #[test]
    fn test_rate_limiter_sweeps_without_tokio_runtime() {
        let clock = FakeRelativeClock::default();
        let rate_limiter_mw = layer_with_clock(
            1,
            1,
            IpKeyExtractor,
            (StatusCode::TOO_MANY_REQUESTS, "foo"),
            NeverBypasser,
            clock.clone(),
            MAX_KEYS,
        )
        .expect("failed to build middleware");

        let state = rate_limiter_mw.state.clone();
        let limiter = &state.limiter;

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        futures::executor::block_on(send_request(&mut app, "1.1.1.1")).unwrap();

        // A due sweep runs on a plain thread instead of panicking
        clock.advance(Duration::from_secs(600));
        let result = futures::executor::block_on(send_request(&mut app, "2.2.2.2")).unwrap();
        assert_eq!(result.status(), StatusCode::OK);

        for _ in 0..500 {
            if limiter.len() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(limiter.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_layer_global_wrapper() {
        let rate_limiter_mw =
            layer_global(2, 2, (StatusCode::TOO_MANY_REQUESTS, "foo"), NeverBypasser).unwrap();

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        for _ in 0..2 {
            let req = Request::builder()
                .method(Method::POST)
                .body(Body::empty())
                .unwrap();
            let res = app.call(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        let req = Request::builder()
            .method(Method::POST)
            .body(Body::empty())
            .unwrap();
        let res = app.call(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test(start_paused = true)]
    async fn test_layer_by_ip_wrapper() {
        let rate_limiter_mw =
            layer_by_ip(2, 2, (StatusCode::TOO_MANY_REQUESTS, "foo"), NeverBypasser).unwrap();

        let mut app = Router::new()
            .route("/", post(handler))
            .layer(rate_limiter_mw);

        for _ in 0..2 {
            let result = send_request(&mut app, "1.1.1.1").await.unwrap();
            assert_eq!(result.status(), StatusCode::OK);
        }

        let result = send_request(&mut app, "1.1.1.1").await.unwrap();
        assert_eq!(result.status(), StatusCode::TOO_MANY_REQUESTS);
    }
}

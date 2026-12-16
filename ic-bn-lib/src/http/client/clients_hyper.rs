use std::{
    fmt::Debug,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};

use ahash::RandomState;
use async_trait::async_trait;
use axum::body::Body as AxumBody;
use bytes::Bytes;
use futures::task::AtomicWaker;
use http::{Request, Response, Version, uri::Scheme};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper_rustls::{FixedServerNameResolver, HttpsConnector};
use hyper_util::{
    client::legacy::{Client as ClientHyper, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};
use moka::sync::{Cache, CacheBuilder};
use prometheus::{IntGauge, Registry};
use rustls::pki_types::DnsName;
use tokio::{
    task::AbortHandle,
    time::{Sleep, sleep, timeout_at},
};
use tracing::debug;

use super::Metrics;
use crate::{
    dns::{resolvers::CloneableHyperDnsResolver, resolvers::Resolver},
    http::{
        Error,
        client::{ClientHttp, ClientOptions, HttpVersion},
    },
};

/// Hyper-based client with a generic body and resolver
#[derive(Debug, Clone)]
pub struct HyperClient<B, R = Resolver> {
    cli: ClientHyper<HttpsConnector<HttpConnector<R>>, B>,
    timeout: Duration,
    timeout_read: Duration,
    http2_unread_body_timeout: Option<Duration>,
}

/// Response body that fails with `Error::BodyTimedOut` if a single read takes longer
/// than `timeout_read` or if the overall request deadline passes.
pub(crate) struct TimeoutBody {
    inner: Incoming,
    timeout_read: Duration,
    read: Pin<Box<Sleep>>,
    read_armed: bool,
    deadline: Pin<Box<Sleep>>,
}

impl Body for TimeoutBody {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.get_mut().poll_frame_with(cx, None)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl TimeoutBody {
    /// Polls the body like `poll_frame()`, but polls the response body with `body_waker`,
    /// if given, instead of the waker of `cx`, which the timers are polled with.
    fn poll_frame_with(
        &mut self,
        cx: &mut Context<'_>,
        body_waker: Option<&Waker>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        // Check the timers before the inner body so that frames buffered past a deadline
        // aren't handed out. A body that has already ended can't time out anymore.
        if !self.inner.is_end_stream() && self.timed_out(cx) {
            return Poll::Ready(Some(Err(Error::BodyTimedOut)));
        }

        let res = match body_waker {
            Some(v) => self.poll_inner(&mut Context::from_waker(v)),
            None => self.poll_inner(cx),
        };
        if res.is_ready() {
            self.read_armed = false;
            return res;
        }

        // Start the per-read timer when we begin waiting for the next frame
        if !self.read_armed {
            self.read_armed = true;
            self.read.set(sleep(self.timeout_read));

            // Poll it once to register the waker
            if self.read.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Some(Err(Error::BodyTimedOut)));
            }
        }

        Poll::Pending
    }

    /// Returns whether the read in progress or the whole request has taken too long.
    /// Polls the timers with `cx`.
    fn timed_out(&mut self, cx: &mut Context<'_>) -> bool {
        (self.read_armed && self.read.as_mut().poll(cx).is_ready())
            || self.deadline.as_mut().poll(cx).is_ready()
    }

    /// Polls the response body bypassing the timers
    fn poll_inner(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map(|v| v.map(|x| x.map_err(Error::HyperError)))
    }
}

/// The waker that the response body of an `UnreadGuardBody` is polled with, by the consumer
/// and the watchdog alike. It forwards the body's wakeups to the consumer and records them, so
/// that the watchdog can poll the body without taking the consumer's wakeup, and knows when the
/// consumer was last woken even if it no longer polls, e.g. because it cancelled a read.
///
/// The body's timers are polled with the consumer's own waker instead: a timer that fires
/// gives the consumer nothing to read, and a read's timer fires even after the read has got
/// its data or has been cancelled.
///
/// The body wakes it where its events happen, e.g. under the HTTP/2 connection's lock,
/// so it only uses atomics.
struct UnreadGuardWaker {
    /// The waker of the consumer's last poll
    consumer: AtomicWaker,
    /// Whether the consumer's last poll was `Pending` and the body hasn't woken it since
    waiting: AtomicBool,
    /// When the consumer was last given something, a frame or a wakeup: nanoseconds since `start`
    given_at: AtomicU64,
    /// On Tokio's clock, like the body's timers
    start: tokio::time::Instant,
}

impl UnreadGuardWaker {
    fn new() -> Self {
        Self {
            consumer: AtomicWaker::new(),
            waiting: AtomicBool::new(false),
            given_at: AtomicU64::new(0),
            start: tokio::time::Instant::now(),
        }
    }

    /// Records that the consumer has been given something now
    fn give(&self) {
        let now = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.given_at.store(now, Ordering::Relaxed);
        // Publishes `given_at` to the watchdog
        self.waiting.store(false, Ordering::Release);
    }

    /// Returns how long ago the consumer was last given something
    fn idle_for(&self) -> Duration {
        self.start
            .elapsed()
            .saturating_sub(Duration::from_nanos(self.given_at.load(Ordering::Relaxed)))
    }
}

impl Wake for UnreadGuardWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.give();
        self.consumer.wake();
    }
}

/// State shared by an `UnreadGuardBody` and its watchdog
struct UnreadGuardState {
    /// The response body. The watchdog drops it to abort the response, and so does a poll
    /// that times out.
    body: Option<TimeoutBody>,
    /// What was taken from the body for the consumer, outside of its reads: the end of the
    /// body, a frame of data that woke the consumer while the watchdog took it, or the frame
    /// that `watch()` found
    checked: Option<Option<Result<Frame<Bytes>, Error>>>,
    /// Keeps the request counted by `HyperClientLeastLoaded` until the response is done
    inflight: Option<InflightGuard>,
    /// Shared with the body through `waker`
    wake: Arc<UnreadGuardWaker>,
    /// `wake` as the waker that the body is polled with
    waker: Waker,
}

impl UnreadGuardState {
    /// Makes sure that the next frame is noticed when it comes, even if the consumer doesn't
    /// come back for it: the body records a frame's arrival only by waking the waker of a poll
    /// that found nothing, and none is left after a poll that got a frame, or before the first.
    /// So polls the body with its waker, and keeps a frame that is already there for the
    /// consumer, which has the timeout from now to take it.
    fn watch(&mut self) {
        if self.checked.is_some() {
            return;
        }
        let Some(body) = self.body.as_mut() else {
            return;
        };
        if body.is_end_stream() {
            return;
        }

        let mut cx = Context::from_waker(&self.waker);
        loop {
            match body.poll_inner(&mut cx) {
                Poll::Pending => return,
                // An empty DATA frame holds no window and gives the consumer nothing
                Poll::Ready(Some(Ok(frame))) if frame.data_ref().is_some_and(Bytes::is_empty) => {}
                Poll::Ready(v) => {
                    self.checked = Some(v);
                    return;
                }
            }
        }
    }

    /// Aborts the response if its consumer has left received data unread for `timeout`.
    /// Returns when to check again, or `None` if there's nothing more to check.
    fn check(&mut self, timeout: Duration) -> Option<Duration> {
        let body = self.body.as_ref()?;
        let holds_data = match &self.checked {
            None => false,
            Some(Some(Ok(v))) if v.is_data() => true,
            // The end of the body: nothing more can be held up
            Some(_) => return None,
        };
        if body.is_end_stream() {
            if !holds_data {
                return None;
            }
            // Received in full, though the consumer hasn't taken the last frame, which was
            // kept for it: the response holds nothing on the connection anymore (the body gives
            // a frame's window back as it hands the frame out), so the request stops counting.
            // But the frame is timed like any other.
            self.inflight = None;
        }

        // While the consumer waits for the server it's not the one holding up the data,
        // and the body's read timeout applies. When something comes the body wakes it,
        // which ends the wait whether or not the consumer still polls.
        if !holds_data && self.wake.waiting.load(Ordering::Acquire) {
            return Some(timeout);
        }

        // The consumer has been given something recently: a frame or a wakeup
        let idle = self.wake.idle_for();
        if idle < timeout {
            return Some(timeout - idle);
        }

        // The data that the watchdog kept for the consumer is still unread
        if holds_data {
            self.abort(idle);
            return None;
        }

        self.poll_unread(timeout)
    }

    /// Takes what the server has sent meanwhile from the body of a consumer that hasn't been
    /// given anything for `timeout`, and aborts the response if it's data. The body's waker
    /// wakes the consumer, so polling it here loses no wakeup.
    fn poll_unread(&mut self, timeout: Duration) -> Option<Duration> {
        let body = self.body.as_mut()?;
        let mut cx = Context::from_waker(&self.waker);

        loop {
            match body.poll_inner(&mut cx) {
                // Nothing is held up
                Poll::Pending => return Some(timeout),

                // An empty DATA frame, like the one that ends a streamed body, holds no window
                Poll::Ready(Some(Ok(frame))) if frame.data_ref().is_some_and(Bytes::is_empty) => {}

                Poll::Ready(Some(Ok(frame))) if frame.is_data() => {
                    // The data can have come, and woken the consumer, since the consumer was
                    // found idle: then it has the whole timeout from that wakeup to take it.
                    // The body wakes it under the lock that it hands the data out under, so
                    // the wakeup has been recorded by now.
                    let idle = self.wake.idle_for();
                    if idle < timeout {
                        self.checked = Some(Some(Ok(frame)));
                        return Some(timeout - idle);
                    }

                    self.abort(idle);
                    return None;
                }

                // The end of the body: nothing more can be held up
                Poll::Ready(v) => {
                    self.checked = Some(v);
                    // The consumer has something new to get
                    self.wake.consumer.wake();
                    return None;
                }
            }
        }
    }

    /// Aborts the response, whose consumer has left the data it was given unread for `idle`
    fn abort(&mut self, idle: Duration) {
        debug!(
            "HTTP client: aborting an HTTP/2 response that wasn't read for {}s while data waited",
            idle.as_secs()
        );
        self.body = None;
        self.checked = None;
        // The consumer has something new to get
        self.wake.consumer.wake();
    }
}

/// HTTP/2 response body that is aborted when its consumer leaves the data that the server
/// has sent unread for `timeout`.
///
/// Received data holds a part of the connection's flow-control window, which all the streams
/// on the connection share, until it's read. So a response that isn't read must not hold it
/// forever. A watchdog task checks the body whether or not the consumer polls it, and drops it
/// to abort the response: that resets only its stream, and returns the window of its unread data
/// to the connection.
///
/// A read that times out aborts the response too, as the body gives nothing more after that.
///
/// It keeps the request counted by `HyperClientLeastLoaded`, if any, until the response has
/// ended or has been aborted, even if the consumer keeps the body without polling it.
struct UnreadGuardBody {
    state: Arc<Mutex<UnreadGuardState>>,
    watchdog: AbortHandle,
}

impl UnreadGuardBody {
    /// Wraps the body and spawns its watchdog. Has to be called within a Tokio runtime.
    fn new(body: TimeoutBody, timeout: Duration, inflight: Option<InflightGuard>) -> Self {
        let wake = Arc::new(UnreadGuardWaker::new());
        let mut state = UnreadGuardState {
            body: Some(body),
            checked: None,
            inflight,
            waker: Waker::from(wake.clone()),
            wake,
        };
        // The consumer hasn't polled the body yet, and may not for a while
        state.watch();
        let state = Arc::new(Mutex::new(state));

        let watchdog = tokio::spawn(unread_watchdog(Arc::downgrade(&state), timeout));

        Self {
            state,
            watchdog: watchdog.abort_handle(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, UnreadGuardState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for UnreadGuardBody {
    fn drop(&mut self) {
        self.watchdog.abort();
    }
}

impl Body for UnreadGuardBody {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut guard = self.lock();
        let st = &mut *guard;

        // The watchdog has aborted the response, or a poll has timed out
        let Some(body) = st.body.as_mut() else {
            return Poll::Ready(Some(Err(Error::BodyTimedOut)));
        };

        let res = if let Some(v) = st.checked.take() {
            // What the watchdog took from the body. The timers apply to it as they would have
            // if the consumer had taken it from the body, where it waited.
            if body.timed_out(cx) {
                Poll::Ready(Some(Err(Error::BodyTimedOut)))
            } else {
                body.read_armed = false;
                Poll::Ready(v)
            }
        } else {
            // The consumer waits until the body gives it something or wakes it
            st.wake.consumer.register(cx.waker());
            st.wake.waiting.store(true, Ordering::Release);
            body.poll_frame_with(cx, Some(&st.waker))
        };

        if let Poll::Ready(v) = &res {
            st.wake.give();

            if matches!(v, Some(Err(Error::BodyTimedOut))) {
                // Past its read or overall timeout the body gives nothing more. Kept, it would
                // hold its unread data's window on the connection, and each further poll would
                // postpone the watchdog. So drop it, which resets only its stream, and with it
                // the request stops counting.
                st.body = None;
                st.inflight = None;
            } else if !matches!(v, Some(Ok(_))) || body.is_end_stream() {
                // The request stops counting once its body is done
                st.inflight = None;
            } else {
                // The consumer may not come back for the next frame for a while
                st.watch();
            }
        }
        drop(guard);

        res
    }

    fn is_end_stream(&self) -> bool {
        let st = self.lock();
        // An aborted response must not look complete
        st.checked.is_none() && st.body.as_ref().is_some_and(|x| x.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        let st = self.lock();
        let Some(body) = &st.body else {
            return SizeHint::default();
        };

        let mut hint = body.size_hint();
        // Data that the watchdog took from the body
        let kept = match &st.checked {
            Some(Some(Ok(v))) => v.data_ref().map_or(0, |x| x.len() as u64),
            _ => 0,
        };
        drop(st);

        if let Some(upper) = hint.upper() {
            hint.set_upper(upper.saturating_add(kept));
        }
        hint.set_lower(hint.lower().saturating_add(kept));
        hint
    }
}

/// Checks the response every so often until it ends or is aborted
async fn unread_watchdog(state: Weak<Mutex<UnreadGuardState>>, timeout: Duration) {
    let mut wait = timeout;

    loop {
        sleep(wait).await;

        let Some(state) = state.upgrade() else {
            return;
        };
        let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
        let next = st.check(timeout);
        if next.is_none() {
            // The response has ended or has been aborted: it holds nothing on the connection
            st.inflight = None;
        }
        drop(st);

        let Some(next) = next else {
            return;
        };
        wait = next;
    }
}

/// Holds a request's place in the count of `HyperClientLeastLoaded` until it's dropped
struct InflightGuard {
    counter: Arc<AtomicUsize>,
    gauge: Option<IntGauge>,
}

impl InflightGuard {
    fn new(counter: Arc<AtomicUsize>, gauge: Option<IntGauge>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        if let Some(v) = &gauge {
            v.inc();
        }

        Self { counter, gauge }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
        if let Some(v) = &self.gauge {
            v.dec();
        }
    }
}

/// Response body that keeps its request counted as in-flight until it ends or is dropped:
/// an HTTP/2 response that is still being received holds a part of its connection's window.
struct InflightBody<B> {
    inner: B,
    guard: Option<InflightGuard>,
}

impl<B: Body> InflightBody<B> {
    fn new(inner: B, guard: InflightGuard) -> Self {
        let guard = (!inner.is_end_stream()).then_some(guard);
        Self { inner, guard }
    }
}

impl<B: Body + Unpin> Body for InflightBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_frame(cx);

        let done = match &res {
            Poll::Ready(Some(Ok(_))) => this.inner.is_end_stream(),
            Poll::Ready(_) => true,
            Poll::Pending => false,
        };
        if done {
            this.guard = None;
        }

        res
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Awaits the response future produced by the client created with `new()`, enforcing
/// `timeout` over the whole call (connecting, TLS, sending the request, receiving
/// the headers and the body) and `timeout_read` over each read of the response body.
pub(crate) async fn request_with_timeouts<F>(
    fut: F,
    timeout: Duration,
    timeout_read: Duration,
) -> Result<Response<TimeoutBody>, Error>
where
    F: Future<Output = Result<Response<Incoming>, hyper_util::client::legacy::Error>>,
{
    let deadline = Box::pin(sleep(timeout));
    let resp = timeout_at(deadline.deadline(), fut)
        .await
        .map_err(|_| Error::RequestTimedOut)??;

    Ok(resp.map(|inner| TimeoutBody {
        inner,
        timeout_read,
        read: Box::pin(sleep(timeout_read)),
        read_armed: false,
        deadline,
    }))
}

impl<B> Default for HyperClient<B>
where
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    fn default() -> Self {
        Self::new(ClientOptions::default(), Resolver::default())
    }
}

/// Creates a Hyper client from provided options & resolver.
///
/// The returned client only applies `timeout_connect`: wrap its `request()` calls
/// with `request_with_timeouts()` to also enforce `timeout` and `timeout_read`.
pub fn new<B, R>(
    opts: ClientOptions,
    resolver: R,
) -> ClientHyper<HttpsConnector<HttpConnector<R>>, B>
where
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    R: CloneableHyperDnsResolver,
{
    let (stream_window, connection_window) = opts.http2_windows();

    let mut http_conn = HttpConnector::new_with_resolver(resolver);
    http_conn.set_connect_timeout(Some(opts.timeout_connect));
    http_conn.set_keepalive(opts.tcp_keepalive_delay);
    http_conn.set_keepalive_interval(opts.tcp_keepalive_interval);
    http_conn.set_keepalive_retries(opts.tcp_keepalive_retries);
    http_conn.enforce_http(false);
    http_conn.set_nodelay(true);
    http_conn.set_reuse_address(true);
    http_conn.set_happy_eyeballs_timeout(Some(opts.happy_eyeballs_timeout));

    let builder = HttpsConnector::<HttpConnector>::builder();
    let mut builder = if let Some(mut v) = opts.tls_config {
        // Hyper is sad when we set our ALPN
        v.alpn_protocols = vec![];
        builder.with_tls_config(v)
    } else {
        builder.with_platform_verifier()
    }
    .https_or_http();

    if let Some(v) = opts.tls_fixed_name {
        let name = DnsName::try_from(v).expect("able to parse as DNSName");
        builder = builder.with_server_name_resolver(FixedServerNameResolver::new(
            rustls::pki_types::ServerName::DnsName(name),
        ))
    }

    let https_conn = match opts.http_version {
        HttpVersion::Http1 => builder.enable_http1().wrap_connector(http_conn),
        HttpVersion::Http2 => builder.enable_http2().wrap_connector(http_conn),
        HttpVersion::All => builder.enable_all_versions().wrap_connector(http_conn),
    };

    let mut builder = ClientHyper::builder(TokioExecutor::new());
    builder
        .http2_initial_stream_window_size(stream_window)
        .http2_initial_connection_window_size(connection_window)
        .http2_keep_alive_interval(opts.http2_keepalive)
        .http2_keep_alive_while_idle(opts.http2_keepalive_idle)
        .pool_idle_timeout(opts.pool_idle_timeout)
        .pool_timer(TokioTimer::new())
        .timer(TokioTimer::new())
        .retry_canceled_requests(true);

    if let Some(v) = opts.http2_keepalive_timeout {
        builder.http2_keep_alive_timeout(v);
    }

    if let Some(v) = opts.pool_idle_max {
        builder.pool_max_idle_per_host(v);
    }

    builder.build(https_conn)
}

impl<B, R> HyperClient<B, R>
where
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    R: CloneableHyperDnsResolver,
{
    pub fn new(opts: ClientOptions, resolver: R) -> Self {
        Self {
            timeout: opts.timeout,
            timeout_read: opts.timeout_read,
            // Zero disables it, as with the CLI
            http2_unread_body_timeout: opts.http2_unread_body_timeout.filter(|x| !x.is_zero()),
            cli: new(opts, resolver),
        }
    }

    /// Executes the request. The response body keeps `inflight` until it has ended,
    /// or has been aborted or dropped.
    async fn execute_counted(
        &self,
        req: Request<B>,
        inflight: Option<InflightGuard>,
    ) -> Result<Response<AxumBody>, Error> {
        let resp =
            request_with_timeouts(self.cli.request(req), self.timeout, self.timeout_read).await?;

        // Only HTTP/2 responses share a connection's window with others
        let unread_body_timeout = self
            .http2_unread_body_timeout
            .filter(|_| resp.version() == Version::HTTP_2 && !resp.body().is_end_stream());

        let (parts, body) = resp.into_parts();
        let body = match (unread_body_timeout, inflight) {
            (Some(v), inflight) => AxumBody::new(UnreadGuardBody::new(body, v, inflight)),
            (None, Some(inflight)) => AxumBody::new(InflightBody::new(body, inflight)),
            (None, None) => AxumBody::new(body),
        };
        Ok(Response::from_parts(parts, body))
    }
}

#[async_trait]
impl<B, R> ClientHttp<B> for HyperClient<B, R>
where
    B: Body + Send + 'static + Unpin + Debug,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    R: CloneableHyperDnsResolver,
{
    async fn execute(&self, req: Request<B>) -> Result<Response<AxumBody>, Error> {
        self.execute_counted(req, None).await
    }
}

/// Client that pools a defined number of `HyperClient`s and picks the least loaded one for the next request.
/// A request counts as load until its response body has ended, or has been aborted or dropped.
#[derive(Debug, Clone)]
pub struct HyperClientLeastLoaded<B, R = Resolver> {
    inner: Arc<Vec<HyperClientLeastLoadedInner<B, R>>>,
    metrics: Option<Metrics>,
}

#[derive(Debug, Clone)]
struct HyperClientLeastLoadedInner<B, R = Resolver> {
    cli: HyperClient<B, R>,
    outstanding: Cache<String, Arc<AtomicUsize>, RandomState>,
}

impl<B, R> HyperClientLeastLoaded<B, R>
where
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    R: CloneableHyperDnsResolver,
{
    pub fn new(
        opts: ClientOptions,
        resolver: R,
        count: usize,
        registry: Option<&Registry>,
    ) -> Self {
        let inner = (0..count)
            .map(|_| HyperClientLeastLoadedInner {
                cli: HyperClient::new(opts.clone(), resolver.clone()),
                // Creates a cache with some sensible max capacity to hold target hosts.
                // If the host isn't contacted in 10min then we remove it.
                outstanding: CacheBuilder::new(16384)
                    .time_to_idle(Duration::from_secs(600))
                    .build_with_hasher(RandomState::default()),
            })
            .collect::<Vec<_>>();

        Self {
            inner: Arc::new(inner),
            metrics: registry.map(Metrics::new),
        }
    }
}

#[async_trait]
impl<B, R> ClientHttp<B> for HyperClientLeastLoaded<B, R>
where
    B: Body + Send + 'static + Unpin + Debug,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    R: CloneableHyperDnsResolver,
{
    async fn execute(&self, req: http::Request<B>) -> Result<Response<AxumBody>, Error> {
        let uri = req.uri();
        let host = uri.host().unwrap_or_default();
        let port = uri.port_u16().unwrap_or_else(|| {
            // match doesn't work here
            if uri.scheme() == Some(&Scheme::HTTPS) {
                443
            } else if uri.scheme() == Some(&Scheme::HTTP) {
                80
            } else {
                0
            }
        });
        let host = format!("{host}:{port}");

        let labels = &[&host];

        self.metrics
            .as_ref()
            .inspect(|x| x.requests.with_label_values(labels).inc());

        // Select the client with least outstanding requests for the given host
        let (cli, counter) = self
            .inner
            .iter()
            .map(|x| {
                (
                    &x.cli,
                    // Get an atomic counter for the given host or create a new one
                    x.outstanding
                        .get_with_by_ref(&host, || Arc::new(AtomicUsize::new(0))),
                )
            })
            .min_by_key(|x| x.1.load(Ordering::SeqCst))
            .unwrap();

        // The request counts until its response body is done. The future can be cancelled,
        // so it's released on drop.
        let guard = InflightGuard::new(
            counter,
            self.metrics
                .as_ref()
                .map(|x| x.requests_inflight.with_label_values(labels)),
        );

        // Execute the request & observe duration
        let start = Instant::now();
        let result = cli.execute_counted(req, Some(guard)).await;
        self.metrics.as_ref().inspect(|x| {
            x.request_duration
                .with_label_values(labels)
                .observe(start.elapsed().as_secs_f64())
        });

        result
    }
}

#[cfg(test)]
mod test {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use axum::{
        Router,
        body::to_bytes,
        extract::{ConnectInfo, Request as AxumRequest, State},
        response::{IntoResponse, Response as AxumResponse},
        routing::{any, get},
    };
    use http::{Method, StatusCode, Version};
    use prometheus::proto::MetricFamily;
    use tokio::sync::Semaphore;

    use super::*;
    use crate::{dns::resolvers::StaticResolver, tls::verify::NoopServerCertVerifier};

    /// Body type used by the tests: it's the default `ClientHttp` response body too.
    type TestClient = HyperClient<AxumBody, StaticResolver>;
    type TestClientLL = HyperClientLeastLoaded<AxumBody, StaticResolver>;

    /// Mock server state: lets a test park requests in-flight and count arrivals.
    struct MockState {
        /// Incremented as soon as `/slow` is entered, before it blocks.
        entered: AtomicUsize,
        /// `/slow` waits here; the test releases it by adding permits.
        gate: Semaphore,
    }

    impl MockState {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                entered: AtomicUsize::new(0),
                gate: Semaphore::new(0),
            })
        }
    }

    async fn hello() -> AxumResponse {
        ([("x-mock", "yes")], "hello-body").into_response()
    }

    async fn teapot() -> AxumResponse {
        (StatusCode::IM_A_TEAPOT, "teapot-body").into_response()
    }

    /// Reflects what the server actually received back into response headers.
    async fn echo(req: AxumRequest) -> AxumResponse {
        let method = req.method().as_str().to_owned();
        let version = format!("{:?}", req.version());
        let probe = req
            .headers()
            .get("x-probe")
            .map_or_else(|| "absent".to_owned(), |v| v.to_str().unwrap().to_owned());
        let host = req
            .headers()
            .get(http::header::HOST)
            .map_or_else(|| "absent".to_owned(), |v| v.to_str().unwrap().to_owned());
        let ua = req
            .headers()
            .get(http::header::USER_AGENT)
            .map_or_else(|| "absent".to_owned(), |v| v.to_str().unwrap().to_owned());
        let body = to_bytes(req.into_body(), 64 * 1024).await.unwrap();

        (
            [
                ("x-seen-method", method),
                ("x-seen-version", version),
                ("x-seen-probe", probe),
                ("x-seen-host", host),
                ("x-seen-ua", ua),
            ],
            body,
        )
            .into_response()
    }

    /// Returns the client-side socket address, which identifies the TCP connection used.
    async fn peer(req: AxumRequest) -> AxumResponse {
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map_or_else(|| "absent".to_owned(), |x| x.0.to_string())
            .into_response()
    }

    async fn slow(State(st): State<Arc<MockState>>) -> AxumResponse {
        st.entered.fetch_add(1, Ordering::SeqCst);
        // `forget()` so that one added permit releases exactly one waiter.
        st.gate.acquire().await.unwrap().forget();
        "slow-ok".into_response()
    }

    fn mock_router(state: Arc<MockState>) -> Router {
        Router::new()
            .route("/hello", get(hello))
            .route("/teapot", get(teapot))
            .route("/peer", get(peer))
            .route("/slow", get(slow))
            .route("/echo", any(echo))
            .with_state(state)
    }

    /// Spawns the mock router over plain HTTP on a random loopback port.
    async fn spawn_http_mock_server(state: Arc<MockState>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            axum::serve(
                listener,
                mock_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        addr
    }

    /// Finds a loopback port that nothing is listening on by binding and immediately releasing it.
    fn closed_port() -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    }

    /// A `rustls::ClientConfig` that accepts anything. Built with an explicit provider so it
    /// doesn't depend on a process-wide default being installed.
    fn insecure_tls_config() -> rustls::ClientConfig {
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoopServerCertVerifier::default()))
        .with_no_client_auth()
    }

    /// Options that never touch the platform certificate store.
    fn opts() -> ClientOptions {
        ClientOptions {
            tls_config: Some(insecure_tls_config()),
            timeout_connect: Duration::from_secs(2),
            ..Default::default()
        }
    }

    fn empty_resolver() -> StaticResolver {
        StaticResolver::new([])
    }

    fn get_req(uri: impl AsRef<str>) -> Request<AxumBody> {
        Request::builder()
            .uri(uri.as_ref())
            .body(AxumBody::empty())
            .unwrap()
    }

    async fn read_body(body: AxumBody) -> String {
        String::from_utf8(to_bytes(body, 64 * 1024).await.unwrap().to_vec()).unwrap()
    }

    fn header(resp: &Response<AxumBody>, name: &str) -> String {
        resp.headers()
            .get(name)
            .unwrap_or_else(|| panic!("header {name} is missing"))
            .to_str()
            .unwrap()
            .to_owned()
    }

    // ---------------------------------------------------------------------------------------
    // Plain HTTP
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn plain_http_returns_status_headers_and_body() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(opts(), empty_resolver());

        let resp = cli
            .execute(get_req(format!("http://{addr}/hello")))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_11);
        assert_eq!(header(&resp, "x-mock"), "yes");
        assert_eq!(read_body(resp.into_body()).await, "hello-body");
    }

    #[tokio::test]
    async fn request_method_headers_and_body_are_forwarded() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(opts(), empty_resolver());

        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("http://{addr}/echo"))
            .header("x-probe", "probe-value")
            .body(AxumBody::from("request-payload"))
            .unwrap();

        let resp = cli.execute(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header(&resp, "x-seen-method"), "PUT");
        assert_eq!(header(&resp, "x-seen-probe"), "probe-value");
        assert_eq!(header(&resp, "x-seen-host"), addr.to_string());
        assert_eq!(read_body(resp.into_body()).await, "request-payload");
    }

    /// An HTTP error status is a successful call as far as the client is concerned.
    #[tokio::test]
    async fn error_status_is_not_an_error() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(opts(), empty_resolver());

        let resp = cli
            .execute(get_req(format!("http://{addr}/teapot")))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::IM_A_TEAPOT);
        assert_eq!(read_body(resp.into_body()).await, "teapot-body");
    }

    #[tokio::test]
    async fn connection_refused_maps_to_hyper_client_error() {
        let addr = closed_port();
        let cli: TestClient = HyperClient::new(opts(), empty_resolver());

        let err = cli
            .execute(get_req(format!("http://{addr}/hello")))
            .await
            .expect_err("nothing is listening on that port");

        assert!(
            matches!(err, Error::HyperClientError(_)),
            "unexpected error variant: {err:?}"
        );
    }

    /// A relative URI has neither scheme nor authority, so the client can't dispatch it.
    #[tokio::test]
    async fn relative_uri_maps_to_hyper_client_error() {
        let cli: TestClient = HyperClient::new(opts(), empty_resolver());

        let err = cli
            .execute(get_req("/hello"))
            .await
            .expect_err("a relative URI has no host");

        assert!(
            matches!(err, Error::HyperClientError(_)),
            "unexpected error variant: {err:?}"
        );
    }

    // ---------------------------------------------------------------------------------------
    // Resolver plumbing
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn provided_resolver_is_used_for_hostnames() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let resolver = StaticResolver::new([(
            "mock.test".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )]);
        let cli: TestClient = HyperClient::new(opts(), resolver);

        let uri = format!("http://mock.test:{}/echo", addr.port());
        let resp = cli.execute(get_req(&uri)).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        // The Host header carries the name, proving we went through DNS rather than an IP literal
        assert_eq!(
            header(&resp, "x-seen-host"),
            format!("mock.test:{}", addr.port())
        );
    }

    #[tokio::test]
    async fn unresolvable_hostname_maps_to_hyper_client_error() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(opts(), empty_resolver());

        let uri = format!("http://mock.test:{}/hello", addr.port());
        let err = cli
            .execute(get_req(&uri))
            .await
            .expect_err("the resolver knows no names");

        assert!(
            matches!(err, Error::HyperClientError(_)),
            "unexpected error variant: {err:?}"
        );
    }

    // ---------------------------------------------------------------------------------------
    // Connection pooling
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn connections_are_pooled_by_default() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(opts(), empty_resolver());
        let uri = format!("http://{addr}/peer");

        let first = read_body(cli.execute(get_req(&uri)).await.unwrap().into_body()).await;
        let second = read_body(cli.execute(get_req(&uri)).await.unwrap().into_body()).await;

        assert_ne!(first, "absent");
        assert_eq!(
            first, second,
            "the second request should have reused the pooled connection"
        );
    }

    #[tokio::test]
    async fn pool_idle_max_zero_disables_pooling() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(
            ClientOptions {
                pool_idle_max: Some(0),
                ..opts()
            },
            empty_resolver(),
        );
        let uri = format!("http://{addr}/peer");

        let first = read_body(cli.execute(get_req(&uri)).await.unwrap().into_body()).await;
        let second = read_body(cli.execute(get_req(&uri)).await.unwrap().into_body()).await;

        assert_ne!(first, "absent");
        assert_ne!(
            first, second,
            "with no idle slots each request needs a fresh connection"
        );
    }

    /// `pool_idle_timeout` has to be wired through: an idle connection is dropped once
    /// it expires, so the next request can't reuse it.
    #[tokio::test]
    async fn pool_idle_timeout_expires_idle_connections() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(
            ClientOptions {
                pool_idle_timeout: Some(Duration::from_millis(50)),
                ..opts()
            },
            empty_resolver(),
        );
        let uri = format!("http://{addr}/peer");

        let first = read_body(cli.execute(get_req(&uri)).await.unwrap().into_body()).await;
        // Real sleep on purpose: the pool reaper runs on the Tokio timer and the
        // connection underneath is a real socket, so the clock must not be paused.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let second = read_body(cli.execute(get_req(&uri)).await.unwrap().into_body()).await;

        assert_ne!(first, "absent");
        assert_ne!(
            first, second,
            "the idle connection should have expired before the second request"
        );
    }

    // ---------------------------------------------------------------------------------------
    // `ClientOptions` fields this client does not implement
    //
    // The Reqwest client honours `user_agent` and `dns_overrides`; the Hyper one silently
    // drops both. Pin the asymmetry down so it can't change unnoticed in either direction.
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn user_agent_option_is_not_applied() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(
            ClientOptions {
                user_agent: "test-agent/1.0".into(),
                ..opts()
            },
            empty_resolver(),
        );

        let resp = cli
            .execute(get_req(format!("http://{addr}/echo")))
            .await
            .unwrap();

        assert_eq!(header(&resp, "x-seen-ua"), "absent");
    }

    #[tokio::test]
    async fn dns_overrides_option_is_not_applied() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(
            ClientOptions {
                dns_overrides: vec![("mock.test".to_owned(), addr)],
                ..opts()
            },
            empty_resolver(),
        );

        let err = cli
            .execute(get_req(format!("http://mock.test:{}/hello", addr.port())))
            .await
            .expect_err("dns_overrides is not wired into the hyper connector");

        assert!(
            matches!(err, Error::HyperClientError(_)),
            "unexpected error variant: {err:?}"
        );
    }

    // ---------------------------------------------------------------------------------------
    // Timeouts
    // ---------------------------------------------------------------------------------------

    fn timeout_opts(timeout: u64, timeout_read: u64) -> ClientOptions {
        ClientOptions {
            timeout: Duration::from_millis(timeout),
            timeout_read: Duration::from_millis(timeout_read),
            ..opts()
        }
    }

    /// Accepts TCP connections and never sends a single byte back.
    async fn spawn_silent_server() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                // Keep the connection open, but silent
                std::mem::forget(s);
            }
        });

        addr
    }

    /// Sends the headers and the first chunk, then streams further chunks every `interval`.
    fn trickle_router(interval: Duration) -> Router {
        Router::new().route(
            "/trickle",
            get(move || async move {
                let stream = futures::stream::unfold(true, move |first| async move {
                    if !first {
                        tokio::time::sleep(interval).await;
                    }
                    Some((Ok::<_, std::io::Error>(Bytes::from_static(b"x")), false))
                });
                AxumBody::from_stream(stream)
            }),
        )
    }

    async fn spawn_trickle_server(interval: Duration) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, trickle_router(interval))
                .await
                .unwrap();
        });
        addr
    }

    async fn execute_timed(
        cli: &TestClient,
        uri: String,
    ) -> (Result<Response<AxumBody>, Error>, Duration) {
        let start = Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(5), cli.execute(get_req(uri)))
            .await
            .expect("the call must not hang");
        (res, start.elapsed())
    }

    /// Reads the body until it errors out and returns the inner error & elapsed time.
    async fn read_body_err(body: AxumBody) -> (Error, Duration) {
        let start = Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(5), to_bytes(body, usize::MAX))
            .await
            .expect("body reading must not hang")
            .expect_err("body reading must fail");
        let elapsed = start.elapsed();

        // Unwrap the nested `axum::Error`s down to ours
        let mut err = err.into_inner();
        while err.is::<axum::Error>() {
            err = err.downcast::<axum::Error>().unwrap().into_inner();
        }
        (*err.downcast::<Error>().unwrap(), elapsed)
    }

    #[tokio::test]
    async fn timeout_applies_while_waiting_for_headers() {
        let state = MockState::new();
        let addr = spawn_http_mock_server(state.clone()).await;
        let cli: TestClient = HyperClient::new(timeout_opts(200, 10_000), empty_resolver());

        let (res, elapsed) = execute_timed(&cli, format!("http://{addr}/slow")).await;
        let err = res.expect_err("the server never answers");
        assert!(matches!(err, Error::RequestTimedOut), "{err:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert_eq!(state.entered.load(Ordering::SeqCst), 1);

        state.gate.add_permits(1);
    }

    #[tokio::test]
    async fn timeout_applies_when_upstream_never_answers() {
        let addr = spawn_silent_server().await;
        let cli: TestClient = HyperClient::new(timeout_opts(200, 10_000), empty_resolver());

        let (res, elapsed) = execute_timed(&cli, format!("http://{addr}/hello")).await;
        let err = res.expect_err("the server never answers");
        assert!(matches!(err, Error::RequestTimedOut), "{err:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[tokio::test]
    async fn timeout_applies_to_a_stalled_tls_handshake() {
        let addr = spawn_silent_server().await;
        let cli: TestClient = HyperClient::new(timeout_opts(200, 10_000), empty_resolver());

        let (res, elapsed) = execute_timed(&cli, format!("https://{addr}/hello")).await;
        let err = res.expect_err("the server never answers the ClientHello");
        assert!(matches!(err, Error::RequestTimedOut), "{err:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[tokio::test]
    async fn timeout_read_applies_to_a_stalled_body() {
        // The 2nd chunk never comes in time
        let addr = spawn_trickle_server(Duration::from_secs(3600)).await;
        let cli: TestClient = HyperClient::new(timeout_opts(10_000, 200), empty_resolver());

        let (res, _) = execute_timed(&cli, format!("http://{addr}/trickle")).await;
        let resp = res.expect("headers are sent right away");
        assert_eq!(resp.status(), StatusCode::OK);

        let (err, elapsed) = read_body_err(resp.into_body()).await;
        assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[tokio::test]
    async fn timeout_applies_to_a_trickling_body() {
        // Each chunk arrives well within `timeout_read`, but the body never ends
        let addr = spawn_trickle_server(Duration::from_millis(20)).await;
        let cli: TestClient = HyperClient::new(timeout_opts(300, 10_000), empty_resolver());

        let (res, _) = execute_timed(&cli, format!("http://{addr}/trickle")).await;
        let resp = res.expect("headers are sent right away");

        let (err, elapsed) = read_body_err(resp.into_body()).await;
        assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[tokio::test]
    async fn timeout_applies_to_a_body_read_after_the_deadline() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(timeout_opts(200, 10_000), empty_resolver());

        let (res, _) = execute_timed(&cli, format!("http://{addr}/hello")).await;
        let resp = res.expect("the server answers right away");

        // The body is already buffered, but we only start reading it after the deadline
        tokio::time::sleep(Duration::from_millis(400)).await;
        let (err, _) = read_body_err(resp.into_body()).await;
        assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
    }

    #[tokio::test]
    async fn least_loaded_applies_timeouts() {
        let addr = spawn_silent_server().await;
        let cli: TestClientLL =
            HyperClientLeastLoaded::new(timeout_opts(200, 10_000), empty_resolver(), 2, None);

        let err = tokio::time::timeout(
            Duration::from_secs(5),
            cli.execute(get_req(format!("http://{addr}/hello"))),
        )
        .await
        .expect("the call must not hang")
        .expect_err("the server never answers");
        assert!(matches!(err, Error::RequestTimedOut), "{err:?}");

        // The outstanding counter is released
        for inner in cli.inner.iter() {
            assert_eq!(
                inner
                    .outstanding
                    .get(addr.to_string().as_str())
                    .unwrap()
                    .load(Ordering::SeqCst),
                0
            );
        }
    }

    // ---------------------------------------------------------------------------------------
    // HyperClientLeastLoaded
    // ---------------------------------------------------------------------------------------

    fn find_family<'a>(families: &'a [MetricFamily], name: &str) -> &'a MetricFamily {
        families
            .iter()
            .find(|x| x.name() == name)
            .unwrap_or_else(|| panic!("metric family {name} not registered"))
    }

    /// Returns the `host` label values present in a metric family.
    fn family_hosts(families: &[MetricFamily], name: &str) -> Vec<String> {
        let mut v = find_family(families, name)
            .get_metric()
            .iter()
            .map(|m| m.get_label()[0].value().to_owned())
            .collect::<Vec<_>>();
        v.sort();
        v
    }

    #[tokio::test]
    async fn least_loaded_works_and_records_metrics() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let registry = Registry::new();
        let cli: TestClientLL =
            HyperClientLeastLoaded::new(opts(), empty_resolver(), 2, Some(&registry));

        let resp = cli
            .execute(get_req(format!("http://{addr}/hello")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(read_body(resp.into_body()).await, "hello-body");

        let families = registry.gather();
        let host = addr.to_string();

        assert_eq!(
            family_hosts(&families, "http_client_requests_total"),
            std::slice::from_ref(&host)
        );

        assert_eq!(
            find_family(&families, "http_client_requests_total").get_metric()[0]
                .get_counter()
                .value(),
            1.0
        );
        // The in-flight gauge is decremented again once the request is done
        assert_eq!(
            find_family(&families, "http_client_requests_inflight").get_metric()[0]
                .get_gauge()
                .value(),
            0.0
        );
        assert_eq!(
            find_family(&families, "http_client_request_duration_sec").get_metric()[0]
                .get_histogram()
                .get_sample_count(),
            1
        );

        // And the per-host outstanding counters are back to zero
        for inner in cli.inner.iter() {
            assert_eq!(
                inner
                    .outstanding
                    .get(host.as_str())
                    .unwrap()
                    .load(Ordering::SeqCst),
                0
            );
        }
    }

    #[tokio::test]
    async fn least_loaded_without_registry_has_no_metrics() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClientLL = HyperClientLeastLoaded::new(opts(), empty_resolver(), 1, None);

        assert!(cli.metrics.is_none());
        assert_eq!(cli.inner.len(), 1);

        let resp = cli
            .execute(get_req(format!("http://{addr}/hello")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// The metric/counter key is `host:port`, with the port defaulted from the scheme.
    #[tokio::test]
    async fn host_label_defaults_the_port_from_the_scheme() {
        let registry = Registry::new();
        let cli: TestClientLL =
            HyperClientLeastLoaded::new(opts(), empty_resolver(), 1, Some(&registry));

        // The counter is bumped synchronously before any I/O happens, so a 1-tick
        // timeout is enough to observe the label without actually connecting anywhere.
        for uri in [
            "https://example-a.test/x",
            "http://example-b.test/x",
            "ftp://example-c.test/x",
            "/relative",
        ] {
            let _ = tokio::time::timeout(Duration::from_millis(1), cli.execute(get_req(uri))).await;
        }

        assert_eq!(
            family_hosts(&registry.gather(), "http_client_requests_total"),
            [
                ":0".to_owned(),
                "example-a.test:443".to_owned(),
                "example-b.test:80".to_owned(),
                "example-c.test:0".to_owned(),
            ]
        );
    }

    /// Distinct hosts must get distinct outstanding counters.
    #[tokio::test]
    async fn outstanding_counters_are_per_host() {
        let state_a = MockState::new();
        let state_b = MockState::new();
        let addr_a = spawn_http_mock_server(state_a.clone()).await;
        let addr_b = spawn_http_mock_server(state_b.clone()).await;

        // The derived `Clone` on `HyperClientLeastLoaded` requires `B: Clone`, which
        // `axum::body::Body` isn't, so share it through an `Arc` instead.
        let cli: Arc<TestClientLL> = Arc::new(HyperClientLeastLoaded::new(
            opts(),
            empty_resolver(),
            1,
            None,
        ));

        let mut tasks = vec![];
        for (addr, n) in [(addr_a, 2), (addr_b, 1)] {
            for _ in 0..n {
                let cli = cli.clone();
                let uri = format!("http://{addr}/slow");
                tasks.push(tokio::spawn(
                    async move { cli.execute(get_req(&uri)).await },
                ));
            }
        }

        wait_for(|| state_a.entered.load(Ordering::SeqCst) == 2).await;
        wait_for(|| state_b.entered.load(Ordering::SeqCst) == 1).await;

        let outstanding = &cli.inner[0].outstanding;
        assert_eq!(
            outstanding
                .get(addr_a.to_string().as_str())
                .unwrap()
                .load(Ordering::SeqCst),
            2
        );
        assert_eq!(
            outstanding
                .get(addr_b.to_string().as_str())
                .unwrap()
                .load(Ordering::SeqCst),
            1
        );

        state_a.gate.add_permits(2);
        state_b.gate.add_permits(1);
        for t in tasks {
            assert_eq!(
                read_body(t.await.unwrap().unwrap().into_body()).await,
                "slow-ok"
            );
        }
    }

    /// With N inner clients the in-flight requests for a host have to spread evenly.
    #[tokio::test]
    async fn least_loaded_spreads_requests_across_inner_clients() {
        let state = MockState::new();
        let addr = spawn_http_mock_server(state.clone()).await;
        let cli: Arc<TestClientLL> = Arc::new(HyperClientLeastLoaded::new(
            opts(),
            empty_resolver(),
            3,
            None,
        ));

        let mut tasks = vec![];
        for _ in 0..6 {
            let cli = cli.clone();
            let uri = format!("http://{addr}/slow");
            tasks.push(tokio::spawn(
                async move { cli.execute(get_req(&uri)).await },
            ));
        }

        // All six are now parked inside the handler, so all six counters are held
        wait_for(|| state.entered.load(Ordering::SeqCst) == 6).await;

        let host = addr.to_string();
        let counters = cli
            .inner
            .iter()
            .map(|x| {
                x.outstanding
                    .get(host.as_str())
                    .unwrap()
                    .load(Ordering::SeqCst)
            })
            .collect::<Vec<_>>();
        assert_eq!(counters, vec![2, 2, 2], "requests were not spread evenly");

        state.gate.add_permits(6);
        for t in tasks {
            assert_eq!(
                read_body(t.await.unwrap().unwrap().into_body()).await,
                "slow-ok"
            );
        }

        // Everything drained
        let counters = cli
            .inner
            .iter()
            .map(|x| {
                x.outstanding
                    .get(host.as_str())
                    .unwrap()
                    .load(Ordering::SeqCst)
            })
            .collect::<Vec<_>>();
        assert_eq!(counters, vec![0, 0, 0]);
    }

    /// Polls `f` until it's true, failing the test if it never becomes true.
    async fn wait_for(f: impl Fn() -> bool) {
        for _ in 0..2000 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("condition was not met in time");
    }

    /// A response still counts while its body is being received, so that new requests go
    /// to the other clients rather than to a connection that a slow body may be holding up.
    #[tokio::test]
    async fn least_loaded_counts_requests_until_their_body_is_done() {
        use http_body_util::BodyExt;

        let addr = spawn_http_mock_server(MockState::new()).await;
        let registry = Registry::new();
        let cli: TestClientLL =
            HyperClientLeastLoaded::new(opts(), empty_resolver(), 2, Some(&registry));
        let uri = format!("http://{addr}/hello");
        let host = addr.to_string();

        let counters = || {
            cli.inner
                .iter()
                .map(|x| {
                    x.outstanding
                        .get(host.as_str())
                        .unwrap()
                        .load(Ordering::SeqCst)
                })
                .collect::<Vec<_>>()
        };
        let inflight = || {
            find_family(&registry.gather(), "http_client_requests_inflight").get_metric()[0]
                .get_gauge()
                .value()
        };

        // The body hasn't been read, so the request still counts...
        let first = cli.execute(get_req(&uri)).await.unwrap();
        assert_eq!(counters(), [1, 0]);
        // ...and the next one goes to the other client
        let second = cli.execute(get_req(&uri)).await.unwrap();
        assert_eq!(counters(), [1, 1]);
        assert_eq!(inflight(), 2.0);

        // Reading a body to its end releases the request, even before the body is dropped
        let mut body = first.into_body();
        while let Some(frame) = body.frame().await {
            frame.unwrap();
        }
        assert_eq!(counters(), [0, 1]);
        assert_eq!(inflight(), 1.0);

        // And so does dropping a body unread
        drop(second);
        assert_eq!(counters(), [0, 0]);
        assert_eq!(inflight(), 0.0);
    }

    /// Zero disables the unread-body timeout, as `0s` does on the command line
    #[tokio::test]
    async fn zero_unread_body_timeout_disables_it() {
        let timeout = |v| {
            TestClient::new(
                ClientOptions {
                    http2_unread_body_timeout: v,
                    ..opts()
                },
                empty_resolver(),
            )
            .http2_unread_body_timeout
        };

        assert_eq!(timeout(Some(Duration::ZERO)), None);
        assert_eq!(timeout(None), None);
        assert_eq!(
            timeout(Some(Duration::from_secs(30))),
            Some(Duration::from_secs(30))
        );
    }

    /// An HTTP/1.1 response has its connection to itself, so leaving it unread holds up nobody.
    #[tokio::test]
    async fn unread_body_timeout_does_not_apply_to_http1() {
        let addr = spawn_http_mock_server(MockState::new()).await;
        let cli: TestClient = HyperClient::new(
            ClientOptions {
                http2_unread_body_timeout: Some(Duration::from_millis(50)),
                ..opts()
            },
            empty_resolver(),
        );

        let resp = cli
            .execute(get_req(format!("http://{addr}/hello")))
            .await
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_11);

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(read_body(resp.into_body()).await, "hello-body");
    }

    /// The pool closes idle connections on its own, so it holds nothing for the hosts
    /// that aren't contacted again.
    #[tokio::test]
    async fn idle_connections_are_closed_without_further_requests() {
        let (addr, mut closed) = super::super::test::spawn_close_tracking_server().await;
        let cli: TestClient = HyperClient::new(
            ClientOptions {
                pool_idle_timeout: Some(Duration::from_millis(200)),
                ..opts()
            },
            empty_resolver(),
        );

        let resp = cli
            .execute(get_req(format!("http://{addr}/")))
            .await
            .unwrap();
        assert_eq!(read_body(resp.into_body()).await, "ok");

        tokio::time::timeout(Duration::from_secs(5), closed.recv())
            .await
            .expect("the idle connection should have been closed")
            .unwrap();
    }

    /// Without an idle timeout the pool keeps idle connections until a request to the same
    /// host comes, which is why the default options set one.
    #[tokio::test]
    async fn idle_connections_are_kept_without_an_idle_timeout() {
        let (addr, mut closed) = super::super::test::spawn_close_tracking_server().await;
        let cli: TestClient = HyperClient::new(
            ClientOptions {
                pool_idle_timeout: None,
                ..opts()
            },
            empty_resolver(),
        );

        let resp = cli
            .execute(get_req(format!("http://{addr}/")))
            .await
            .unwrap();
        assert_eq!(read_body(resp.into_body()).await, "ok");

        assert!(
            tokio::time::timeout(Duration::from_secs(1), closed.recv())
                .await
                .is_err(),
            "the idle connection should have been kept"
        );
    }

    // ---------------------------------------------------------------------------------------
    // Unread HTTP/2 responses, over an in-memory connection in paused time
    // ---------------------------------------------------------------------------------------

    mod unread_guard {
        use std::convert::Infallible;

        use http_body_util::{BodyExt, Empty, StreamBody};
        use hyper::{client::conn::http2::SendRequest, service::service_fn};
        use hyper_util::rt::TokioIo;
        use tokio::{
            sync::mpsc,
            time::{Instant, sleep_until, timeout},
        };

        use super::*;

        const UNREAD: Duration = Duration::from_secs(30);

        /// A response being received over an in-memory HTTP/2 connection
        struct H2Response {
            /// With the timers of `request_with_timeouts()`
            body: TimeoutBody,
            /// Each chunk sent becomes a DATA frame. Dropping it ends the body with an empty
            /// DATA frame, as a streamed body is ended.
            chunks: mpsc::UnboundedSender<&'static str>,
            _conn: SendRequest<Empty<Bytes>>,
        }

        async fn h2_response(timeout: Duration, timeout_read: Duration) -> H2Response {
            let (chunks, rx) = mpsc::unbounded_channel();
            let stream = futures::stream::unfold(rx, |mut rx| async move {
                let chunk = rx.recv().await?;
                Some((Ok::<_, Infallible>(Frame::data(Bytes::from(chunk))), rx))
            });
            let (body, conn) = h2_serve(StreamBody::new(stream), timeout, timeout_read).await;

            H2Response {
                body,
                chunks,
                _conn: conn,
            }
        }

        /// A response with the body `body`, being received over an in-memory HTTP/2
        /// connection, with the timers of `request_with_timeouts()`
        async fn h2_serve<B>(
            body: B,
            timeout: Duration,
            timeout_read: Duration,
        ) -> (TimeoutBody, SendRequest<Empty<Bytes>>)
        where
            B: Body<Data = Bytes, Error = Infallible> + Send + 'static,
        {
            let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
            let body = Mutex::new(Some(body));

            let service = service_fn(move |_| {
                let body = body.lock().unwrap().take().expect("one request only");
                async move { Ok::<_, Infallible>(Response::new(body)) }
            });
            let server = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service);
            tokio::spawn(server);

            let (mut conn, client) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(client_io))
                .await
                .unwrap();
            tokio::spawn(client);
            conn.ready().await.unwrap();

            let deadline = Box::pin(sleep(timeout));
            let req = Request::get("http://localhost/")
                .body(Empty::new())
                .unwrap();
            let resp = conn.send_request(req).await.unwrap();

            let body = TimeoutBody {
                inner: resp.into_body(),
                timeout_read,
                read: Box::pin(sleep(timeout_read)),
                read_armed: false,
                deadline,
            };
            (body, conn)
        }

        /// A streamed response body whose chunks are sent with whether they're the last: the
        /// last one ends the stream (its DATA frame has END_STREAM set), as a body of a known
        /// length ends
        struct LastChunk {
            chunks: mpsc::UnboundedReceiver<(&'static str, bool)>,
            ended: bool,
        }

        impl Body for LastChunk {
            type Data = Bytes;
            type Error = Infallible;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
                if self.ended {
                    return Poll::Ready(None);
                }
                match self.chunks.poll_recv(cx) {
                    Poll::Ready(Some((chunk, last))) => {
                        self.ended = last;
                        Poll::Ready(Some(Ok(Frame::data(Bytes::from(chunk)))))
                    }
                    Poll::Ready(None) => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                }
            }

            fn is_end_stream(&self) -> bool {
                self.ended
            }
        }

        /// A response with a `LastChunk` body
        async fn h2_response_with_last_chunk() -> (
            TimeoutBody,
            mpsc::UnboundedSender<(&'static str, bool)>,
            SendRequest<Empty<Bytes>>,
        ) {
            let (chunks, rx) = mpsc::unbounded_channel();
            let body = LastChunk {
                chunks: rx,
                ended: false,
            };
            let (body, conn) =
                h2_serve(body, Duration::from_secs(120), Duration::from_secs(15)).await;
            (body, chunks, conn)
        }

        fn aborted(body: &UnreadGuardBody) -> bool {
            body.lock().body.is_none()
        }

        async fn next_data(body: &mut UnreadGuardBody) -> Bytes {
            body.frame().await.unwrap().unwrap().into_data().unwrap()
        }

        /// Reads the empty DATA frame that ends the body, if it's still there, and the end
        async fn read_end(body: &mut UnreadGuardBody) {
            while let Some(frame) = body.frame().await {
                assert!(frame.unwrap().into_data().unwrap().is_empty());
            }
            assert!(body.is_end_stream());
        }

        /// The read timer of a cancelled read gives the consumer nothing: it still has the
        /// timeout from when the data woke it, not from when the timer fired after that
        #[tokio::test(start_paused = true)]
        async fn unread_body_timeout_is_not_postponed_by_the_read_timer() {
            let resp = h2_response(Duration::from_secs(120), Duration::from_secs(15)).await;
            let start = Instant::now();
            let mut body = UnreadGuardBody::new(resp.body, UNREAD, None);

            // A read waits for the server and is cancelled. Its timer fires 15s later.
            assert!(timeout(Duration::from_secs(1), body.frame()).await.is_err());

            // The data comes 5s later and wakes the consumer, which doesn't come to read it
            let woken = start + Duration::from_secs(5);
            sleep_until(woken).await;
            resp.chunks.send("a").unwrap();

            // The read timer fires meanwhile, at 15s
            sleep_until(woken + UNREAD - Duration::from_millis(100)).await;
            assert!(!aborted(&body));
            sleep_until(woken + UNREAD + Duration::from_millis(100)).await;
            assert!(aborted(&body));
        }

        /// Nor does the read timer of a read that waited and got its data, which still fires
        #[tokio::test(start_paused = true)]
        async fn unread_body_timeout_is_not_postponed_by_the_timer_of_a_finished_read() {
            let resp = h2_response(Duration::from_secs(120), Duration::from_secs(15)).await;
            let start = Instant::now();
            let mut body = UnreadGuardBody::new(resp.body, UNREAD, None);

            // The read waits 1s for its data. Its timer fires 15s after it began.
            let chunks = resp.chunks.clone();
            tokio::spawn(async move {
                sleep(Duration::from_secs(1)).await;
                chunks.send("a").unwrap();
            });
            assert_eq!(next_data(&mut body).await, "a");
            let given = start + Duration::from_secs(1);
            assert_eq!(Instant::now(), given);

            // More data comes, and the consumer doesn't come back
            resp.chunks.send("b").unwrap();

            sleep_until(given + UNREAD - Duration::from_millis(100)).await;
            assert!(!aborted(&body));
            sleep_until(given + UNREAD + Duration::from_millis(100)).await;
            assert!(aborted(&body));
        }

        /// Data that comes to a body that the consumer hasn't polled yet: the consumer has the
        /// timeout from when it came, not from when the response came
        #[tokio::test(start_paused = true)]
        async fn unread_body_timeout_counts_from_when_data_comes_to_a_body_never_read() {
            let resp = h2_response(Duration::from_secs(120), Duration::from_secs(15)).await;
            let start = Instant::now();
            let body = UnreadGuardBody::new(resp.body, UNREAD, None);

            let came = start + UNREAD - Duration::from_secs(1);
            sleep_until(came).await;
            resp.chunks.send("a").unwrap();

            sleep_until(came + UNREAD - Duration::from_millis(100)).await;
            assert!(!aborted(&body));
            sleep_until(came + UNREAD + Duration::from_millis(100)).await;
            assert!(aborted(&body));
        }

        /// Nor from when it last got a frame, if it didn't come back for the next one
        #[tokio::test(start_paused = true)]
        async fn unread_body_timeout_counts_from_when_data_comes_after_a_read() {
            let resp = h2_response(Duration::from_secs(120), Duration::from_secs(15)).await;
            let mut body = UnreadGuardBody::new(resp.body, UNREAD, None);

            resp.chunks.send("a").unwrap();
            assert_eq!(next_data(&mut body).await, "a");
            let given = Instant::now();

            let came = given + UNREAD - Duration::from_secs(1);
            sleep_until(came).await;
            resp.chunks.send("b").unwrap();

            sleep_until(came + UNREAD - Duration::from_millis(100)).await;
            assert!(!aborted(&body));
            assert_eq!(next_data(&mut body).await, "b");

            // And the response goes on
            resp.chunks.send("c").unwrap();
            assert_eq!(next_data(&mut body).await, "c");
            drop(resp.chunks);
            read_end(&mut body).await;
        }

        /// The frames that were already there when the body was polled for the consumer
        /// outside of its reads are given in order, and nothing is lost
        #[tokio::test(start_paused = true)]
        async fn frames_found_outside_of_reads_are_given_in_order() {
            let resp = h2_response(Duration::from_secs(120), Duration::from_secs(15)).await;
            for chunk in ["a", "b", "c"] {
                resp.chunks.send(chunk).unwrap();
            }
            drop(resp.chunks);
            // Lets the frames come before the body is wrapped
            sleep(Duration::from_millis(1)).await;

            let mut body = UnreadGuardBody::new(resp.body, UNREAD, None);
            assert!(body.lock().checked.is_some());
            assert_eq!(body.size_hint().lower(), 1);

            for chunk in ["a", "b", "c"] {
                assert_eq!(next_data(&mut body).await, chunk);
            }
            read_end(&mut body).await;
        }

        /// Data that wakes the consumer while the watchdog checks the body: the check found the
        /// consumer idle for longer than the timeout just before the data came, and the
        /// consumer has the whole timeout from the wakeup to take it
        #[tokio::test(start_paused = true)]
        async fn unread_body_timeout_spares_data_that_comes_during_a_check() {
            let resp = h2_response(Duration::from_secs(120), Duration::from_secs(15)).await;
            let mut body = UnreadGuardBody::new(resp.body, UNREAD, None);
            // The test checks the body itself
            body.watchdog.abort();

            resp.chunks.send("a").unwrap();
            assert_eq!(next_data(&mut body).await, "a");

            // A check finds the consumer idle, but the server has sent nothing more
            sleep(UNREAD).await;
            assert_eq!(body.lock().check(UNREAD), Some(UNREAD));

            // At the next check the consumer is still idle. Then data comes and wakes it,
            // before the check takes it from the body.
            sleep(UNREAD).await;
            assert!(body.lock().wake.idle_for() >= UNREAD);
            resp.chunks.send("b").unwrap();
            wait_for(|| body.lock().wake.idle_for() < UNREAD).await;
            let next = body.lock().poll_unread(UNREAD);

            // The data is kept for the consumer, which has the timeout from the wakeup
            assert!(next.is_some_and(|x| x > UNREAD - Duration::from_secs(1)));
            assert!(!aborted(&body));
            assert_eq!(body.size_hint().lower(), 1);
            assert!(!body.is_end_stream());

            sleep(UNREAD - Duration::from_secs(1)).await;
            assert!(body.lock().check(UNREAD).is_some());
            assert_eq!(next_data(&mut body).await, "b");

            // The response goes on as before
            resp.chunks.send("c").unwrap();
            assert_eq!(next_data(&mut body).await, "c");
            drop(resp.chunks);
            read_end(&mut body).await;
        }

        /// Data that the watchdog kept for the consumer still holds the response up when
        /// the consumer leaves it unread
        #[tokio::test(start_paused = true)]
        async fn unread_body_timeout_aborts_kept_data_left_unread() {
            let resp = h2_response(Duration::from_secs(120), Duration::from_secs(15)).await;
            let mut body = UnreadGuardBody::new(resp.body, UNREAD, None);
            body.watchdog.abort();

            resp.chunks.send("a").unwrap();
            assert_eq!(next_data(&mut body).await, "a");
            sleep(UNREAD).await;
            assert_eq!(body.lock().check(UNREAD), Some(UNREAD));

            // Data comes and wakes the consumer during a check, as above
            sleep(UNREAD).await;
            resp.chunks.send("b").unwrap();
            wait_for(|| body.lock().wake.idle_for() < UNREAD).await;
            assert!(body.lock().poll_unread(UNREAD).is_some());

            sleep(UNREAD).await;
            assert_eq!(body.lock().check(UNREAD), None);
            assert!(aborted(&body));
            let err = body.frame().await.unwrap().unwrap_err();
            assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
            assert!(!body.is_end_stream());
        }

        /// The last frame of a stream that it ends (with no empty DATA frame after it), which
        /// the watchdog kept for the consumer: the response has been received in full, and
        /// stops counting once a check finds it, but the consumer has the timeout to take that
        /// frame, as any other
        #[tokio::test(start_paused = true)]
        async fn unread_body_timeout_applies_to_the_kept_last_frame() {
            for in_time in [false, true] {
                let (body, chunks, _conn) = h2_response_with_last_chunk().await;
                let start = Instant::now();
                let counter = Arc::new(AtomicUsize::new(0));
                let inflight = InflightGuard::new(counter.clone(), None);
                let mut body = UnreadGuardBody::new(body, UNREAD, Some(inflight));

                // The consumer reads a frame after 10s, and the watchdog keeps the last one,
                // which came with it
                sleep_until(start + Duration::from_secs(10)).await;
                chunks.send(("a", false)).unwrap();
                chunks.send(("b", true)).unwrap();
                sleep(Duration::from_millis(1)).await;
                assert_eq!(next_data(&mut body).await, "a");
                let given = Instant::now();
                assert!(body.lock().checked.is_some());
                assert!(body.lock().body.as_ref().unwrap().is_end_stream());
                assert!(!body.is_end_stream());
                assert_eq!(counter.load(Ordering::SeqCst), 1);

                // The first check, 30s after the start, releases the request, and leaves the
                // consumer the rest of its timeout
                sleep_until(start + UNREAD + Duration::from_millis(100)).await;
                assert_eq!(counter.load(Ordering::SeqCst), 0);
                assert!(!aborted(&body));
                sleep_until(given + UNREAD - Duration::from_millis(100)).await;
                assert!(!aborted(&body));

                if in_time {
                    assert_eq!(next_data(&mut body).await, "b");
                    assert!(body.frame().await.is_none());
                    assert!(body.is_end_stream());
                    continue;
                }

                sleep_until(given + UNREAD + Duration::from_millis(100)).await;
                assert!(aborted(&body));
                let err = body.frame().await.unwrap().unwrap_err();
                assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
                assert!(!body.is_end_stream());
            }
        }

        /// Also when the whole response came before the consumer's first read, and it never
        /// reads it
        #[tokio::test(start_paused = true)]
        async fn unread_body_timeout_applies_to_a_whole_response_never_read() {
            let (body, chunks, _conn) = h2_response_with_last_chunk().await;
            chunks.send(("a", true)).unwrap();
            // Lets the frame come before the body is wrapped
            sleep(Duration::from_millis(1)).await;

            let counter = Arc::new(AtomicUsize::new(0));
            let inflight = InflightGuard::new(counter.clone(), None);
            let body = UnreadGuardBody::new(body, UNREAD, Some(inflight));
            let start = Instant::now();
            assert!(body.lock().checked.is_some());
            assert!(body.lock().body.as_ref().unwrap().is_end_stream());

            sleep_until(start + UNREAD - Duration::from_millis(100)).await;
            assert!(!aborted(&body));
            assert_eq!(counter.load(Ordering::SeqCst), 1);
            sleep_until(start + UNREAD + Duration::from_millis(100)).await;
            assert!(aborted(&body));
            assert_eq!(counter.load(Ordering::SeqCst), 0);
        }

        /// A consumer that comes back after the overall deadline doesn't get the end of the
        /// body that the watchdog took meanwhile, as it wouldn't get it from the body itself
        #[tokio::test(start_paused = true)]
        async fn end_taken_by_the_watchdog_is_not_given_after_the_deadline() {
            let resp = h2_response(Duration::from_secs(60), Duration::from_secs(15)).await;
            let mut body = UnreadGuardBody::new(resp.body, UNREAD, None);

            resp.chunks.send("a").unwrap();
            assert_eq!(next_data(&mut body).await, "a");
            drop(resp.chunks);

            // The watchdog takes the end of the body after the timeout, before the deadline
            sleep(UNREAD + Duration::from_secs(1)).await;
            assert!(matches!(body.lock().checked, Some(None)));

            sleep(Duration::from_secs(30)).await;
            for _ in 0..2 {
                let err = body.frame().await.unwrap().unwrap_err();
                assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
                assert!(!body.is_end_stream());
            }
        }

        /// Nor after the read timeout of a read that waited for it and was cancelled
        #[tokio::test(start_paused = true)]
        async fn end_taken_by_the_watchdog_is_not_given_after_the_read_timeout() {
            let resp = h2_response(Duration::from_secs(120), Duration::from_secs(15)).await;
            let start = Instant::now();
            let mut body = UnreadGuardBody::new(resp.body, UNREAD, None);

            resp.chunks.send("a").unwrap();
            assert_eq!(next_data(&mut body).await, "a");
            assert!(timeout(Duration::from_secs(1), body.frame()).await.is_err());

            // The end comes after the read timeout, and the watchdog takes it
            sleep_until(start + Duration::from_secs(20)).await;
            drop(resp.chunks);
            sleep_until(start + Duration::from_secs(20) + UNREAD + Duration::from_secs(1)).await;
            assert!(matches!(body.lock().checked, Some(None)));

            let err = body.frame().await.unwrap().unwrap_err();
            assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
            assert!(!body.is_end_stream());
        }

        /// The end that the watchdog took is given to a consumer that comes back in time
        #[tokio::test(start_paused = true)]
        async fn end_taken_by_the_watchdog_is_given_in_time() {
            let resp = h2_response(Duration::from_secs(120), Duration::from_secs(15)).await;
            let mut body = UnreadGuardBody::new(resp.body, UNREAD, None);

            resp.chunks.send("a").unwrap();
            assert_eq!(next_data(&mut body).await, "a");
            drop(resp.chunks);

            sleep(UNREAD + Duration::from_secs(1)).await;
            assert!(matches!(body.lock().checked, Some(None)));
            assert!(!body.is_end_stream());

            read_end(&mut body).await;
        }

        /// A poll that times out drops the body, which gives nothing more: kept, its unread
        /// data would hold the connection's window after the request stopped counting, and a
        /// consumer that polls it again more often than the unread timeout would keep the
        /// watchdog from aborting it
        #[tokio::test(start_paused = true)]
        async fn timed_out_poll_drops_the_body() {
            // The unread data is in the body, or was kept by the watchdog
            for kept in [false, true] {
                let resp = h2_response(Duration::from_secs(10), Duration::from_secs(120)).await;
                let counter = Arc::new(AtomicUsize::new(0));
                let inflight = InflightGuard::new(counter.clone(), None);
                let mut body = UnreadGuardBody::new(resp.body, UNREAD, Some(inflight));

                resp.chunks.send("a").unwrap();
                if kept {
                    resp.chunks.send("b").unwrap();
                    // Lets both come, so that the read finds the next frame there
                    sleep(Duration::from_millis(1)).await;
                    assert_eq!(next_data(&mut body).await, "a");
                    assert!(body.lock().checked.is_some());
                }

                // The consumer comes back after the deadline, while data waits
                sleep(Duration::from_secs(11)).await;
                assert!(!aborted(&body));
                assert_eq!(counter.load(Ordering::SeqCst), 1);

                // And keeps coming back more often than the unread timeout
                for _ in 0..3 {
                    let err = body.frame().await.unwrap().unwrap_err();
                    assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
                    assert!(!body.is_end_stream());
                    // The response is aborted at once, as the request stops counting
                    assert!(aborted(&body), "kept: {kept}");
                    assert_eq!(counter.load(Ordering::SeqCst), 0);
                    sleep(UNREAD / 2).await;
                }

                // Only its stream is reset: the server stops sending it
                wait_for(|| resp.chunks.is_closed()).await;
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // TLS
    // ---------------------------------------------------------------------------------------

    mod tls {
        use axum_server::tls_rustls::RustlsConfig;
        use rustls::{RootCertStore, pki_types::ServerName};

        use super::*;
        use crate::{
            tests::{TEST_CERT_1, TEST_KEY_1},
            tls::pem_convert_to_rustls,
        };

        /// Installs the process-level rustls `CryptoProvider`. Idempotent.
        ///
        /// NOTE: `crate::tls::acme::dns::test::support` has an identical helper plus an HTTPS
        /// mock server, but that `test` module is private to `tls::acme::dns`, so it can only
        /// be used from that module's own descendants.
        fn install_crypto_provider() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }

        /// The shared test certificate is self-signed for the single-label name "novg",
        /// so trusting it as a root is enough to verify it as a leaf.
        fn verifying_tls_config() -> rustls::ClientConfig {
            let ck = pem_convert_to_rustls(TEST_KEY_1.as_bytes(), TEST_CERT_1.as_bytes()).unwrap();
            let mut roots = RootCertStore::empty();
            let (added, ignored) = roots.add_parsable_certificates(ck.cert.clone());
            assert_eq!((added, ignored), (1, 0));

            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
        }

        /// Serves the mock router over HTTPS on a random loopback port using the shared
        /// self-signed test certificate.
        async fn spawn_tls_mock_server(state: Arc<MockState>) -> SocketAddr {
            install_crypto_provider();

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();

            let config = RustlsConfig::from_pem(
                TEST_CERT_1.as_bytes().to_vec(),
                TEST_KEY_1.as_bytes().to_vec(),
            )
            .await
            .unwrap();

            tokio::spawn(async move {
                axum_server::from_tcp_rustls(listener, config)
                    .unwrap()
                    .serve(mock_router(state).into_make_service())
                    .await
                    .unwrap();
            });

            addr
        }

        #[tokio::test]
        async fn https_request_works() {
            let addr = spawn_tls_mock_server(MockState::new()).await;
            let cli: TestClient = HyperClient::new(opts(), empty_resolver());

            let resp = cli
                .execute(get_req(format!("https://{addr}/hello")))
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(header(&resp, "x-mock"), "yes");
            assert_eq!(read_body(resp.into_body()).await, "hello-body");
        }

        /// The default options use the platform verifier, which must reject the
        /// self-signed test certificate.
        #[tokio::test]
        async fn default_client_rejects_self_signed_certificate() {
            let addr = spawn_tls_mock_server(MockState::new()).await;
            let cli: HyperClient<AxumBody> = HyperClient::default();

            let err = tokio::time::timeout(
                Duration::from_secs(30),
                cli.execute(get_req(format!("https://{addr}/hello"))),
            )
            .await
            .expect("verification should not hang")
            .expect_err("the test certificate is not in the platform trust store");

            assert!(
                matches!(err, Error::HyperClientError(_)),
                "unexpected error variant: {err:?}"
            );
        }

        /// `http_version` selects the ALPN protocol offered to the server.
        #[tokio::test]
        async fn http_version_selects_the_negotiated_protocol() {
            let addr = spawn_tls_mock_server(MockState::new()).await;

            for (version, expected) in [
                (HttpVersion::Http1, Version::HTTP_11),
                (HttpVersion::Http2, Version::HTTP_2),
                // The mock server prefers h2 when both are offered
                (HttpVersion::All, Version::HTTP_2),
            ] {
                let cli: TestClient = HyperClient::new(
                    ClientOptions {
                        http_version: version,
                        ..opts()
                    },
                    empty_resolver(),
                );

                let resp = cli
                    .execute(get_req(format!("https://{addr}/echo")))
                    .await
                    .unwrap();

                assert_eq!(resp.version(), expected, "client side, {version}");
                assert_eq!(
                    header(&resp, "x-seen-version"),
                    format!("{expected:?}"),
                    "server side, {version}"
                );
            }
        }

        /// hyper-rustls refuses a `ClientConfig` that already carries ALPN protocols,
        /// so they have to be stripped before it's handed over.
        #[tokio::test]
        async fn alpn_protocols_on_the_supplied_config_are_ignored() {
            let addr = spawn_tls_mock_server(MockState::new()).await;

            let mut tls = insecure_tls_config();
            tls.alpn_protocols = vec![b"totally-bogus".to_vec()];

            let cli: TestClient = HyperClient::new(
                ClientOptions {
                    tls_config: Some(tls),
                    http_version: HttpVersion::Http2,
                    ..opts()
                },
                empty_resolver(),
            );

            let resp = cli
                .execute(get_req(format!("https://{addr}/hello")))
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.version(), Version::HTTP_2);
        }

        /// Without a fixed name the connection is verified against the IP we dialled,
        /// which the test certificate doesn't cover.
        #[tokio::test]
        async fn without_tls_fixed_name_the_uri_host_is_verified() {
            let addr = spawn_tls_mock_server(MockState::new()).await;
            let cli: TestClient = HyperClient::new(
                ClientOptions {
                    tls_config: Some(verifying_tls_config()),
                    ..opts()
                },
                empty_resolver(),
            );

            let err = cli
                .execute(get_req(format!("https://{addr}/hello")))
                .await
                .expect_err("the certificate is not valid for 127.0.0.1");

            assert!(
                matches!(err, Error::HyperClientError(_)),
                "unexpected error variant: {err:?}"
            );
        }

        #[tokio::test]
        async fn tls_fixed_name_overrides_the_verified_name() {
            let addr = spawn_tls_mock_server(MockState::new()).await;
            let cli: TestClient = HyperClient::new(
                ClientOptions {
                    tls_config: Some(verifying_tls_config()),
                    tls_fixed_name: Some("novg".into()),
                    ..opts()
                },
                empty_resolver(),
            );

            let resp = cli
                .execute(get_req(format!("https://{addr}/hello")))
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(read_body(resp.into_body()).await, "hello-body");
        }

        /// A fixed name that the certificate doesn't cover still has to fail.
        #[tokio::test]
        async fn wrong_tls_fixed_name_is_rejected() {
            let addr = spawn_tls_mock_server(MockState::new()).await;
            let cli: TestClient = HyperClient::new(
                ClientOptions {
                    tls_config: Some(verifying_tls_config()),
                    tls_fixed_name: Some("not-novg".into()),
                    ..opts()
                },
                empty_resolver(),
            );

            let err = cli
                .execute(get_req(format!("https://{addr}/hello")))
                .await
                .expect_err("the certificate is only valid for novg");

            assert!(
                matches!(err, Error::HyperClientError(_)),
                "unexpected error variant: {err:?}"
            );
        }

        // -----------------------------------------------------------------------------------
        // HTTP/2 flow control
        // -----------------------------------------------------------------------------------

        /// Size of the chunks that the streamed test bodies are sent in
        const CHUNK: usize = 16 * 1024;

        /// Server state for the flow-control tests
        #[derive(Default)]
        struct FlowState {
            /// Bytes of `/big` bodies taken by the server's HTTP stack. It only takes more
            /// while the client's receive windows have room.
            pulled: AtomicUsize,
        }

        /// Body that sends each chunk after its delay
        fn chunk_stream(chunks: Vec<(Duration, &'static str)>) -> AxumBody {
            let stream = futures::stream::unfold(chunks.into_iter(), |mut it| async move {
                let (delay, data) = it.next()?;
                tokio::time::sleep(delay).await;
                Some((
                    Ok::<_, std::io::Error>(Bytes::from_static(data.as_bytes())),
                    it,
                ))
            });
            AxumBody::from_stream(stream)
        }

        /// 2MiB of data, counted in `pulled` as the server's HTTP stack takes it
        fn big_stream(
            st: Arc<FlowState>,
        ) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> {
            use futures::StreamExt;

            futures::stream::iter(0..(2 * 1024 * 1024 / CHUNK)).map(move |_| {
                st.pulled.fetch_add(CHUNK, Ordering::SeqCst);
                Ok(Bytes::from(vec![b'x'; CHUNK]))
            })
        }

        /// Every response tells which connection it came over in `x-peer`.
        /// `/big` is 2MiB, `/late` is 2MiB sent after 300ms, `/drip` sends a chunk
        /// every 250ms, `/pause` sends two chunks a second apart and `/once` sends one chunk.
        fn flow_router(state: Arc<FlowState>) -> Router {
            async fn big(
                State(st): State<Arc<FlowState>>,
                ConnectInfo(peer): ConnectInfo<SocketAddr>,
            ) -> AxumResponse {
                (
                    [("x-peer", peer.to_string())],
                    AxumBody::from_stream(big_stream(st)),
                )
                    .into_response()
            }

            async fn late(
                State(st): State<Arc<FlowState>>,
                ConnectInfo(peer): ConnectInfo<SocketAddr>,
            ) -> AxumResponse {
                use futures::StreamExt;

                let stream = futures::stream::once(tokio::time::sleep(Duration::from_millis(300)))
                    .flat_map(move |()| big_stream(st.clone()));
                (
                    [("x-peer", peer.to_string())],
                    AxumBody::from_stream(stream),
                )
                    .into_response()
            }

            async fn small(ConnectInfo(peer): ConnectInfo<SocketAddr>) -> AxumResponse {
                ([("x-peer", peer.to_string())], "small-body").into_response()
            }

            async fn drip() -> AxumResponse {
                let gap = Duration::from_millis(250);
                chunk_stream(vec![
                    (Duration::ZERO, "d"),
                    (gap, "d"),
                    (gap, "d"),
                    (gap, "d"),
                ])
                .into_response()
            }

            async fn pause() -> AxumResponse {
                chunk_stream(vec![(Duration::ZERO, "a"), (Duration::from_secs(1), "b")])
                    .into_response()
            }

            /// Like any streamed body, it's ended by an empty DATA frame after the chunk
            async fn once() -> AxumResponse {
                chunk_stream(vec![(Duration::ZERO, "a")]).into_response()
            }

            Router::new()
                .route("/big", get(big))
                .route("/late", get(late))
                .route("/small", get(small))
                .route("/drip", get(drip))
                .route("/pause", get(pause))
                .route("/once", get(once))
                .with_state(state)
        }

        /// Serves the router over HTTPS (HTTP/2 preferred) on a random loopback port
        async fn spawn_tls_server(router: Router) -> SocketAddr {
            install_crypto_provider();

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();

            let config = RustlsConfig::from_pem(
                TEST_CERT_1.as_bytes().to_vec(),
                TEST_KEY_1.as_bytes().to_vec(),
            )
            .await
            .unwrap();

            tokio::spawn(async move {
                axum_server::from_tcp_rustls(listener, config)
                    .unwrap()
                    .serve(router.into_make_service_with_connect_info::<SocketAddr>())
                    .await
                    .unwrap();
            });

            addr
        }

        async fn spawn_flow_server() -> (SocketAddr, Arc<FlowState>) {
            let state = Arc::new(FlowState::default());
            (spawn_tls_server(flow_router(state.clone())).await, state)
        }

        fn h2_opts(unread_body_timeout: Option<Duration>) -> ClientOptions {
            ClientOptions {
                http_version: HttpVersion::Http2,
                http2_unread_body_timeout: unread_body_timeout,
                ..opts()
            }
        }

        /// Options where a single unread response takes the whole connection window,
        /// as with the adaptive flow control that was used before
        fn single_window_opts(unread_body_timeout: Option<Duration>) -> ClientOptions {
            ClientOptions {
                http2_stream_window: 65_535,
                http2_connection_window: 65_535,
                ..h2_opts(unread_body_timeout)
            }
        }

        async fn get_h2(cli: &TestClient, addr: SocketAddr, path: &str) -> Response<AxumBody> {
            let resp = cli
                .execute(get_req(format!("https://{addr}{path}")))
                .await
                .unwrap();
            assert_eq!(resp.version(), Version::HTTP_2);
            resp
        }

        /// Waits until the server has sent some data and stopped: the client's windows are full
        async fn wait_for_full_windows(st: &FlowState) {
            let mut last = 0;
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let pulled = st.pulled.load(Ordering::SeqCst);
                if pulled >= CHUNK && pulled == last {
                    return;
                }
                last = pulled;
            }
            panic!("the server never stopped sending");
        }

        /// Leaves a `/big` response unread until the server has filled its window
        async fn leave_big_unread(
            cli: &TestClient,
            addr: SocketAddr,
            st: &FlowState,
        ) -> Response<AxumBody> {
            let resp = get_h2(cli, addr, "/big").await;
            wait_for_full_windows(st).await;
            resp
        }

        #[tokio::test]
        async fn unread_responses_do_not_stall_others_on_the_connection() {
            let (addr, st) = spawn_flow_server().await;
            // Without aborting unread responses, to check the windows alone
            let opts = h2_opts(None);
            let stream_window = opts.http2_stream_window as usize;
            let cli: TestClient = HyperClient::new(opts, empty_resolver());

            // A few responses bigger than a stream window are left unread...
            let mut unread = vec![];
            for _ in 0..4 {
                unread.push(get_h2(&cli, addr, "/big").await);
            }
            // ...until the server has filled their windows
            wait_for_full_windows(&st).await;

            // Another response on the same connection still gets through
            let resp = get_h2(&cli, addr, "/small").await;
            for x in &unread {
                assert_eq!(header(x, "x-peer"), header(&resp, "x-peer"));
            }
            let body = tokio::time::timeout(Duration::from_secs(2), read_body(resp.into_body()))
                .await
                .expect("the response must not stall");
            assert_eq!(body, "small-body");

            // Although each unread response holds a full stream window
            assert!(st.pulled.load(Ordering::SeqCst) >= 4 * (stream_window - CHUNK));
        }

        /// The scenario of the other tests does stall a connection whose window fits only
        /// one stream's
        #[tokio::test]
        async fn unread_response_stalls_others_when_the_connection_window_fits_one_stream() {
            let (addr, st) = spawn_flow_server().await;
            let cli: TestClient = HyperClient::new(single_window_opts(None), empty_resolver());

            let unread = leave_big_unread(&cli, addr, &st).await;

            // The headers aren't flow-controlled, the body is
            let resp = get_h2(&cli, addr, "/small").await;
            assert_eq!(header(&unread, "x-peer"), header(&resp, "x-peer"));
            assert!(
                tokio::time::timeout(Duration::from_millis(500), read_body(resp.into_body()))
                    .await
                    .is_err(),
                "the response should have stalled"
            );
        }

        /// A stream window smaller than the connection's initial window is used as configured
        #[tokio::test]
        async fn stream_window_can_be_smaller_than_the_initial_connection_window() {
            let (addr, st) = spawn_flow_server().await;
            let opts = ClientOptions {
                http2_stream_window: 2 * CHUNK as u32,
                ..h2_opts(None)
            };
            let cli: TestClient = HyperClient::new(opts, empty_resolver());

            // The server sends no more of an unread response than the stream window
            let unread = leave_big_unread(&cli, addr, &st).await;
            let pulled = st.pulled.load(Ordering::SeqCst);
            assert!(pulled < 65_535, "the server sent {pulled} bytes");

            // And the whole body comes when it's read
            let body = to_bytes(unread.into_body(), usize::MAX).await.unwrap();
            assert_eq!(body.len(), 2 * 1024 * 1024);
        }

        #[tokio::test]
        async fn unread_body_timeout_aborts_only_the_unread_response() {
            let (addr, st) = spawn_flow_server().await;
            let cli: TestClient = HyperClient::new(
                single_window_opts(Some(Duration::from_millis(300))),
                empty_resolver(),
            );

            // Its body is never polled
            let unread = leave_big_unread(&cli, addr, &st).await;

            // Stalls until the unread response is aborted
            let resp = get_h2(&cli, addr, "/small").await;
            let peer = header(&resp, "x-peer");
            assert_eq!(header(&unread, "x-peer"), peer);
            let body = tokio::time::timeout(Duration::from_secs(5), read_body(resp.into_body()))
                .await
                .expect("the unread response should have been aborted");
            assert_eq!(body, "small-body");

            // The unread response fails rather than looking complete
            let (err, _) = read_body_err(unread.into_body()).await;
            assert!(matches!(err, Error::BodyTimedOut), "{err:?}");

            // Only its stream was reset: the connection still serves requests
            let resp = get_h2(&cli, addr, "/small").await;
            assert_eq!(header(&resp, "x-peer"), peer);
            assert_eq!(read_body(resp.into_body()).await, "small-body");
        }

        /// While the consumer waits for the server, the read timeout applies instead
        #[tokio::test]
        async fn unread_body_timeout_spares_a_consumer_waiting_for_the_server() {
            let (addr, _) = spawn_flow_server().await;
            let cli: TestClient =
                HyperClient::new(h2_opts(Some(Duration::from_millis(100))), empty_resolver());

            let resp = get_h2(&cli, addr, "/drip").await;
            let body = tokio::time::timeout(Duration::from_secs(5), read_body(resp.into_body()))
                .await
                .unwrap();
            assert_eq!(body, "dddd");
        }

        /// A consumer that pauses holds nothing up while the server hasn't sent anything
        #[tokio::test]
        async fn unread_body_timeout_spares_a_paused_consumer_with_nothing_unread() {
            use http_body_util::BodyExt;

            let (addr, _) = spawn_flow_server().await;
            let cli: TestClient =
                HyperClient::new(h2_opts(Some(Duration::from_millis(200))), empty_resolver());

            let mut body = get_h2(&cli, addr, "/pause").await.into_body();
            let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(&first[..], b"a");

            // Several checks happen meanwhile, all while the server sends nothing
            tokio::time::sleep(Duration::from_millis(700)).await;

            let rest = tokio::time::timeout(Duration::from_secs(5), read_body(body))
                .await
                .unwrap();
            assert_eq!(rest, "b");
        }

        /// A consumer that gives up on a read and keeps the body is still watched when the
        /// data it waited for comes
        #[tokio::test]
        async fn unread_body_timeout_aborts_a_response_whose_read_was_cancelled() {
            use http_body_util::BodyExt;

            let (addr, st) = spawn_flow_server().await;
            let cli: TestClient = HyperClient::new(
                single_window_opts(Some(Duration::from_millis(300))),
                empty_resolver(),
            );

            let resp = get_h2(&cli, addr, "/late").await;
            let peer = header(&resp, "x-peer");
            let mut late = resp.into_body();

            // A read waits for the server and is cancelled while it waits
            assert!(
                tokio::time::timeout(Duration::from_millis(100), late.frame())
                    .await
                    .is_err()
            );

            // Then the server fills the connection's window, and nobody reads it
            wait_for_full_windows(&st).await;

            // Stalls until the unread response is aborted
            let resp = get_h2(&cli, addr, "/small").await;
            assert_eq!(header(&resp, "x-peer"), peer);
            let body = tokio::time::timeout(Duration::from_secs(5), read_body(resp.into_body()))
                .await
                .expect("the unread response should have been aborted");
            assert_eq!(body, "small-body");

            let (err, _) = read_body_err(late).await;
            assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
        }

        /// When the body wakes a consumer, the consumer has the whole timeout to come and read,
        /// however long it waited for the server before
        #[tokio::test]
        async fn unread_body_timeout_counts_from_when_the_consumer_was_woken() {
            use http_body_util::BodyExt;

            let (addr, _) = spawn_flow_server().await;
            let cli: TestClient =
                HyperClient::new(h2_opts(Some(Duration::from_millis(500))), empty_resolver());

            let start = Instant::now();
            let mut late = get_h2(&cli, addr, "/late").await.into_body();
            assert!(
                tokio::time::timeout(Duration::from_millis(100), late.frame())
                    .await
                    .is_err()
            );

            // The data came 300ms after the request: more than the timeout ago is when the
            // consumer last got something, less is when it was woken
            tokio::time::sleep_until((start + Duration::from_millis(600)).into()).await;
            let frame = late
                .frame()
                .await
                .unwrap()
                .expect("the response should not have been aborted");
            assert!(frame.is_data());
        }

        /// The empty DATA frame that ends a streamed body holds no window, so a consumer that
        /// pauses before taking it holds nothing up
        #[tokio::test]
        async fn unread_body_timeout_spares_a_paused_consumer_with_only_the_end_unread() {
            use http_body_util::BodyExt;

            let (addr, _) = spawn_flow_server().await;
            let cli: TestClient =
                HyperClient::new(h2_opts(Some(Duration::from_millis(200))), empty_resolver());

            let mut body = get_h2(&cli, addr, "/once").await.into_body();
            let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(&first[..], b"a");
            // The chunk didn't end the body: the frame after it does
            assert!(!body.is_end_stream());

            // Several checks happen meanwhile, with only the end of the body received
            tokio::time::sleep(Duration::from_millis(700)).await;

            let rest = tokio::time::timeout(Duration::from_secs(5), to_bytes(body, usize::MAX))
                .await
                .unwrap()
                .expect("the body should end normally");
            assert!(rest.is_empty());
        }

        /// Once the watchdog is done with a response, aborted or ended, it no longer counts,
        /// although its consumer keeps it without reading
        #[tokio::test]
        async fn least_loaded_releases_responses_that_the_watchdog_is_done_with() {
            use http_body_util::BodyExt;

            let (addr, _) = spawn_flow_server().await;
            let registry = Registry::new();
            let cli: TestClientLL = HyperClientLeastLoaded::new(
                h2_opts(Some(Duration::from_millis(300))),
                empty_resolver(),
                1,
                Some(&registry),
            );
            let host = addr.to_string();
            let outstanding = || {
                cli.inner[0]
                    .outstanding
                    .get(host.as_str())
                    .unwrap()
                    .load(Ordering::SeqCst)
            };
            let inflight = || {
                find_family(&registry.gather(), "http_client_requests_inflight").get_metric()[0]
                    .get_gauge()
                    .value()
            };

            // More than a stream window, left unread: it gets aborted
            let big = cli
                .execute(get_req(format!("https://{addr}/big")))
                .await
                .unwrap();
            assert_eq!(big.version(), Version::HTTP_2);

            // Read up to its end, which is left unread: it ends
            let mut once = cli
                .execute(get_req(format!("https://{addr}/once")))
                .await
                .unwrap()
                .into_body();
            let first = once.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(&first[..], b"a");

            assert_eq!(outstanding(), 2);
            assert_eq!(inflight(), 2.0);

            wait_for(|| outstanding() == 0).await;
            assert_eq!(inflight(), 0.0);

            let (err, _) = read_body_err(big.into_body()).await;
            assert!(matches!(err, Error::BodyTimedOut), "{err:?}");
            assert!(to_bytes(once, usize::MAX).await.unwrap().is_empty());
        }

        #[test]
        #[should_panic(expected = "able to parse as DNSName")]
        fn tls_fixed_name_must_be_a_dns_name() {
            // Sanity: the valid name really is accepted by the same conversion
            assert!(ServerName::try_from("novg").is_ok());

            let _ = new::<AxumBody, _>(
                ClientOptions {
                    tls_config: Some(insecure_tls_config()),
                    tls_fixed_name: Some("not a dns name!".into()),
                    ..Default::default()
                },
                empty_resolver(),
            );
        }
    }
}

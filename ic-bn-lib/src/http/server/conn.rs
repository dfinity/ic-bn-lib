use std::{
    fmt::Display,
    future::poll_fn,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    task::{Context as TaskContext, Poll, ready},
    time::{Duration, Instant},
};

use anyhow::{Context, anyhow};
use axum::{Router, body::Body, extract::Request, response::IntoResponse};
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::{rt::TokioIo, server::conn::auto::Builder};
use prometheus::core::{AtomicI64, GenericGauge};
use scopeguard::{defer, guard};
use tokio::{
    io::AsyncWriteExt,
    pin, select,
    sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    time::{sleep, timeout},
};
use tokio_io_timeout::TimeoutStream;
use tokio_util::sync::CancellationToken;
use tower_service::Service;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::{
    http::{
        Error, is_valid_request_target,
        server::{
            ProxyProtocolMode, ProxyProtocolStream, RequestState, ServerOptions, YEAR,
            metrics::Metrics, proxy_protocol::ProxyHeader,
        },
    },
    network::{Addr, AsyncCounter, AsyncReadWrite, Stats, TlsInfo, tls_handshake},
    tls::ALPN_ACME,
};

/// Responses with more header names than this are replaced with `502 Bad Gateway`.
///
/// hyper adds headers to the response (e.g. `Date` in HTTP/2, `Connection` in HTTP/1 when
/// the keep-alive is off) using the `HeaderMap` methods that panic if the map can't take
/// one more name, even if the header is already there. The number of headers might be
/// controlled by an upstream, and the map can refuse a new name once it holds more than
/// ~6.5k of them.
const MAX_RESPONSE_HEADERS: usize = 1024;

/// Replaces the response with `502 Bad Gateway` if it has too many headers,
/// see [`MAX_RESPONSE_HEADERS`].
fn limit_response_headers(response: Response<Body>) -> Response<Body> {
    let count = response.headers().keys_len();
    if count <= MAX_RESPONSE_HEADERS {
        return response;
    }

    warn!(
        "response has too many headers ({count} > {MAX_RESPONSE_HEADERS}), replacing it with 502"
    );
    StatusCode::BAD_GATEWAY.into_response()
}

tokio::task_local! {
    /// Request state channel of the connection that the current task serves
    static REQUEST_STATE: UnboundedSender<RequestState>;
}

/// Largest data chunk handed to Hyper by an HTTP/2 response body, see [`ResponseBody`]
const MAX_STREAM_CHUNK: usize = 65536;

/// HTTP/2 stream send buffer size used with the send stall timeout, see [`ResponseBody`].
/// Hyper hands the next chunk to a stream only when its buffer has room.
pub(crate) const HTTP2_MAX_SEND_BUF_SIZE: usize = 1;

/// Since when the response body of the HTTP/2 stream served by a task waits for the client
/// to accept the data that it has handed to Hyper. `None` if it doesn't wait for that.
#[derive(Clone, Default)]
struct SendStall(Arc<Mutex<Option<tokio::time::Instant>>>);

impl SendStall {
    fn set(&self, v: Option<tokio::time::Instant>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = v;
    }

    fn get(&self) -> Option<tokio::time::Instant> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

tokio::task_local! {
    /// Send stall tracker of the HTTP/2 stream that the current task serves
    static SEND_STALL: SendStall;
}

/// Response body that reports to the [`SendStall`] of its HTTP/2 stream, if any.
///
/// With the send buffer limited to [`HTTP2_MAX_SEND_BUF_SIZE`], Hyper polls the body for the
/// next chunk only once the previous one has left the stream's send buffer, so a chunk that
/// waits too long means that the client doesn't accept the data.
/// Chunks are capped at [`MAX_STREAM_CHUNK`] bytes so that a progressing download is polled
/// regularly, and the last byte of each chunk is handed over separately (as a copy), so that
/// the body can only finish once all its other data is sent, and at most that byte can stay
/// buffered in the HTTP/2 connection without supervision.
struct ResponseBody<B> {
    inner: B,
    stall: Option<SendStall>,
    rest: Bytes,
}

impl<B> ResponseBody<B> {
    fn new(inner: B) -> Self {
        Self {
            inner,
            stall: SEND_STALL.try_with(Clone::clone).ok(),
            rest: Bytes::new(),
        }
    }
}

impl<B> Drop for ResponseBody<B> {
    fn drop(&mut self) {
        if let Some(v) = &self.stall {
            v.set(None);
        }
    }
}

impl<B: HttpBody<Data = Bytes> + Unpin> HttpBody for ResponseBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        let Some(stall) = &this.stall else {
            return Pin::new(&mut this.inner).poll_frame(cx);
        };

        // Hyper asks for more, so the previous chunk is accepted
        stall.set(None);

        if this.rest.is_empty() {
            let frame = match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                Some(Ok(v)) => v,
                v => return Poll::Ready(v),
            };

            // Empty data and trailers need no flow-control capacity
            match frame.into_data() {
                Ok(v) if !v.is_empty() => this.rest = v,
                v => return Poll::Ready(Some(Ok(v.map_or_else(|x| x, Frame::data)))),
            }
        }

        let chunk = if this.rest.len() > 1 {
            this.rest
                .split_to((this.rest.len() - 1).min(MAX_STREAM_CHUNK))
        } else {
            // Copy so that it doesn't keep the whole buffer alive if it is never sent
            let v = Bytes::copy_from_slice(&this.rest);
            this.rest.clear();
            v
        };

        stall.set(Some(tokio::time::Instant::now()));
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let hint = self.inner.size_hint();
        let mut v = SizeHint::new();
        v.set_lower(hint.lower() + self.rest.len() as u64);
        if let Some(x) = hint.upper() {
            v.set_upper(x + self.rest.len() as u64);
        }
        v
    }
}

/// Hyper executor that counts the tasks it spawns for a connection as requests in flight.
///
/// Hyper serves HTTP/2 streams and tunnels (successful CONNECT, e.g. WebSockets) in such
/// tasks. A tunnel outlives its request and response, so its task is the only thing that
/// tracks its lifetime.
///
/// If the response body of a stream waits longer than `stall_timeout` for the client to accept
/// its data (see [`ResponseBody`]), the task is dropped and the connection is shut down
/// gracefully, and closed after one more write timeout at the latest. This releases all its
/// streams even if something else still holds their request bodies.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ConnExecutor {
    pub(crate) stall_timeout: Option<Duration>,
}

impl<F> hyper::rt::Executor<F> for ConnExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        let Ok(state_tx) = REQUEST_STATE.try_with(Clone::clone) else {
            tokio::spawn(fut);
            return;
        };

        let _ = state_tx.send(RequestState::Start);
        let end_guard = guard(state_tx.clone(), |tx| {
            let _ = tx.send(RequestState::End);
        });

        let Some(stall_timeout) = self.stall_timeout else {
            // Tasks spawned from this one (e.g. a tunnel from its stream) report to the same connection
            tokio::spawn(REQUEST_STATE.scope(state_tx, async move {
                let _end_guard = end_guard;
                fut.await
            }));
            return;
        };

        let stall = SendStall::default();
        let stall_tx = state_tx.clone();

        tokio::spawn(REQUEST_STATE.scope(
            state_tx,
            SEND_STALL.scope(stall.clone(), async move {
                let _end_guard = end_guard;
                let mut fut = std::pin::pin!(fut);
                let mut timer = std::pin::pin!(sleep(Duration::ZERO));

                poll_fn(|cx| {
                    if fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(());
                    }

                    if let Some(since) = stall.get() {
                        let deadline = since + stall_timeout;
                        if timer.deadline() != deadline {
                            timer.as_mut().reset(deadline);
                        }

                        if timer.as_mut().poll(cx).is_ready() {
                            let _ = stall_tx.send(RequestState::Stalled);
                            return Poll::Ready(());
                        }
                    }

                    Poll::Pending
                })
                .await;
            }),
        ));
    }
}

/// Connection information
#[derive(Debug)]
pub struct ConnInfo {
    pub id: Uuid,
    pub accepted_at: Instant,
    pub local_addr: Addr,
    pub remote_addr: Addr,
    pub traffic: Arc<Stats>,
    pub req_count: AtomicU64,
    pub close: CancellationToken,
}

impl Default for ConnInfo {
    fn default() -> Self {
        Self {
            id: Uuid::now_v7(),
            accepted_at: Instant::now(),
            local_addr: Addr::default(),
            remote_addr: Addr::default(),
            traffic: Arc::new(Stats::new()),
            req_count: AtomicU64::new(0),
            close: CancellationToken::new(),
        }
    }
}

impl ConnInfo {
    pub fn req_count(&self) -> u64 {
        self.req_count.load(Ordering::SeqCst)
    }

    pub fn close(&self) {
        self.close.cancel();
    }
}

/// Drives the connection after its graceful shutdown has started, until it finishes,
/// `dur` passes, `forceful` is cancelled or, if `stop_on_stall` is set, an HTTP/2 response
/// stalls (see [`ConnExecutor`]). If `graceful` is given and gets cancelled, the deadline
/// is brought forward to its grace period, if that is sooner.
/// The connection must still be polled for the shutdown to proceed, its result doesn't matter.
fn drain<'a, F: Future + Send + 'a>(
    mut conn: Pin<&'a mut F>,
    state_rx: &'a mut UnboundedReceiver<RequestState>,
    dur: Duration,
    stop_on_stall: bool,
    forceful: &'a CancellationToken,
    graceful: Option<(&'a CancellationToken, Duration)>,
) -> impl Future<Output = ()> + Send + 'a {
    let mut forceful = Box::pin(forceful.cancelled());
    let mut graceful = graceful.map(|(t, d)| (Box::pin(t.cancelled()), d));
    let mut deadline = Box::pin(sleep(dur));

    poll_fn(move |cx| {
        if forceful.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }

        if let Some((token, grace)) = &mut graceful
            && token.as_mut().poll(cx).is_ready()
        {
            let v = tokio::time::Instant::now() + *grace;
            if v < deadline.deadline() {
                deadline.as_mut().reset(v);
            }
            graceful = None;
        }

        if deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }

        while let Poll::Ready(Some(v)) = state_rx.poll_recv(cx) {
            if stop_on_stall && matches!(v, RequestState::Stalled) {
                return Poll::Ready(());
            }
        }

        conn.as_mut().poll(cx).map(|_| ())
    })
}

pub(crate) struct Conn {
    pub(crate) addr: Addr,
    pub(crate) remote_addr: Addr,
    pub(crate) router: Router,
    pub(crate) builder: Builder<ConnExecutor>,
    pub(crate) token_graceful: CancellationToken,
    pub(crate) token_forceful: CancellationToken,
    pub(crate) options: ServerOptions,
    pub(crate) metrics: Metrics,
    pub(crate) requests: AtomicU32,
    pub(crate) rustls_cfg: Option<Arc<rustls::ServerConfig>>,
}

impl Display for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] <- [{}]", self.addr, self.remote_addr)
    }
}

impl Conn {
    pub(crate) async fn handle(&self, stream: Box<dyn AsyncReadWrite>) -> Result<(), Error> {
        let accepted_at = Instant::now();

        debug!("{self}: got a new connection");

        // Prepare metric labels
        let addr = self.addr.to_string();
        let labels = &mut [
            addr.as_str(),             // Listening addr
            self.remote_addr.family(), // Remote client address family
            "no",                      // TLS version
            "no",                      // TLS ciphersuite
            "no",                      // Force-closed
            "no",                      // Recycled
        ];

        // Wrap with traffic counter
        let (stream, stats) = AsyncCounter::new(stream);

        // Read & parse Proxy Protocol v2 header if configured.
        // Bound it with the TLS handshake timeout & stop on shutdown since nothing else does at this point.
        let (stream, proxy_hdr): (Box<dyn AsyncReadWrite>, Option<ProxyHeader>) =
            if self.options.proxy_protocol_mode != ProxyProtocolMode::Off {
                let (stream, hdr) = self
                    .token_graceful
                    .run_until_cancelled(timeout(
                        self.options.tls_handshake_timeout,
                        ProxyProtocolStream::accept(stream),
                    ))
                    .await
                    .context("shutting down while waiting for Proxy Protocol header")?
                    .context("Proxy Protocol header read timed out")?
                    .context("unable to accept Proxy Protocol")?;

                if self.options.proxy_protocol_mode == ProxyProtocolMode::Forced && hdr.is_none() {
                    return Err(Error::NoProxyProtocolDetected);
                }

                (Box::new(stream), hdr)
            } else {
                (Box::new(stream), None)
            };

        // Use IPs from Proxy Protocol if available
        let (local_addr, remote_addr) = proxy_hdr
            .map(|x| (Addr::Tcp(x.dst), Addr::Tcp(x.src)))
            .unwrap_or_else(|| (self.addr.clone(), self.remote_addr.clone()));

        let conn_info = Arc::new(ConnInfo {
            id: Uuid::now_v7(),
            accepted_at,
            remote_addr,
            local_addr,
            traffic: stats.clone(),
            req_count: AtomicU64::new(0),
            close: self.token_forceful.clone(),
        });

        // Perform TLS handshake if we're in TLS mode
        let (stream, tls_info): (Box<dyn AsyncReadWrite>, _) = if let Some(rustls_cfg) =
            &self.rustls_cfg
        {
            debug!("{}: performing TLS handshake", self);

            let (mut stream_tls, tls_info) = timeout(
                self.options.tls_handshake_timeout,
                tls_handshake(rustls_cfg.clone(), stream),
            )
            .await
            .context("TLS handshake timed out")?
            .context("TLS handshake failed")?;

            debug!(
                "{}: handshake finished in {}ms (SNI: {:?}, proto: {:?}, cipher: {:?}, ALPN: {:?})",
                self,
                tls_info.handshake_dur.as_millis(),
                tls_info.sni,
                tls_info.protocol,
                tls_info.cipher,
                tls_info.alpn,
            );

            // Close the connection if agreed ALPN is ACME - the handshake is enough for the challenge
            if tls_info
                .alpn
                .as_ref()
                .is_some_and(|x| x.as_bytes() == ALPN_ACME)
            {
                debug!("{self}: ACME ALPN - closing connection");

                timeout(Duration::from_secs(5), stream_tls.shutdown())
                    .await
                    .context("socket shutdown timed out")?
                    .context("socket shutdown failed")?;

                return Ok(());
            }

            (Box::new(stream_tls), Some(Arc::new(tls_info)))
        } else {
            (Box::new(stream), None)
        };

        // Record TLS metrics
        if let Some(v) = &tls_info {
            labels[2] = v.protocol.as_str().unwrap();
            labels[3] = v.cipher.as_str().unwrap();

            self.metrics
                .conn_tls_handshake_duration
                .with_label_values(&labels[0..4])
                .observe(v.handshake_dur.as_secs_f64());
        }

        self.metrics
            .conns_open
            .with_label_values(&labels[0..4])
            .inc();

        let requests_inflight = self
            .metrics
            .requests_inflight
            .with_label_values(&labels[0..4]);

        // Create channel to notify about request start/stop.
        // Unbounded so that no notification is ever lost, whatever the concurrency.
        // The loop in `handle_inner()` drains it before polling the connection again.
        let (state_tx, state_rx) = unbounded_channel();

        // Handle the connection, the executor reports the tasks it spawns for it to the channel
        let result = REQUEST_STATE
            .scope(
                state_tx.clone(),
                self.handle_inner(
                    stream,
                    conn_info.clone(),
                    tls_info,
                    requests_inflight,
                    state_tx,
                    state_rx,
                ),
            )
            .await;

        // Record connection metrics
        let (sent, rcvd) = (stats.sent(), stats.rcvd());
        let dur = accepted_at.elapsed().as_secs_f64();
        let reqs = conn_info.req_count.load(Ordering::SeqCst);

        // force-closed
        if self.token_forceful.is_cancelled() {
            labels[4] = "yes";
        }
        // recycled
        if self.token_graceful.is_cancelled() {
            labels[5] = "yes";
        }

        self.metrics.conns.with_label_values(labels).inc();
        self.metrics
            .conns_open
            .with_label_values(&labels[0..4])
            .dec();
        self.metrics.requests.with_label_values(labels).inc_by(reqs);
        self.metrics
            .bytes_rcvd
            .with_label_values(labels)
            .inc_by(rcvd);
        self.metrics
            .bytes_sent
            .with_label_values(labels)
            .inc_by(sent);
        self.metrics
            .conn_duration
            .with_label_values(labels)
            .observe(dur);
        self.metrics
            .requests_per_conn
            .with_label_values(labels)
            .observe(reqs as f64);

        debug!(
            "{self}: connection closed (rcvd: {rcvd}, sent: {sent}, reqs: {reqs}, duration: {dur}, graceful: {}, forced close: {})",
            self.token_graceful.is_cancelled(),
            self.token_forceful.is_cancelled(),
        );

        result
    }

    async fn handle_inner(
        &self,
        stream: Box<dyn AsyncReadWrite>,
        conn_info: Arc<ConnInfo>,
        tls_info: Option<Arc<TlsInfo>>,
        requests_inflight: GenericGauge<AtomicI64>,
        state_tx: UnboundedSender<RequestState>,
        mut state_rx: UnboundedReceiver<RequestState>,
    ) -> Result<(), Error> {
        // Create a timer for idle connection tracking.
        // Falls back to 10 years if idle timer is not set (for simplicity)
        let mut idle_timer = Box::pin(sleep(self.options.idle_timeout.unwrap_or(10 * YEAR)));

        // Apply timeouts on read/write calls
        let mut stream = TimeoutStream::new(stream);
        stream.set_read_timeout(self.options.read_timeout);
        stream.set_write_timeout(self.options.write_timeout);

        // Convert stream from Tokio to Hyper
        let stream = TokioIo::new(stream);

        // Convert router to Hyper service
        let max_requests_per_conn = self.options.max_requests_per_conn;
        let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
            // Notify that we have started processing the request
            let _ = state_tx.send(RequestState::Start);

            // Notify about the end when the request is dropped in whatever state:
            // the future before producing a response (e.g. the HTTP/2 stream was reset)
            // or the response body, finished or not.
            let end_guard = guard(state_tx.clone(), |tx| {
                let _ = tx.send(RequestState::End);
            });

            // Inject connection information
            request.extensions_mut().insert(conn_info.clone());
            if let Some(v) = &tls_info {
                request.extensions_mut().insert(v.clone());
            }

            // Clone the stuff needed in the async block below
            let mut router = self.router.clone();
            let token = self.token_graceful.clone();
            let conn_info = conn_info.clone();
            let requests_inflight = requests_inflight.clone();

            // Return the future
            async move {
                // Increase the global inflight requests counter
                requests_inflight.inc();

                // Since the future can be cancelled we need defer to decrease the counter in any case
                // to avoid leaking the inflight requests
                defer! {
                    requests_inflight.dec();
                }

                // Execute the request, unless the routing and the middleware would take its
                // target for a path that a backend doesn't get (see `is_valid_request_target`)
                let result = if is_valid_request_target(&request) {
                    router.call(request).await
                } else {
                    Ok((StatusCode::BAD_REQUEST, "Invalid request target").into_response())
                };

                let result = result.map(|x| {
                    // Move the guard into the body so that the end is notified when it's dropped
                    let (parts, body) = limit_response_headers(x).into_parts();
                    let body = ResponseBody::new(body.map_frame(move |x| {
                        let _ = &end_guard;
                        x
                    }));
                    Response::from_parts(parts, body)
                });

                // Check if we need to gracefully shutdown this connection
                if let Some(v) = max_requests_per_conn {
                    let req_count = conn_info.req_count.fetch_add(1, Ordering::SeqCst);
                    if req_count + 1 >= v {
                        token.cancel();
                    }
                }

                result
            }
        });

        // Serve the connection
        let conn = self
            .builder
            .serve_connection_with_upgrades(Box::pin(stream), service);

        // Using mutable future reference requires pinning
        pin!(conn);

        loop {
            select! {
                biased; // Poll top-down

                // Immediately close the connection if was requested
                () = self.token_forceful.cancelled() => {
                    break;
                }

                // Start graceful shutdown of the connection
                () = self.token_graceful.cancelled() => {
                    // For H2: sends GOAWAY frames to the client
                    // For H1: disables keepalives
                    conn.as_mut().graceful_shutdown();

                    // Wait for the grace period to finish or connection to complete.
                    let dur = self.options.grace_period;
                    drain(conn.as_mut(), &mut state_rx, dur, true, &self.token_forceful, None).await;
                    break;
                },

                // Get request state change notifications
                Some(v) = state_rx.recv() => {
                    match v {
                        RequestState::Start => {
                            let reqs = self.requests.fetch_add(1, Ordering::SeqCst) + 1;
                            debug!("{self}: request started");

                            // Effectively disable the timer by setting it to 10 years into the future.
                            // TODO improve?
                            if self.options.idle_timeout.is_some() {
                                debug!("{self}: stopping idle timer (now: {reqs})");
                                idle_timer.as_mut().reset(tokio::time::Instant::now() + 10 * YEAR);
                            }
                        },

                        RequestState::End => {
                            let reqs = self.requests.fetch_sub(1, Ordering::SeqCst) - 1;
                            debug!("{self}: request finished (now: {reqs})");

                            // Check if the number of outstanding requests is now zero
                            if let Some(v) = self.options.idle_timeout && reqs == 0 {
                                // Enable the idle timer
                                debug!("{self}: no outstanding requests, starting timer");
                                idle_timer.as_mut().reset(tokio::time::Instant::now() + v);
                            }
                        }

                        RequestState::Stalled => {
                            debug!("{self}: HTTP/2 response stalled for more than the write timeout, closing");

                            // Give the other requests one more write timeout to finish,
                            // even if more of them stall, unless the server shuts down
                            conn.as_mut().graceful_shutdown();
                            let dur = self.options.write_timeout.unwrap_or_default();
                            let graceful = (&self.token_graceful, self.options.grace_period);
                            drain(conn.as_mut(), &mut state_rx, dur, false, &self.token_forceful, Some(graceful)).await;
                            break;
                        }
                    }
                },

                // See if the idle timeout has kicked in
                () = idle_timer.as_mut(), if self.options.idle_timeout.is_some() => {
                    debug!("{self}: Idle timeout triggered, closing");

                    // Signal that we're closing
                    conn.as_mut().graceful_shutdown();
                    // Give the client some time to shut down
                    let dur = Duration::from_secs(5);
                    drain(conn.as_mut(), &mut state_rx, dur, true, &self.token_forceful, None).await;
                    break;
                },

                // Drive the connection by polling it
                v = conn.as_mut() => {
                    if let Err(e) = v {
                        return Err(anyhow!("unable to serve connection: {e:#}").into());
                    }

                    break;
                },
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod test {
    use axum::{Extension, routing::get};
    use hyper_util::rt::{TokioExecutor, TokioTimer};
    use ppp::v2;
    use prometheus::{
        Registry,
        proto::{Metric, MetricFamily},
    };
    use rustls::pki_types::ServerName;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use tokio_rustls::TlsConnector;

    use crate::{
        http::{headers::full_header_map, server::ProxyProtocolMode},
        hval,
        tests::{TEST_CERT_1, TEST_KEY_1},
        tls::{ALPN_H1, ALPN_H2, resolver::StubResolver, verify::NoopServerCertVerifier},
    };

    use super::*;

    const LISTEN_ADDR: &str = "127.0.0.1:443";
    const REMOTE_ADDR: &str = "127.0.0.2:1234";

    fn install_crypto() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    /// Mirrors what `Server::new` does, but only the bits that matter here
    fn hyper_builder(opts: &ServerOptions) -> Builder<ConnExecutor> {
        let mut builder = Builder::new(ConnExecutor {
            stall_timeout: opts.write_timeout,
        });
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(Some(opts.http1_header_read_timeout))
            .keep_alive(true)
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(Some(opts.http2_max_streams));
        if opts.write_timeout.is_some() {
            builder.http2().max_send_buf_size(HTTP2_MAX_SEND_BUF_SIZE);
        }
        builder
    }

    /// Long network timeouts so that only the thing under test can close the connection
    fn test_opts() -> ServerOptions {
        ServerOptions {
            read_timeout: Some(Duration::from_secs(30)),
            write_timeout: Some(Duration::from_secs(30)),
            http1_header_read_timeout: Duration::from_secs(30),
            grace_period: Duration::from_secs(5),
            ..Default::default()
        }
    }

    fn make_conn(
        options: ServerOptions,
        registry: &Registry,
        router: Router,
        rustls_cfg: Option<Arc<rustls::ServerConfig>>,
    ) -> Conn {
        Conn {
            addr: Addr::Tcp(LISTEN_ADDR.parse().unwrap()),
            remote_addr: Addr::Tcp(REMOTE_ADDR.parse().unwrap()),
            router,
            builder: hyper_builder(&options),
            token_graceful: CancellationToken::new(),
            token_forceful: CancellationToken::new(),
            options,
            metrics: Metrics::new(registry),
            requests: AtomicU32::new(0),
            rustls_cfg,
        }
    }

    fn server_tls_config() -> Arc<rustls::ServerConfig> {
        install_crypto();

        let resolver = StubResolver::new(TEST_CERT_1.as_bytes(), TEST_KEY_1.as_bytes()).unwrap();
        let mut cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        cfg.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_H1.to_vec(), ALPN_ACME.to_vec()];

        Arc::new(cfg)
    }

    fn client_tls_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
        install_crypto();

        let mut cfg =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoopServerCertVerifier::default()))
                .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|x| x.to_vec()).collect();

        Arc::new(cfg)
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(addr), async move {
            listener.accept().await.map(|x| x.0)
        });
        (client.unwrap(), server.unwrap())
    }

    fn http_get(path: &str, close: bool) -> Vec<u8> {
        format!(
            "GET {path} HTTP/1.1\r\nHost: foo.bar\r\n{}\r\n",
            if close { "Connection: close\r\n" } else { "" }
        )
        .into_bytes()
    }

    /// Reads until the given suffix is seen, panicking on a premature EOF
    async fn read_until<S: tokio::io::AsyncRead + Unpin>(stream: &mut S, suffix: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        let mut buf = [0u8; 4096];

        loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(
                n > 0,
                "premature EOF while waiting for {:?}, got: {:?}",
                String::from_utf8_lossy(suffix),
                String::from_utf8_lossy(&out)
            );

            out.extend_from_slice(&buf[..n]);
            if out.ends_with(suffix) {
                return out;
            }
        }
    }

    fn family(registry: &Registry, name: &str) -> Option<MetricFamily> {
        registry.gather().into_iter().find(|x| x.name() == name)
    }

    fn single(registry: &Registry, name: &str) -> Metric {
        let f =
            family(registry, name).unwrap_or_else(|| panic!("metric family '{name}' not found"));
        assert_eq!(
            f.get_metric().len(),
            1,
            "family '{name}' must have a single series"
        );
        f.get_metric()[0].clone()
    }

    fn label(m: &Metric, name: &str) -> String {
        m.get_label()
            .iter()
            .find(|x| x.name() == name)
            .unwrap_or_else(|| panic!("no label '{name}'"))
            .value()
            .to_string()
    }

    fn counter(registry: &Registry, name: &str) -> f64 {
        single(registry, name).get_counter().value()
    }

    fn gauge(registry: &Registry, name: &str) -> f64 {
        single(registry, name).get_gauge().value()
    }

    fn is_empty(registry: &Registry, name: &str) -> bool {
        family(registry, name).is_none_or(|x| x.get_metric().is_empty())
    }

    #[test]
    fn test_conn_info_default() {
        let ci = ConnInfo::default();

        assert_eq!(ci.req_count(), 0);
        assert!(!ci.close.is_cancelled());
        assert_eq!(ci.traffic.sent(), 0);
        assert_eq!(ci.traffic.rcvd(), 0);
        // Ids are UUIDv7 and must be unique per connection
        assert_eq!(ci.id.get_version_num(), 7);
        assert_ne!(ConnInfo::default().id, ci.id);
        assert!(ci.accepted_at.elapsed() < Duration::from_secs(5));
        assert_eq!(ci.local_addr.family(), "v4");
        assert_eq!(ci.remote_addr.family(), "v4");
    }

    #[test]
    fn test_conn_info_req_count_and_close() {
        let ci = ConnInfo::default();
        assert_eq!(ci.req_count(), 0);

        ci.req_count.fetch_add(41, Ordering::SeqCst);
        ci.req_count.fetch_add(1, Ordering::SeqCst);
        assert_eq!(ci.req_count(), 42);

        assert!(!ci.close.is_cancelled());
        ci.close();
        assert!(ci.close.is_cancelled());
        // Idempotent
        ci.close();
        assert!(ci.close.is_cancelled());
    }

    #[test]
    fn test_conn_display() {
        let conn = make_conn(test_opts(), &Registry::new(), Router::new(), None);
        // `Addr`'s Display renders only the IP part
        assert_eq!(conn.to_string(), "[127.0.0.1] <- [127.0.0.2]");
    }

    #[tokio::test]
    async fn test_conn_handle_serves_request_and_records_metrics() {
        let registry = Registry::new();
        let router = Router::new().route("/foo", get(|| async { "hello" }));
        let conn = make_conn(test_opts(), &registry, router, None);

        let (mut client, server) = tcp_pair().await;
        let req = http_get("/foo", true);
        let req_len = req.len();

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&req).await.unwrap();
                let mut resp = vec![];
                client.read_to_end(&mut resp).await.unwrap();
                resp
            })
        })
        .await
        .expect("connection handling timed out");

        res.unwrap();

        let resp_len = resp.len();
        let resp = String::from_utf8_lossy(&resp).to_string();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.ends_with("hello"), "{resp}");

        // Non-TLS connection => "no" for both TLS labels, nothing forced/recycled
        let m = single(&registry, "conn_total");
        let mut labels = m
            .get_label()
            .iter()
            .map(|x| (x.name().to_string(), x.value().to_string()))
            .collect::<Vec<_>>();
        labels.sort();
        assert_eq!(
            labels,
            vec![
                ("addr".to_string(), "127.0.0.1".to_string()),
                ("family".to_string(), "v4".to_string()),
                ("forced_close".to_string(), "no".to_string()),
                ("recycled".to_string(), "no".to_string()),
                ("tls_cipher".to_string(), "no".to_string()),
                ("tls_version".to_string(), "no".to_string()),
            ]
        );

        assert_eq!(m.get_counter().value(), 1.0);
        // NOTE: `ConnInfo::req_count` is only bumped when `max_requests_per_conn`
        // is set, so with it unset the per-connection request metrics stay at zero.
        // See `test_conn_handle_request_count_needs_max_requests_per_conn`.
        assert_eq!(counter(&registry, "conn_requests_total"), 0.0);
        // Byte counters must match exactly what crossed the socket
        assert_eq!(counter(&registry, "conn_bytes_rcvd_total"), req_len as f64);
        assert_eq!(counter(&registry, "conn_bytes_sent_total"), resp_len as f64);
        // Both gauges must be back to zero
        assert_eq!(gauge(&registry, "conn_open"), 0.0);
        assert_eq!(gauge(&registry, "conn_requests_inflight"), 0.0);

        let h = single(&registry, "conn_requests_per_conn")
            .get_histogram()
            .clone();
        assert_eq!(h.sample_count(), 1);
        assert_eq!(h.sample_sum(), 0.0);

        let h = single(&registry, "conn_duration_sec")
            .get_histogram()
            .clone();
        assert_eq!(h.sample_count(), 1);
        assert!(
            h.sample_sum() > 0.0 && h.sample_sum() < 10.0,
            "{:?}",
            h.sample_sum()
        );

        // No TLS => no handshake observation
        assert!(is_empty(&registry, "conn_tls_handshake_duration_sec"));
    }

    #[tokio::test]
    async fn test_conn_handle_keepalive_serves_multiple_requests() {
        let registry = Registry::new();
        let router = Router::new().route("/foo", get(|| async { "hello" }));
        // High enough not to trigger recycling, but enough to make the counter work
        let opts = ServerOptions {
            max_requests_per_conn: Some(100),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);

        let (mut client, server) = tcp_pair().await;

        let (res, ()) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                for _ in 0..3 {
                    client.write_all(&http_get("/foo", false)).await.unwrap();
                    read_until(&mut client, b"hello").await;
                }
                // Ask for the connection to be closed
                client.write_all(&http_get("/foo", true)).await.unwrap();
                let mut rest = vec![];
                client.read_to_end(&mut rest).await.unwrap();
                assert!(rest.ends_with(b"hello"));
            })
        })
        .await
        .expect("connection handling timed out");

        res.unwrap();

        assert_eq!(counter(&registry, "conn_total"), 1.0);
        assert_eq!(counter(&registry, "conn_requests_total"), 4.0);
        let h = single(&registry, "conn_requests_per_conn")
            .get_histogram()
            .clone();
        assert_eq!(h.sample_count(), 1);
        assert_eq!(h.sample_sum(), 4.0);
        // Not recycled - we asked to close
        assert_eq!(label(&single(&registry, "conn_total"), "recycled"), "no");
    }

    /// `ConnInfo::req_count` - and therefore the `conn_requests_total` /
    /// `conn_requests_per_conn` metrics - is only maintained when
    /// `max_requests_per_conn` is configured.
    #[tokio::test]
    async fn test_conn_handle_request_count_needs_max_requests_per_conn() {
        async fn serve_one(max: Option<u64>, registry: &Registry) -> f64 {
            let router = Router::new().route("/foo", get(|| async { "hello" }));
            let opts = ServerOptions {
                max_requests_per_conn: max,
                ..test_opts()
            };
            let conn = make_conn(opts, registry, router, None);

            let (mut client, server) = tcp_pair().await;
            let (res, ()) = timeout(Duration::from_secs(10), async {
                tokio::join!(conn.handle(Box::new(server)), async move {
                    client.write_all(&http_get("/foo", true)).await.unwrap();
                    let mut buf = vec![];
                    client.read_to_end(&mut buf).await.unwrap();
                    assert!(buf.ends_with(b"hello"));
                })
            })
            .await
            .expect("connection handling timed out");
            res.unwrap();

            counter(registry, "conn_requests_total")
        }

        let with_max = Registry::new();
        assert_eq!(serve_one(Some(100), &with_max).await, 1.0);

        let without_max = Registry::new();
        assert_eq!(serve_one(None, &without_max).await, 0.0);
    }

    #[tokio::test]
    async fn test_conn_handle_recycles_after_max_requests_per_conn() {
        let registry = Registry::new();
        let router = Router::new().route("/foo", get(|| async { "hello" }));
        let opts = ServerOptions {
            max_requests_per_conn: Some(2),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);
        let graceful = conn.token_graceful.clone();

        let (mut client, server) = tcp_pair().await;

        let (res, rest) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                // Keepalive requests - the server must recycle after exactly two of them
                client.write_all(&http_get("/foo", false)).await.unwrap();
                read_until(&mut client, b"hello").await;
                client.write_all(&http_get("/foo", false)).await.unwrap();
                read_until(&mut client, b"hello").await;

                let mut rest = vec![];
                client.read_to_end(&mut rest).await.unwrap();
                rest
            })
        })
        .await
        .expect("connection was not recycled in time");

        res.unwrap();
        assert!(
            rest.is_empty(),
            "unexpected trailing data: {:?}",
            String::from_utf8_lossy(&rest)
        );
        assert!(graceful.is_cancelled());
        assert!(!conn.token_forceful.is_cancelled());

        let m = single(&registry, "conn_total");
        assert_eq!(label(&m, "recycled"), "yes");
        assert_eq!(label(&m, "forced_close"), "no");
        assert_eq!(counter(&registry, "conn_requests_total"), 2.0);
        assert_eq!(
            single(&registry, "conn_requests_per_conn")
                .get_histogram()
                .sample_sum(),
            2.0
        );
    }

    #[tokio::test]
    async fn test_conn_handle_forceful_close() {
        let registry = Registry::new();
        let conn = make_conn(test_opts(), &registry, Router::new(), None);
        conn.token_forceful.cancel();

        let (_client, server) = tcp_pair().await;

        let res = timeout(Duration::from_secs(5), conn.handle(Box::new(server)))
            .await
            .expect("forceful close did not happen");
        res.unwrap();

        let m = single(&registry, "conn_total");
        assert_eq!(m.get_counter().value(), 1.0);
        assert_eq!(label(&m, "forced_close"), "yes");
        assert_eq!(label(&m, "recycled"), "no");

        assert_eq!(counter(&registry, "conn_requests_total"), 0.0);
        assert_eq!(counter(&registry, "conn_bytes_rcvd_total"), 0.0);
        assert_eq!(counter(&registry, "conn_bytes_sent_total"), 0.0);
        assert_eq!(gauge(&registry, "conn_open"), 0.0);

        let h = single(&registry, "conn_requests_per_conn")
            .get_histogram()
            .clone();
        assert_eq!(h.sample_count(), 1);
        assert_eq!(h.sample_sum(), 0.0);
    }

    #[tokio::test]
    async fn test_conn_handle_idle_timeout_closes_idle_connection() {
        let registry = Registry::new();
        let opts = ServerOptions {
            idle_timeout: Some(Duration::from_millis(100)),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, Router::new(), None);

        // The client never sends anything, so only the idle timer can close this
        let (mut client, server) = tcp_pair().await;

        let (res, leftover) = timeout(Duration::from_secs(5), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                let mut buf = vec![];
                client.read_to_end(&mut buf).await.unwrap();
                buf
            })
        })
        .await
        .expect("idle timeout did not fire");

        res.unwrap();
        assert!(leftover.is_empty());

        let m = single(&registry, "conn_total");
        assert_eq!(label(&m, "forced_close"), "no");
        assert_eq!(label(&m, "recycled"), "no");
        assert_eq!(counter(&registry, "conn_requests_total"), 0.0);
    }

    /// While a request is in flight the idle timer must be disabled, otherwise
    /// a slow request would trigger a graceful shutdown of a perfectly busy
    /// connection. Once it finishes, the timer has to be re-armed.
    #[tokio::test]
    async fn test_conn_handle_idle_timer_is_disabled_while_request_runs() {
        let registry = Registry::new();
        let router = Router::new().route(
            "/slow",
            get(|| async {
                sleep(Duration::from_millis(600)).await;
                "hello"
            }),
        );
        // Much shorter than the request itself
        let opts = ServerOptions {
            idle_timeout: Some(Duration::from_millis(300)),
            max_requests_per_conn: Some(100),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);

        let (mut client, server) = tcp_pair().await;

        let (res, (first, rest)) = timeout(Duration::from_secs(15), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                // Two back-to-back keepalive requests, each of them much longer
                // than the idle timeout
                client.write_all(&http_get("/slow", false)).await.unwrap();
                let first = read_until(&mut client, b"hello").await;
                client.write_all(&http_get("/slow", false)).await.unwrap();
                read_until(&mut client, b"hello").await;

                // ...and only now may the idle timer close the connection
                let mut rest = vec![];
                client.read_to_end(&mut rest).await.unwrap();
                (String::from_utf8_lossy(&first).to_string(), rest)
            })
        })
        .await
        .expect("idle timeout did not fire after the requests finished");

        res.unwrap();
        // The first response must be a plain keepalive one: a `connection: close`
        // in it would mean the idle timer had already started the shutdown
        assert!(
            !first.to_ascii_lowercase().contains("connection: close"),
            "{first}"
        );
        assert!(rest.is_empty(), "{:?}", String::from_utf8_lossy(&rest));
        assert_eq!(counter(&registry, "conn_requests_total"), 2.0);
        assert_eq!(gauge(&registry, "conn_requests_inflight"), 0.0);
        assert_eq!(
            label(&single(&registry, "conn_total"), "forced_close"),
            "no"
        );
    }

    #[tokio::test]
    async fn test_conn_handle_malformed_request_returns_error_but_records_metrics() {
        let registry = Registry::new();
        let conn = make_conn(test_opts(), &registry, Router::new(), None);

        let (mut client, server) = tcp_pair().await;

        let (res, _) = timeout(Duration::from_secs(5), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(b"GET\r\n\r\n").await.unwrap();
                let mut buf = vec![];
                let _ = client.read_to_end(&mut buf).await;
                buf
            })
        })
        .await
        .expect("connection handling timed out");

        let err = res.expect_err("malformed request must fail the connection");
        assert!(
            err.to_string().contains("unable to serve connection"),
            "{err:#}"
        );

        // Metrics are recorded even when serving failed
        assert_eq!(counter(&registry, "conn_total"), 1.0);
        assert_eq!(counter(&registry, "conn_requests_total"), 0.0);
        assert_eq!(counter(&registry, "conn_bytes_rcvd_total"), 7.0);
        assert_eq!(gauge(&registry, "conn_open"), 0.0);
    }

    /// Router that echoes back the addresses recorded in `ConnInfo`
    fn conn_info_router() -> Router {
        Router::new().route(
            "/addr",
            get(|Extension(ci): Extension<Arc<ConnInfo>>| async move {
                match (&ci.remote_addr, &ci.local_addr) {
                    (Addr::Tcp(r), Addr::Tcp(l)) => format!("{r}|{l}"),
                    _ => "unexpected".to_string(),
                }
            }),
        )
    }

    #[tokio::test]
    async fn test_conn_handle_injects_conn_info_with_socket_addresses() {
        let registry = Registry::new();
        let conn = make_conn(test_opts(), &registry, conn_info_router(), None);

        let (mut client, server) = tcp_pair().await;

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&http_get("/addr", true)).await.unwrap();
                let mut buf = vec![];
                client.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).to_string()
            })
        })
        .await
        .expect("connection handling timed out");

        res.unwrap();
        assert!(resp.ends_with("127.0.0.2:1234|127.0.0.1:443"), "{resp}");
    }

    #[tokio::test]
    async fn test_conn_handle_proxy_protocol_overrides_addresses() {
        let registry = Registry::new();
        let opts = ServerOptions {
            proxy_protocol_mode: ProxyProtocolMode::Enabled,
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, conn_info_router(), None);

        let mut payload = v2::Builder::with_addresses(
            v2::Version::Two | v2::Command::Proxy,
            v2::Protocol::Stream,
            v2::IPv4::new([1, 1, 1, 1], [2, 2, 2, 2], 31337, 443),
        )
        .build()
        .unwrap();
        payload.extend_from_slice(&http_get("/addr", true));
        let payload_len = payload.len();

        let (mut client, server) = tcp_pair().await;

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&payload).await.unwrap();
                let mut buf = vec![];
                client.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).to_string()
            })
        })
        .await
        .expect("connection handling timed out");

        res.unwrap();
        // src -> remote, dst -> local
        assert!(resp.ends_with("1.1.1.1:31337|2.2.2.2:443"), "{resp}");
        // The Proxy Protocol header itself is counted as received traffic
        assert_eq!(
            counter(&registry, "conn_bytes_rcvd_total"),
            payload_len as f64
        );
    }

    #[tokio::test]
    async fn test_conn_handle_proxy_protocol_enabled_without_header_falls_back() {
        let registry = Registry::new();
        let opts = ServerOptions {
            proxy_protocol_mode: ProxyProtocolMode::Enabled,
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, conn_info_router(), None);

        let (mut client, server) = tcp_pair().await;

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&http_get("/addr", true)).await.unwrap();
                let mut buf = vec![];
                client.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).to_string()
            })
        })
        .await
        .expect("connection handling timed out");

        res.unwrap();
        // No header -> the socket addresses are used
        assert!(resp.ends_with("127.0.0.2:1234|127.0.0.1:443"), "{resp}");
    }

    #[tokio::test]
    async fn test_conn_handle_proxy_protocol_forced_without_header_fails() {
        let registry = Registry::new();
        let opts = ServerOptions {
            proxy_protocol_mode: ProxyProtocolMode::Forced,
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, conn_info_router(), None);

        let (mut client, server) = tcp_pair().await;

        let (res, _) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&http_get("/addr", true)).await.unwrap();
                let mut buf = vec![];
                let _ = client.read_to_end(&mut buf).await;
                buf
            })
        })
        .await
        .expect("connection handling timed out");

        assert!(
            matches!(res, Err(Error::NoProxyProtocolDetected)),
            "{res:?}"
        );

        // We bail out before any connection metrics are recorded
        assert!(is_empty(&registry, "conn_total"));
        assert!(is_empty(&registry, "conn_open"));
        assert!(is_empty(&registry, "conn_requests_total"));
    }

    #[tokio::test]
    async fn test_conn_handle_tls_records_tls_info_and_metrics() {
        let registry = Registry::new();
        let router = Router::new().route(
            "/tls",
            get(|Extension(ti): Extension<Arc<TlsInfo>>| async move {
                format!("{:?}|{:?}", ti.sni, ti.alpn)
            }),
        );
        let opts = ServerOptions {
            max_requests_per_conn: Some(100),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, Some(server_tls_config()));

        let (client, server) = tcp_pair().await;

        let (res, resp) = timeout(Duration::from_secs(15), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                let connector = TlsConnector::from(client_tls_config(&[ALPN_H1]));
                let mut tls = connector
                    .connect(ServerName::try_from("foo.bar").unwrap(), client)
                    .await
                    .unwrap();

                tls.write_all(&http_get("/tls", true)).await.unwrap();
                let mut buf = vec![];
                tls.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).to_string()
            })
        })
        .await
        .expect("connection handling timed out");

        res.unwrap();
        // The `Arc<TlsInfo>` extension must be visible to the handler
        assert!(
            resp.ends_with(r#"Some("foo.bar")|Some("http/1.1")"#),
            "{resp}"
        );

        let m = single(&registry, "conn_total");
        assert_eq!(label(&m, "tls_version"), "TLSv1_3");
        let cipher = label(&m, "tls_cipher");
        assert!(cipher.starts_with("TLS13_"), "{cipher}");
        assert_eq!(counter(&registry, "conn_requests_total"), 1.0);

        // The handshake duration is recorded with the 4-label set only
        let m = single(&registry, "conn_tls_handshake_duration_sec");
        assert_eq!(m.get_label().len(), 4);
        assert_eq!(label(&m, "tls_version"), "TLSv1_3");
        assert_eq!(m.get_histogram().sample_count(), 1);
        assert!(m.get_histogram().sample_sum() > 0.0);
    }

    #[tokio::test]
    async fn test_conn_handle_acme_alpn_closes_connection_without_metrics() {
        let registry = Registry::new();
        let conn = make_conn(
            test_opts(),
            &registry,
            Router::new(),
            Some(server_tls_config()),
        );

        let (client, server) = tcp_pair().await;

        let (res, (alpn, leftover)) = timeout(Duration::from_secs(15), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                let connector = TlsConnector::from(client_tls_config(&[ALPN_ACME]));
                let mut tls = connector
                    .connect(ServerName::try_from("foo.bar").unwrap(), client)
                    .await
                    .unwrap();

                let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                let mut buf = vec![];
                tls.read_to_end(&mut buf).await.unwrap();
                (alpn, buf)
            })
        })
        .await
        .expect("ACME connection was not closed");

        res.unwrap();
        assert_eq!(alpn, Some(ALPN_ACME.to_vec()));
        // The handshake alone is the challenge - nothing is served
        assert!(leftover.is_empty());

        // We return before any connection metrics are recorded
        assert!(is_empty(&registry, "conn_total"));
        assert!(is_empty(&registry, "conn_open"));
        assert!(is_empty(&registry, "conn_tls_handshake_duration_sec"));
    }

    /// Router with a handler that never finishes on its own
    fn stuck_router() -> Router {
        Router::new().route(
            "/slow",
            get(|| async {
                sleep(Duration::from_secs(30)).await;
                "hello"
            }),
        )
    }

    /// A graceful shutdown requested while a request is still running must not
    /// wait for it forever - the grace period caps it.
    #[tokio::test]
    async fn test_conn_handle_graceful_shutdown_is_capped_by_grace_period() {
        let registry = Registry::new();
        let opts = ServerOptions {
            grace_period: Duration::from_millis(200),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, stuck_router(), None);
        let graceful = conn.token_graceful.clone();

        let (mut client, server) = tcp_pair().await;
        let start = Instant::now();

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&http_get("/slow", false)).await.unwrap();
                // Let the request actually start before asking for the shutdown
                sleep(Duration::from_millis(200)).await;
                graceful.cancel();

                let mut buf = vec![];
                let _ = client.read_to_end(&mut buf).await;
                buf
            })
        })
        .await
        .expect("graceful shutdown was not capped by the grace period");

        res.unwrap();
        // Nowhere near the handler's 30s sleep
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        // The slow response never made it out
        assert!(resp.is_empty(), "{:?}", String::from_utf8_lossy(&resp));

        let m = single(&registry, "conn_total");
        assert_eq!(label(&m, "recycled"), "yes");
        assert_eq!(label(&m, "forced_close"), "no");
        // The inflight gauge must not leak when the request future is dropped
        assert_eq!(gauge(&registry, "conn_requests_inflight"), 0.0);
        assert_eq!(gauge(&registry, "conn_open"), 0.0);
    }

    /// The forceful token wins over the grace period: it must cut an in-flight
    /// request immediately instead of waiting for it.
    #[tokio::test]
    async fn test_conn_handle_forceful_close_interrupts_inflight_request() {
        let registry = Registry::new();
        let opts = ServerOptions {
            // Long enough that only the forceful path can end this connection
            grace_period: Duration::from_secs(30),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, stuck_router(), None);
        let forceful = conn.token_forceful.clone();

        let (mut client, server) = tcp_pair().await;
        let start = Instant::now();

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&http_get("/slow", false)).await.unwrap();
                sleep(Duration::from_millis(200)).await;
                forceful.cancel();

                let mut buf = vec![];
                let _ = client.read_to_end(&mut buf).await;
                buf
            })
        })
        .await
        .expect("forceful close did not interrupt the request");

        res.unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert!(resp.is_empty(), "{:?}", String::from_utf8_lossy(&resp));

        let m = single(&registry, "conn_total");
        assert_eq!(label(&m, "forced_close"), "yes");
        assert_eq!(label(&m, "recycled"), "no");
        assert_eq!(gauge(&registry, "conn_requests_inflight"), 0.0);
        assert_eq!(gauge(&registry, "conn_open"), 0.0);
    }

    /// `conn_open` / `conn_requests_inflight` are gauges - they must be at 1
    /// *while* the request runs and back to 0 afterwards.
    #[tokio::test]
    async fn test_conn_handle_gauges_are_live_during_request() {
        let registry = Registry::new();
        let reg = registry.clone();
        let router = Router::new().route(
            "/gauges",
            get(move || {
                let reg = reg.clone();
                async move {
                    format!(
                        "{}|{}",
                        gauge(&reg, "conn_open"),
                        gauge(&reg, "conn_requests_inflight")
                    )
                }
            }),
        );
        let conn = make_conn(test_opts(), &registry, router, None);

        let (mut client, server) = tcp_pair().await;

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&http_get("/gauges", true)).await.unwrap();
                let mut buf = vec![];
                client.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).to_string()
            })
        })
        .await
        .expect("connection handling timed out");

        res.unwrap();
        assert!(resp.ends_with("1|1"), "{resp}");

        assert_eq!(gauge(&registry, "conn_open"), 0.0);
        assert_eq!(gauge(&registry, "conn_requests_inflight"), 0.0);
    }

    /// The `Arc<TlsInfo>` extension must be absent on a plaintext connection
    #[tokio::test]
    async fn test_conn_handle_plaintext_has_no_tls_info_extension() {
        let registry = Registry::new();
        let router = Router::new().route(
            "/tls",
            get(|ti: Option<Extension<Arc<TlsInfo>>>| async move {
                if ti.is_some() { "tls" } else { "plain" }
            }),
        );
        let conn = make_conn(test_opts(), &registry, router, None);

        let (mut client, server) = tcp_pair().await;

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&http_get("/tls", true)).await.unwrap();
                let mut buf = vec![];
                client.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).to_string()
            })
        })
        .await
        .expect("connection handling timed out");

        res.unwrap();
        assert!(resp.ends_with("plain"), "{resp}");
        assert_eq!(label(&single(&registry, "conn_total"), "tls_version"), "no");
        assert_eq!(label(&single(&registry, "conn_total"), "tls_cipher"), "no");
    }

    /// HTTP/2 over cleartext (prior knowledge) - the auto-builder must detect the
    /// H2 preface and serve it. With `max_requests_per_conn` of 1 the server also
    /// has to send a GOAWAY right after the first request, which is what lets the
    /// client's connection future finish.
    #[tokio::test]
    async fn test_conn_handle_h2c_serves_request_and_goes_away_after_limit() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Empty};

        let registry = Registry::new();
        let router = Router::new().route("/foo", get(|| async { "hello" }));
        let opts = ServerOptions {
            max_requests_per_conn: Some(1),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);

        let (client, server) = tcp_pair().await;

        let (res, body) = timeout(Duration::from_secs(15), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                let (mut sender, h2) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
                    TokioExecutor::new(),
                    TokioIo::new(client),
                )
                .await
                .unwrap();
                let driver = tokio::spawn(h2);

                let req = http::Request::builder()
                    .uri("http://foo.bar/foo")
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                let resp = sender.send_request(req).await.unwrap();
                assert_eq!(resp.status(), 200);
                assert_eq!(resp.version(), http::Version::HTTP_2);
                let body = resp.into_body().collect().await.unwrap().to_bytes();

                // The GOAWAY makes the client's connection future resolve
                drop(sender);
                let _ = driver.await;
                body
            })
        })
        .await
        .expect("h2c connection did not finish");

        res.unwrap();
        assert_eq!(&body[..], b"hello");

        let m = single(&registry, "conn_total");
        assert_eq!(label(&m, "recycled"), "yes");
        assert_eq!(label(&m, "forced_close"), "no");
        // No TLS was used even though this is H2
        assert_eq!(label(&m, "tls_version"), "no");
        assert_eq!(counter(&registry, "conn_requests_total"), 1.0);
        assert!(counter(&registry, "conn_bytes_rcvd_total") > 0.0);
    }

    /// HTTP/2 streams that are reset before the response is produced or before its body
    /// is finished must not disable the idle timer, even if the client keeps the
    /// connection alive with PINGs.
    #[tokio::test]
    async fn test_conn_handle_h2c_idle_timer_survives_cancelled_requests() {
        use bytes::Bytes;
        use futures::StreamExt;
        use http_body_util::{BodyExt, Empty};

        let registry = Registry::new();
        let router = Router::new()
            .route("/hang", get(std::future::pending::<&'static str>))
            .route(
                "/stream",
                get(|| async {
                    Body::from_stream(
                        futures::stream::once(async { Ok::<_, std::io::Error>("x") })
                            .chain(futures::stream::pending()),
                    )
                }),
            );
        let opts = ServerOptions {
            idle_timeout: Some(Duration::from_millis(500)),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);

        let (client, server) = tcp_pair().await;

        let (res, ()) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                let (mut sender, h2) =
                    hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                        .timer(TokioTimer::new())
                        .keep_alive_interval(Duration::from_millis(50))
                        .keep_alive_while_idle(true)
                        .handshake::<_, Empty<Bytes>>(TokioIo::new(client))
                        .await
                        .unwrap();
                let driver = tokio::spawn(h2);

                let req = |path: &str| {
                    http::Request::builder()
                        .uri(format!("http://foo.bar{path}"))
                        .body(Empty::<Bytes>::new())
                        .unwrap()
                };

                // Reset the stream while the handler is still running
                let fut = sender.send_request(req("/hang"));
                assert!(timeout(Duration::from_millis(200), fut).await.is_err());

                // Reset the stream while the response body is being streamed
                let resp = sender.send_request(req("/stream")).await.unwrap();
                let mut body = resp.into_body();
                body.frame().await.unwrap().unwrap();
                drop(body);

                // Only the idle timer can close the connection now
                let _ = driver.await;
                drop(sender);
            })
        })
        .await
        .expect("idle timeout did not fire after the cancelled requests");

        res.unwrap();
        assert_eq!(conn.requests.load(Ordering::SeqCst), 0);
        assert_eq!(gauge(&registry, "conn_requests_inflight"), 0.0);
        let m = single(&registry, "conn_total");
        assert_eq!(label(&m, "forced_close"), "no");
        assert_eq!(label(&m, "recycled"), "no");
    }

    /// A successful HTTP/2 CONNECT turns the stream into a tunnel after hyper drops the
    /// response body. The idle timer must not close the connection while the tunnel is open,
    /// but must do it once the tunnel is closed, even if the client keeps sending PINGs.
    #[tokio::test]
    async fn test_conn_handle_h2c_idle_timer_follows_connect_tunnel() {
        use bytes::Bytes;
        use http_body_util::Empty;

        let registry = Registry::new();
        let router = Router::new()
            .route("/foo", get(|| async { "hello" }))
            .fallback(|mut req: Request| async move {
                let on_upgrade = hyper::upgrade::on(&mut req);
                tokio::spawn(async move {
                    // Echo the data back through the tunnel, then wait for the client to close it
                    let mut io = TokioIo::new(on_upgrade.await.unwrap());
                    let mut buf = [0u8; 5];
                    io.read_exact(&mut buf).await.unwrap();
                    io.write_all(&buf).await.unwrap();
                    assert_eq!(io.read(&mut buf).await.unwrap(), 0);
                });
                StatusCode::OK
            });
        let opts = ServerOptions {
            idle_timeout: Some(Duration::from_millis(200)),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);

        let (client, server) = tcp_pair().await;

        let (res, ()) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                let (mut sender, h2) =
                    hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                        .timer(TokioTimer::new())
                        .keep_alive_interval(Duration::from_millis(50))
                        .keep_alive_while_idle(true)
                        .handshake::<_, Empty<Bytes>>(TokioIo::new(client))
                        .await
                        .unwrap();
                let driver = tokio::spawn(h2);

                let req = http::Request::builder()
                    .method(http::Method::CONNECT)
                    .uri("foo.bar:443")
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                let resp = sender.send_request(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let mut tunnel = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());

                // Stay well past the idle timeout with the tunnel open
                sleep(Duration::from_millis(800)).await;

                tunnel.write_all(b"hello").await.unwrap();
                let mut buf = [0u8; 5];
                tunnel.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hello");

                // The connection must still accept new requests, i.e. no GOAWAY was sent
                let req = http::Request::builder()
                    .uri("http://foo.bar/foo")
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                let resp = sender.send_request(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);

                // Close the tunnel, now only the idle timer can close the connection
                drop(tunnel);
                let _ = driver.await;
                drop(sender);
            })
        })
        .await
        .expect("idle timeout did not fire after the tunnel was closed");

        res.unwrap();
        assert_eq!(conn.requests.load(Ordering::SeqCst), 0);
        assert_eq!(gauge(&registry, "conn_requests_inflight"), 0.0);
        let m = single(&registry, "conn_total");
        assert_eq!(label(&m, "forced_close"), "no");
        assert_eq!(label(&m, "recycled"), "no");
    }

    /// Runs `streams` requests for a `size`-byte response with a client that gives each stream
    /// `window` bytes of flow-control credit, never reads the bodies and only sends PINGs.
    /// If `retain` is set, the handler keeps the request body alive in a spawned task.
    /// The connection must be closed by the write timeout and all responses dropped.
    async fn assert_stalled_responses_are_released(
        size: usize,
        window: u32,
        streams: u32,
        retain: bool,
        opts: ServerOptions,
    ) {
        use bytes::Bytes;
        use futures::StreamExt;
        use http_body_util::Empty;

        let dropped = Arc::new(AtomicU32::new(0));
        let dropped2 = dropped.clone();
        let registry = Registry::new();
        let router = Router::new().route(
            "/big",
            get(move |req: Request| {
                let g = guard(dropped2.clone(), |x| {
                    x.fetch_add(1, Ordering::SeqCst);
                });
                if retain {
                    let body = req.into_body();
                    tokio::spawn(async move {
                        let _body = body;
                        std::future::pending::<()>().await;
                    });
                }
                async move {
                    Body::from_stream(
                        futures::stream::iter([Ok::<_, std::io::Error>(Bytes::from(vec![
                            0u8;
                            size
                        ]))])
                        .map(move |x| {
                            let _ = &g;
                            x
                        }),
                    )
                }
            }),
        );
        let opts = ServerOptions {
            http2_max_streams: streams,
            ..opts
        };
        let conn = make_conn(opts, &registry, router, None);

        let (client, server) = tcp_pair().await;

        let (res, resps) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                let (sender, h2) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .initial_stream_window_size(window)
                    .keep_alive_interval(Duration::from_millis(50))
                    .keep_alive_while_idle(true)
                    .handshake::<_, Empty<Bytes>>(TokioIo::new(client))
                    .await
                    .unwrap();
                let driver = tokio::spawn(h2);

                let resps = futures::future::join_all((0..streams).map(|_| {
                    let mut sender = sender.clone();
                    async move {
                        let req = http::Request::builder()
                            .uri("http://foo.bar/big")
                            .body(Empty::<Bytes>::new())
                            .unwrap();
                        sender.send_request(req).await.unwrap()
                    }
                }))
                .await;

                // Only the stall supervision can close the connection
                let _ = driver.await;
                drop(sender);
                resps
            })
        })
        .await
        .expect("stalled responses did not close the connection");

        res.unwrap();
        for resp in resps {
            assert_eq!(resp.status(), StatusCode::OK);
        }
        assert_eq!(gauge(&registry, "conn_requests_inflight"), 0.0);

        // Stream tasks end once they notice that the connection is gone
        timeout(Duration::from_secs(5), async {
            while dropped.load(Ordering::SeqCst) != streams {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("responses were not dropped");
    }

    /// A client that gives no flow-control credit and only sends PINGs must not pin the
    /// responses, even with all streams in use.
    #[tokio::test]
    async fn test_conn_handle_h2c_stalled_responses_are_released() {
        assert_stalled_responses_are_released(1 << 20, 0, 16, false, stall_opts()).await;
    }

    /// Same for a one-byte response
    #[tokio::test]
    async fn test_conn_handle_h2c_stalled_one_byte_response_is_released() {
        assert_stalled_responses_are_released(1, 0, 1, false, stall_opts()).await;
    }

    /// Same for a response that gets credit for all but its last byte
    #[tokio::test]
    async fn test_conn_handle_h2c_response_stalled_at_last_byte_is_released() {
        assert_stalled_responses_are_released(40000, 39999, 1, false, stall_opts()).await;
    }

    /// Same if something else keeps the request bodies alive, so dropping the stream
    /// tasks doesn't reset the streams
    #[tokio::test]
    async fn test_conn_handle_h2c_stalled_responses_with_retained_requests_are_released() {
        assert_stalled_responses_are_released(1 << 20, 0, 16, true, stall_opts()).await;
    }

    /// A response that stalls while the connection is being recycled must close it
    /// without waiting for the grace period
    #[tokio::test]
    async fn test_conn_handle_h2c_stall_during_graceful_shutdown_closes_connection() {
        let opts = ServerOptions {
            max_requests_per_conn: Some(1),
            grace_period: Duration::from_secs(60),
            ..stall_opts()
        };
        assert_stalled_responses_are_released(1 << 20, 0, 1, true, opts).await;
    }

    /// Router for the stall drain tests: `/big` returns 1MB and keeps the request body alive
    /// forever in a spawned task, `/wait` returns an empty response after 750ms
    fn stall_drain_router() -> Router {
        Router::new()
            .route(
                "/big",
                get(|req: Request| async move {
                    let body = req.into_body();
                    tokio::spawn(async move {
                        let _body = body;
                        std::future::pending::<()>().await;
                    });
                    vec![0u8; 1 << 20]
                }),
            )
            .route(
                "/wait",
                get(|| async {
                    sleep(Duration::from_millis(750)).await;
                    StatusCode::NO_CONTENT
                }),
            )
    }

    /// Sends the requests for `paths` concurrently over h2c with a client that gives no
    /// flow-control credit and sends PINGs, returns the response statuses (or `None` on error)
    async fn stall_drain_client(client: TcpStream, paths: &[&str]) -> Vec<Option<StatusCode>> {
        use bytes::Bytes;
        use http_body_util::Empty;

        let (sender, h2) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .initial_stream_window_size(0)
            .keep_alive_interval(Duration::from_millis(50))
            .keep_alive_while_idle(true)
            .handshake::<_, Empty<Bytes>>(TokioIo::new(client))
            .await
            .unwrap();
        let driver = tokio::spawn(h2);

        let resps = futures::future::join_all(paths.iter().map(|path| {
            let mut sender = sender.clone();
            async move {
                let req = http::Request::builder()
                    .uri(format!("http://foo.bar{path}"))
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                sender.send_request(req).await.ok()
            }
        }))
        .await;

        // Keep the responses and the sender until the server closes the connection,
        // dropping them would make the client end the streams
        let _ = driver.await;
        drop(sender);
        resps
            .iter()
            .map(|x| x.as_ref().map(|x| x.status()))
            .collect()
    }

    /// Several responses stalling at once must not cut short the grace period that the
    /// other requests get after the first stall
    #[tokio::test]
    async fn test_conn_handle_h2c_simultaneous_stalls_keep_grace_period() {
        let registry = Registry::new();
        let opts = ServerOptions {
            write_timeout: Some(Duration::from_millis(500)),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, stall_drain_router(), None);
        let (client, server) = tcp_pair().await;

        let (res, statuses) = timeout(Duration::from_secs(10), async {
            tokio::join!(
                conn.handle(Box::new(server)),
                stall_drain_client(client, &["/big", "/big", "/wait"])
            )
        })
        .await
        .expect("connection was not closed");

        res.unwrap();
        assert_eq!(statuses[2], Some(StatusCode::NO_CONTENT));
    }

    /// Cancelling the connection or shutting the server down must cut short the time
    /// that the other requests get after a stall
    #[tokio::test]
    async fn test_conn_handle_h2c_stall_drain_honors_cancellation() {
        for forceful in [true, false] {
            let registry = Registry::new();
            let opts = ServerOptions {
                write_timeout: Some(Duration::from_secs(1)),
                grace_period: Duration::from_millis(100),
                ..test_opts()
            };
            let conn = make_conn(opts, &registry, stall_drain_router(), None);
            let (client, server) = tcp_pair().await;

            let start = Instant::now();
            let (res, _, ()) = timeout(Duration::from_secs(10), async {
                tokio::join!(
                    conn.handle(Box::new(server)),
                    stall_drain_client(client, &["/big"]),
                    async {
                        // After the stall, while the retained request keeps the connection open
                        sleep(Duration::from_millis(1300)).await;
                        if forceful {
                            conn.token_forceful.cancel();
                        } else {
                            conn.token_graceful.cancel();
                        }
                    }
                )
            })
            .await
            .expect("connection was not closed");

            res.unwrap();
            // Without the cancellation it would take 2s: the stall and one more write timeout
            assert!(
                start.elapsed() < Duration::from_millis(1800),
                "forceful: {forceful}"
            );
        }
    }

    fn stall_opts() -> ServerOptions {
        ServerOptions {
            write_timeout: Some(Duration::from_millis(300)),
            ..test_opts()
        }
    }

    /// A download that makes progress must not be reset, even if it takes longer than the
    /// write timeout in total.
    #[tokio::test]
    async fn test_conn_handle_h2c_slow_download_is_not_reset() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Empty};

        let data: Vec<u8> = (0..(512 * 1024)).map(|x| x as u8).collect();
        let data2 = data.clone();
        let registry = Registry::new();
        let router = Router::new().route("/big", get(move || async move { data2 }));
        let opts = ServerOptions {
            write_timeout: Some(Duration::from_millis(300)),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);

        let (client, server) = tcp_pair().await;

        let (res, body) = timeout(Duration::from_secs(30), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                let (mut sender, h2) =
                    hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                        .initial_stream_window_size(65535)
                        .handshake::<_, Empty<Bytes>>(TokioIo::new(client))
                        .await
                        .unwrap();
                let driver = tokio::spawn(h2);

                let req = http::Request::builder()
                    .uri("http://foo.bar/big")
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                let mut body = sender.send_request(req).await.unwrap().into_body();

                let start = Instant::now();
                let mut buf = vec![];
                while let Some(v) = body.frame().await {
                    buf.extend_from_slice(&v.unwrap().into_data().unwrap());
                    sleep(Duration::from_millis(20)).await;
                }
                assert!(start.elapsed() > Duration::from_millis(300));

                drop(sender);
                let _ = driver.await;
                buf
            })
        })
        .await
        .expect("download did not finish");

        res.unwrap();
        assert_eq!(body, data);
    }

    /// Empty data, trailers and errors are forwarded unchanged and clear the stall tracker
    #[tokio::test]
    async fn test_response_body_forwards_other_frames() {
        use http_body_util::StreamBody;

        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-foo", http::HeaderValue::from_static("bar"));

        let stall = SendStall::default();
        SEND_STALL
            .scope(stall.clone(), async {
                let frames = vec![
                    Ok(Frame::data(Bytes::new())),
                    Ok(Frame::data(Bytes::from_static(b"abc"))),
                    Ok(Frame::trailers(trailers.clone())),
                    Err(std::io::Error::other("boom")),
                ];
                let mut body = ResponseBody::new(StreamBody::new(futures::stream::iter(frames)));

                let v = body.frame().await.unwrap().unwrap();
                assert!(v.into_data().unwrap().is_empty());
                assert!(stall.get().is_none());

                for chunk in [&b"ab"[..], b"c"] {
                    let v = body.frame().await.unwrap().unwrap();
                    assert_eq!(v.into_data().unwrap(), chunk);
                    assert!(stall.get().is_some());
                    assert!(!body.is_end_stream());
                }

                let v = body.frame().await.unwrap().unwrap();
                assert_eq!(v.into_trailers().unwrap(), trailers);
                assert!(stall.get().is_none());

                stall.set(Some(tokio::time::Instant::now()));
                assert!(body.frame().await.unwrap().is_err());
                assert!(stall.get().is_none());
                assert!(body.frame().await.is_none());
            })
            .await;
    }

    #[tokio::test]
    async fn test_response_body_chunks_and_tracks_stall() {
        let data = Bytes::from(vec![7u8; 150000]);

        // Outside of an HTTP/2 stream the body is passed through
        let mut body = ResponseBody::new(Body::from(data.clone()));
        assert!(body.stall.is_none());
        let frame = body.frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), data);

        let stall = SendStall::default();
        SEND_STALL
            .scope(stall.clone(), async {
                let mut body = ResponseBody::new(Body::from(data.clone()));
                assert_eq!(body.size_hint().exact(), Some(150000));
                assert!(stall.get().is_none());

                let mut sizes = vec![];
                while let Some(v) = body.frame().await {
                    sizes.push(v.unwrap().into_data().unwrap().len());
                    assert!(stall.get().is_some());
                    assert_eq!(body.is_end_stream(), sizes.iter().sum::<usize>() == 150000);
                }
                assert_eq!(sizes, vec![65536, 65536, 18927, 1]);
                assert!(stall.get().is_none());

                body.stall
                    .as_ref()
                    .unwrap()
                    .set(Some(tokio::time::Instant::now()));
                drop(body);
                assert!(stall.get().is_none());
            })
            .await;
    }

    #[test]
    fn test_limit_response_headers() {
        let response = |count: usize| {
            let mut response = "body".into_response();
            response.headers_mut().clear();
            for i in 0..count {
                let name = http::HeaderName::try_from(format!("x-h-{i}")).unwrap();
                response.headers_mut().insert(name, hval!("x"));
            }
            response
        };

        let resp = limit_response_headers(response(MAX_RESPONSE_HEADERS));
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().keys_len(), MAX_RESPONSE_HEADERS);

        let resp = limit_response_headers(response(MAX_RESPONSE_HEADERS + 1));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(resp.headers().keys_len() < MAX_RESPONSE_HEADERS);
    }

    /// Router that serves a response with a full header map on `/full`
    fn full_headers_router() -> Router {
        Router::new().route(
            "/full",
            get(|| async {
                let mut resp = "full".into_response();
                *resp.headers_mut() = full_header_map(&[
                    // Otherwise axum adds Content-Length itself, which would panic on its own
                    (http::header::CONTENT_LENGTH, hval!("4")),
                    (http::header::DATE, hval!("Thu, 01 Jan 1970 00:00:00 GMT")),
                ]);
                resp
            }),
        )
    }

    /// The response with a full header map must not make hyper panic while adding
    /// its own headers (`Connection` when the keep-alive is off), it's replaced with a 502 instead.
    #[tokio::test]
    async fn test_conn_handle_h1_full_response_headers() {
        let conn = make_conn(test_opts(), &Registry::new(), full_headers_router(), None);
        let (mut client, server) = tcp_pair().await;

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&http_get("/full", true)).await.unwrap();
                let mut resp = vec![];
                client.read_to_end(&mut resp).await.unwrap();
                resp
            })
        })
        .await
        .expect("connection handling timed out");

        res.unwrap();
        let resp = String::from_utf8_lossy(&resp).to_string();
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
        assert!(!resp.contains("x-fill-0"), "{resp}");
    }

    /// The response with a full header map must not make hyper panic while adding
    /// its own headers (`Date` in HTTP/2), it's replaced with a 502 instead.
    #[tokio::test]
    async fn test_conn_handle_h2c_full_response_headers() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Empty};

        let registry = Registry::new();
        let router = full_headers_router();
        let opts = ServerOptions {
            max_requests_per_conn: Some(1),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);

        let (client, server) = tcp_pair().await;

        let (res, (status, body)) = timeout(Duration::from_secs(15), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                let (mut sender, h2) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
                    TokioExecutor::new(),
                    TokioIo::new(client),
                )
                .await
                .unwrap();
                let driver = tokio::spawn(h2);

                let req = http::Request::builder()
                    .uri("http://foo.bar/full")
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                let resp = sender.send_request(req).await.unwrap();
                let status = resp.status();
                let body = resp.into_body().collect().await.unwrap().to_bytes();

                drop(sender);
                let _ = driver.await;
                (status, body)
            })
        })
        .await
        .expect("h2c connection did not finish");

        res.unwrap();
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!body.starts_with(b"full"));
    }

    /// Router that counts the requests reaching it and redirects them to HTTPS,
    /// which builds the `Location` from the request's path
    fn redirect_router(hits: Arc<AtomicU32>) -> Router {
        Router::new().fallback(move |req: Request| {
            hits.fetch_add(1, Ordering::SeqCst);
            async move { crate::http::redirect_to_https(req).await.into_response() }
        })
    }

    /// Request targets that aren't absolute paths never reach the router, except the
    /// asterisk-form with `OPTIONS` and the authority-form with `CONNECT`
    #[tokio::test]
    async fn test_conn_handle_h1_rejects_invalid_request_targets() {
        // (method, request target, whether it reaches the router)
        for (method, target, allowed) in [
            ("GET", "/foo", true),
            // Absolute-form: hyper splits it into the authority and the path
            ("GET", "http://foo.bar/foo", true),
            ("GET", "http://foo.bar", true),
            ("GET", "http://foo.bar?x", true),
            ("GET", "?admin", false),
            ("OPTIONS", "*", true),
            ("CONNECT", "foo.bar:443", true),
            ("GET", "*", false),
            ("POST", "*", false),
            // Authority-form
            ("GET", "foo.bar:443", false),
            ("GET", "admin", false),
            // hyper doesn't parse these
            ("GET", "@other.host/admin", false),
            ("GET", "http:/admin", false),
        ] {
            let hits = Arc::new(AtomicU32::new(0));
            let conn = make_conn(
                test_opts(),
                &Registry::new(),
                redirect_router(hits.clone()),
                None,
            );
            let (mut client, server) = tcp_pair().await;
            let req = format!(
                "{method} {target} HTTP/1.1\r\nHost: foo.bar\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );

            let (res, resp) = timeout(Duration::from_secs(10), async {
                tokio::join!(conn.handle(Box::new(server)), async move {
                    client.write_all(req.as_bytes()).await.unwrap();
                    let mut resp = vec![];
                    let _ = client.read_to_end(&mut resp).await;
                    String::from_utf8_lossy(&resp).to_lowercase()
                })
            })
            .await
            .expect("connection handling timed out");

            if allowed {
                res.unwrap();
                assert!(
                    resp.starts_with("http/1.1 308 "),
                    "{method} {target}: {resp}"
                );
                assert_eq!(hits.load(Ordering::SeqCst), 1, "{method} {target}");
            } else {
                assert!(
                    resp.starts_with("http/1.1 400 "),
                    "{method} {target}: {resp}"
                );
                assert!(!resp.contains("location:"), "{method} {target}: {resp}");
                assert_eq!(hits.load(Ordering::SeqCst), 0, "{method} {target}");
            }
        }
    }

    async fn h2_write_frame(
        stream: &mut TcpStream,
        typ: u8,
        flags: u8,
        id: u32,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let mut buf = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
        buf.extend_from_slice(&[typ, flags]);
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(payload);
        stream.write_all(&buf).await
    }

    /// Reads an HTTP/2 frame: type, flags, stream ID & payload. `None` if the connection is closed.
    async fn h2_read_frame(stream: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
        let mut head = [0u8; 9];
        stream.read_exact(&mut head).await.ok()?;
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7FFF_FFFF;
        let mut payload = vec![0; len];
        stream.read_exact(&mut payload).await.ok()?;
        Some((head[3], head[4], id, payload))
    }

    /// Request targets that aren't absolute paths never reach the router, except `*` with
    /// `OPTIONS` and only an authority with `CONNECT`. A client can send any `:path`, but
    /// `http` & `hyper` don't build such requests, so the frames are written by hand.
    #[tokio::test]
    async fn test_conn_handle_h2c_rejects_invalid_request_targets() {
        // Frame types & flags (RFC 9113 section 6)
        const HEADERS: u8 = 0x1;
        const RST_STREAM: u8 = 0x3;
        const SETTINGS: u8 = 0x4;
        const PING: u8 = 0x6;
        const ACK: u8 = 0x1;
        const END_STREAM_AND_HEADERS: u8 = 0x5;
        // `:status: 400` from the HPACK static table (RFC 7541 appendix A)
        const STATUS_400: u8 = 0x80 | 12;

        #[derive(Debug, PartialEq)]
        enum Outcome {
            Served,
            BadRequest,
            Reset,
        }

        /// Pseudo-headers & the possible outcomes
        type Case = (Vec<(&'static str, &'static str)>, &'static [Outcome]);

        let get = |path| {
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "foo.bar"),
                (":path", path),
            ]
        };

        let cases: Vec<Case> = vec![
            (get("/foo"), &[Outcome::Served]),
            (
                vec![
                    (":method", "OPTIONS"),
                    (":scheme", "https"),
                    (":authority", "foo.bar"),
                    (":path", "*"),
                ],
                &[Outcome::Served],
            ),
            (
                vec![(":method", "CONNECT"), (":authority", "foo.bar:443")],
                &[Outcome::Served],
            ),
            // Extended CONNECT (e.g. WebSockets) has a path
            (
                vec![
                    (":method", "CONNECT"),
                    (":protocol", "websocket"),
                    (":scheme", "https"),
                    (":authority", "foo.bar"),
                    (":path", "/chat"),
                ],
                &[Outcome::Served],
            ),
            // `http` doesn't parse these as a path since 1.4.1, so `h2` resets the stream
            (
                get("http://other.host/admin"),
                &[Outcome::Reset, Outcome::BadRequest],
            ),
            (
                get("https://other.host"),
                &[Outcome::Reset, Outcome::BadRequest],
            ),
            (
                get("@other.host/admin"),
                &[Outcome::Reset, Outcome::BadRequest],
            ),
            (get("admin"), &[Outcome::Reset, Outcome::BadRequest]),
            (get("*"), &[Outcome::BadRequest]),
            // Only a query: `http` reports the path as `/`, but it's forwarded as is
            (get("?admin"), &[Outcome::BadRequest]),
            // Only a fragment and no `:authority` makes an empty path
            (
                vec![
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":path", "#admin"),
                ],
                &[Outcome::BadRequest],
            ),
            (
                vec![
                    (":method", "CONNECT"),
                    (":protocol", "websocket"),
                    (":scheme", "https"),
                    (":path", "#admin"),
                ],
                &[Outcome::BadRequest],
            ),
        ];

        let hits = Arc::new(AtomicU32::new(0));
        let opts = ServerOptions {
            idle_timeout: Some(Duration::from_millis(200)),
            ..test_opts()
        };
        let mut conn = make_conn(opts, &Registry::new(), redirect_router(hits.clone()), None);
        // Like `Server::new` does it, needed for the extended CONNECT
        conn.builder.http2().enable_connect_protocol();

        let (mut client, server) = tcp_pair().await;
        let hits2 = hits.clone();

        let (res, ()) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client
                    .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                    .await
                    .unwrap();
                h2_write_frame(&mut client, SETTINGS, 0, 0, &[])
                    .await
                    .unwrap();

                for (i, (headers, expected)) in cases.iter().enumerate() {
                    // Literal header fields without indexing, with new names (RFC 7541 6.2.2)
                    let mut block = vec![];
                    for (name, value) in headers {
                        block.push(0);
                        for v in [name, value] {
                            // 7-bit length prefix, no Huffman coding
                            block.push(u8::try_from(v.len()).ok().filter(|x| *x < 127).unwrap());
                            block.extend_from_slice(v.as_bytes());
                        }
                    }

                    let id = u32::try_from(2 * i + 1).unwrap();
                    let before = hits2.load(Ordering::SeqCst);
                    h2_write_frame(&mut client, HEADERS, END_STREAM_AND_HEADERS, id, &block)
                        .await
                        .unwrap();

                    // Wait for the response or the reset of the stream
                    let outcome = loop {
                        let (typ, flags, stream, payload) =
                            h2_read_frame(&mut client).await.expect("connection closed");
                        match typ {
                            SETTINGS | PING if flags & ACK == 0 => {
                                let payload = if typ == PING { &payload[..] } else { &[] };
                                h2_write_frame(&mut client, typ, ACK, 0, payload)
                                    .await
                                    .unwrap();
                            }
                            HEADERS if stream == id && payload[0] == STATUS_400 => {
                                break Outcome::BadRequest;
                            }
                            HEADERS if stream == id => break Outcome::Served,
                            RST_STREAM if stream == id => break Outcome::Reset,
                            _ => {}
                        }
                    };

                    assert!(expected.contains(&outcome), "{headers:?}: {outcome:?}");
                    let reached = hits2.load(Ordering::SeqCst) - before;
                    assert_eq!(
                        reached,
                        u32::from(outcome == Outcome::Served),
                        "{headers:?}"
                    );
                }

                // The idle timer closes the connection: its graceful shutdown waits for a PING ACK
                while let Some((typ, flags, _, payload)) = h2_read_frame(&mut client).await {
                    if typ == PING && flags & ACK == 0 {
                        let _ = h2_write_frame(&mut client, PING, ACK, 0, &payload).await;
                    }
                }
            })
        })
        .await
        .expect("h2c connection did not finish");

        res.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 4);
    }

    /// Boundary case of `max_requests_per_conn`: with a limit of 1 the very first
    /// request triggers recycling, but its response must still be delivered in
    /// full because the graceful shutdown keeps polling the connection.
    #[tokio::test]
    async fn test_conn_handle_max_requests_per_conn_one() {
        let registry = Registry::new();
        let router = Router::new().route("/foo", get(|| async { "hello" }));
        let opts = ServerOptions {
            max_requests_per_conn: Some(1),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);

        let (mut client, server) = tcp_pair().await;

        let (res, resp) = timeout(Duration::from_secs(10), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                // Keepalive request - only the limit may close this connection
                client.write_all(&http_get("/foo", false)).await.unwrap();
                let mut buf = vec![];
                client.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).to_string()
            })
        })
        .await
        .expect("connection was not recycled after a single request");

        res.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.ends_with("hello"), "{resp}");
        assert!(conn.token_graceful.is_cancelled());

        let m = single(&registry, "conn_total");
        assert_eq!(label(&m, "recycled"), "yes");
        assert_eq!(counter(&registry, "conn_requests_total"), 1.0);
    }

    /// An HTTP/1 connection that goes silent after a request must be torn down by
    /// the read timeout even with no idle timeout configured. Since the timeout
    /// hits while hyper is waiting for the *next* request head, it is reported as
    /// a clean close rather than an error - unlike a mid-message failure, see
    /// `test_conn_handle_malformed_request_returns_error_but_records_metrics`.
    #[tokio::test]
    async fn test_conn_handle_read_timeout_closes_silent_connection() {
        let registry = Registry::new();
        let router = Router::new().route("/foo", get(|| async { "hello" }));
        let opts = ServerOptions {
            read_timeout: Some(Duration::from_millis(200)),
            idle_timeout: None,
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, router, None);

        let (mut client, server) = tcp_pair().await;
        let start = Instant::now();

        let (res, leftover) = timeout(Duration::from_secs(5), async {
            tokio::join!(conn.handle(Box::new(server)), async move {
                client.write_all(&http_get("/foo", false)).await.unwrap();
                read_until(&mut client, b"hello").await;
                // ...and now stay silent
                let mut buf = vec![];
                let _ = client.read_to_end(&mut buf).await;
                buf
            })
        })
        .await
        .expect("read timeout did not close the connection");

        res.unwrap();
        // The client sees a plain EOF, no extra bytes
        assert!(leftover.is_empty(), "{leftover:?}");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );

        // Metrics are still recorded on the error path
        let m = single(&registry, "conn_total");
        assert_eq!(m.get_counter().value(), 1.0);
        assert_eq!(label(&m, "forced_close"), "no");
        assert_eq!(label(&m, "recycled"), "no");
        assert!(counter(&registry, "conn_bytes_sent_total") > 0.0);
        assert_eq!(gauge(&registry, "conn_open"), 0.0);
    }

    #[tokio::test]
    async fn test_conn_handle_tls_handshake_timeout() {
        let registry = Registry::new();
        let opts = ServerOptions {
            tls_handshake_timeout: Duration::from_millis(100),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, Router::new(), Some(server_tls_config()));

        // The client connects but never starts the handshake
        let (_client, server) = tcp_pair().await;

        let res = timeout(Duration::from_secs(5), conn.handle(Box::new(server)))
            .await
            .expect("TLS handshake timeout did not fire");

        let err = res.expect_err("handshake must have timed out");
        assert!(
            err.to_string().contains("TLS handshake timed out"),
            "{err:#}"
        );
        assert!(is_empty(&registry, "conn_total"));
    }

    #[tokio::test]
    async fn test_conn_handle_proxy_protocol_header_timeout() {
        // Silent client, partial prefix & full prefix followed by silence
        let mut full_prefix = ppp::v2::PROTOCOL_PREFIX.to_vec();
        full_prefix.extend_from_slice(&[0x21, 0x11, 0x01, 0x00]);
        let inputs: [&[u8]; 3] = [b"", &ppp::v2::PROTOCOL_PREFIX[..8], &full_prefix];

        for mode in [ProxyProtocolMode::Enabled, ProxyProtocolMode::Forced] {
            for input in inputs {
                let registry = Registry::new();
                let opts = ServerOptions {
                    proxy_protocol_mode: mode,
                    tls_handshake_timeout: Duration::from_millis(100),
                    ..test_opts()
                };
                let conn = make_conn(opts, &registry, Router::new(), None);

                let (mut client, server) = tcp_pair().await;
                client.write_all(input).await.unwrap();

                let res = timeout(Duration::from_secs(5), conn.handle(Box::new(server)))
                    .await
                    .expect("Proxy Protocol header timeout did not fire");

                let err = res.expect_err("header read must have timed out");
                assert!(
                    err.to_string()
                        .contains("Proxy Protocol header read timed out"),
                    "{err:#}"
                );
                assert!(is_empty(&registry, "conn_total"));
            }
        }
    }

    #[tokio::test]
    async fn test_conn_handle_proxy_protocol_header_shutdown() {
        let registry = Registry::new();
        let opts = ServerOptions {
            proxy_protocol_mode: ProxyProtocolMode::Enabled,
            tls_handshake_timeout: Duration::from_secs(60),
            ..test_opts()
        };
        let conn = make_conn(opts, &registry, Router::new(), None);

        // The client connects but never sends anything
        let (_client, server) = tcp_pair().await;

        let token = conn.token_graceful.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(100)).await;
            token.cancel();
        });

        let res = timeout(Duration::from_secs(5), conn.handle(Box::new(server)))
            .await
            .expect("shutdown did not stop the Proxy Protocol header read");

        let err = res.expect_err("header read must have been cancelled");
        assert!(err.to_string().contains("shutting down"), "{err:#}");
        assert!(is_empty(&registry, "conn_total"));
    }
}

pub mod cli;
#[cfg(feature = "clients-hyper")]
pub mod clients_hyper;
pub mod clients_reqwest;

use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use http::HeaderValue;
use prometheus::{
    HistogramVec, IntCounterVec, IntGaugeVec, Registry, register_histogram_vec_with_registry,
    register_int_counter_vec_with_registry, register_int_gauge_vec_with_registry,
};
use strum::{Display, EnumString};

use crate::http::Error;

/// Generic HTTP client trait that is using Reqwest types
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait Client: Send + Sync + fmt::Debug {
    async fn execute(&self, req: reqwest::Request) -> Result<reqwest::Response, reqwest::Error>;
}

/// Generic HTTP client trait that is using `http` crate types
#[async_trait]
pub trait ClientHttp<B1, B2 = axum::body::Body>: Send + Sync + fmt::Debug {
    async fn execute(&self, req: http::Request<B1>) -> Result<http::Response<B2>, Error>;
}

/// HTTP versions to use
#[derive(Debug, Clone, Copy, Eq, PartialEq, Display, EnumString)]
#[strum(serialize_all = "snake_case")]
pub enum HttpVersion {
    Http1,
    Http2,
    All,
}

/// Smallest HTTP/2 stream receive window that can be configured: one DATA frame of the
/// protocol's default maximum size. The protocol allows smaller ones, down to zero, but they only
/// split the server's DATA frames and need more window updates, and zero would stall every response.
pub(crate) const HTTP2_STREAM_WINDOW_MIN: u32 = 16_384;
/// Smallest HTTP/2 connection receive window: the protocol's initial connection window, which can
/// only be raised
pub(crate) const HTTP2_CONNECTION_WINDOW_MIN: u32 = 65_535;
/// Largest HTTP/2 receive window that the protocol allows
pub(crate) const HTTP2_WINDOW_MAX: u32 = (1 << 31) - 1;

/// HTTP client options
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub timeout_connect: Duration,
    pub timeout_read: Duration,
    pub timeout: Duration,
    /// How long to keep idle connections in the pool. Also how often the pool is cleaned of idle
    /// and closed connections. `None` keeps them forever: then an idle connection is only removed
    /// when a request to the same host comes, so the pool grows with every host ever contacted.
    pub pool_idle_timeout: Option<Duration>,
    /// How many idle connections to keep per host. `None` is unlimited, `Some(0)` disables pooling.
    pub pool_idle_max: Option<usize>,
    pub tcp_keepalive_delay: Option<Duration>,
    pub tcp_keepalive_interval: Option<Duration>,
    pub tcp_keepalive_retries: Option<u32>,
    pub http2_keepalive: Option<Duration>,
    pub http2_keepalive_timeout: Option<Duration>,
    pub http2_keepalive_idle: bool,
    /// HTTP/2 receive window of each response stream, in bytes: how much of a response the server
    /// can send before it is read. Also limits one response to about this much per round trip.
    /// At least 16 KiB.
    pub http2_stream_window: u32,
    /// HTTP/2 receive window of each connection, in bytes: how much received but unread data all the
    /// responses on a connection can hold together. With `http2_unread_body_timeout`, each open
    /// response can hold one more frame on top of it (at most 16 KiB, the frame size the client
    /// allows), which its watchdog took from the connection, returning that frame's share of the
    /// window. Should be several times `http2_stream_window`,
    /// so that a few responses that aren't read can't stall the others on the same connection.
    /// At least 65,535 bytes, the protocol's initial connection window, and raised to
    /// `http2_stream_window` if lower.
    pub http2_connection_window: u32,
    /// How long the consumer of an HTTP/2 response can leave its received data unread before the
    /// response is aborted, which resets only its stream. `None` or zero disables it.
    /// Hyper-based clients only.
    pub http2_unread_body_timeout: Option<Duration>,
    pub happy_eyeballs_timeout: Duration,
    pub http_version: HttpVersion,
    pub user_agent: String,
    pub tls_config: Option<rustls::ClientConfig>,
    pub tls_fixed_name: Option<String>,
    pub dns_overrides: Vec<(String, SocketAddr)>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            timeout_connect: Duration::from_secs(10),
            timeout_read: Duration::from_secs(60),
            timeout: Duration::from_secs(120),
            pool_idle_timeout: Some(Duration::from_secs(90)),
            pool_idle_max: Some(32),
            tcp_keepalive_delay: None,
            tcp_keepalive_interval: None,
            tcp_keepalive_retries: None,
            http2_keepalive: None,
            http2_keepalive_timeout: None,
            http2_keepalive_idle: false,
            http2_stream_window: 1024 * 1024,
            http2_connection_window: 16 * 1024 * 1024,
            http2_unread_body_timeout: Some(Duration::from_secs(30)),
            happy_eyeballs_timeout: Duration::from_millis(500),
            http_version: HttpVersion::All,
            user_agent: "Crab".into(),
            tls_config: None,
            tls_fixed_name: None,
            dns_overrides: vec![],
        }
    }
}

impl ClientOptions {
    /// Returns the HTTP/2 receive windows to use, as (stream, connection): within their limits,
    /// and the connection's no smaller than a stream's.
    ///
    /// The windows are fixed rather than adaptive: adaptive flow control keeps the connection's
    /// window as small as a single stream's, so that one response that isn't read takes the whole
    /// window and stalls all the other responses on the connection.
    pub(crate) fn http2_windows(&self) -> (u32, u32) {
        let stream = self
            .http2_stream_window
            .clamp(HTTP2_STREAM_WINDOW_MIN, HTTP2_WINDOW_MAX);
        let connection = self
            .http2_connection_window
            .clamp(stream.max(HTTP2_CONNECTION_WINDOW_MIN), HTTP2_WINDOW_MAX);
        (stream, connection)
    }
}

/// HTTP Client stats
#[derive(Debug, Clone)]
pub struct ClientStats {
    pub pool_size: usize,
    pub outstanding: usize,
}

/// Trait to get `ClientStats`
pub trait Stats {
    fn stats(&self) -> ClientStats;
}

/// `Client` that also emits `Stats`
pub trait ClientWithStats: Client + Stats {
    fn to_client(self: Arc<Self>) -> Arc<dyn Client>;
}

/// HTTP Client metrics
#[derive(Clone, Debug)]
struct Metrics {
    requests: IntCounterVec,
    requests_inflight: IntGaugeVec,
    request_duration: HistogramVec,
}

impl Metrics {
    pub fn new(registry: &Registry) -> Self {
        const LABELS: &[&str] = &["host"];

        Self {
            requests: register_int_counter_vec_with_registry!(
                "http_client_requests_total",
                "Counts the number of requests",
                LABELS,
                registry
            )
            .unwrap(),

            requests_inflight: register_int_gauge_vec_with_registry!(
                "http_client_requests_inflight",
                "Counts the number of requests that are currently executed",
                LABELS,
                registry
            )
            .unwrap(),

            request_duration: register_histogram_vec_with_registry!(
                "http_client_request_duration_sec",
                "Records the duration of requests in seconds",
                LABELS,
                [0.01, 0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 3.2].to_vec(),
                registry
            )
            .unwrap(),
        }
    }
}

/// Create an HTTP header for Basic auth
pub fn basic_auth<U, P>(username: U, password: Option<P>) -> HeaderValue
where
    U: fmt::Display,
    P: fmt::Display,
{
    use base64::prelude::BASE64_STANDARD;
    use base64::write::EncoderWriter;
    use std::io::Write;

    let mut buf = b"Basic ".to_vec();
    {
        let mut encoder = EncoderWriter::new(&mut buf, &BASE64_STANDARD);
        let _ = write!(encoder, "{username}:");
        if let Some(password) = password {
            let _ = write!(encoder, "{password}");
        }
    }

    let mut header = HeaderValue::from_bytes(&buf).expect("base64 is always valid HeaderValue");
    header.set_sensitive(true);
    header
}

#[cfg(test)]
mod test {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn test_basic_auth() {
        // RFC 7617's own example vector
        assert_eq!(
            basic_auth("Aladdin", Some("open sesame")),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );

        assert_eq!(basic_auth("user", Some("pass")), "Basic dXNlcjpwYXNz");

        // A missing password still has to emit the ":" separator...
        assert_eq!(basic_auth("user", None::<&str>), "Basic dXNlcjo=");
        // ...which makes it indistinguishable from an empty one
        assert_eq!(
            basic_auth("user", Some("")),
            basic_auth("user", None::<&str>)
        );

        // Empty username
        assert_eq!(basic_auth("", Some("pass")), "Basic OnBhc3M=");
        assert_eq!(basic_auth("", None::<&str>), "Basic Og==");

        // Any Display type is accepted, not just strings
        assert_eq!(basic_auth(42, Some(7)), "Basic NDI6Nw==");

        // Non-ASCII is passed through as UTF-8 bytes before base64
        assert_eq!(basic_auth("üser", Some("päss")), "Basic w7xzZXI6cMOkc3M=");
    }

    #[test]
    fn test_basic_auth_is_sensitive() {
        assert!(basic_auth("user", Some("pass")).is_sensitive());
        assert!(basic_auth("user", None::<&str>).is_sensitive());
    }

    #[test]
    fn test_http_version_display_from_str_roundtrip() {
        for (v, s) in [
            (HttpVersion::Http1, "http1"),
            (HttpVersion::Http2, "http2"),
            (HttpVersion::All, "all"),
        ] {
            assert_eq!(v.to_string(), s);
            assert_eq!(HttpVersion::from_str(s).unwrap(), v);
            assert_eq!(HttpVersion::from_str(&v.to_string()).unwrap(), v);
        }

        // Only the snake_case spellings are accepted
        assert!(HttpVersion::from_str("Http1").is_err());
        assert!(HttpVersion::from_str("http3").is_err());
        assert!(HttpVersion::from_str("").is_err());
        assert!(HttpVersion::from_str("ALL").is_err());
    }

    #[test]
    fn test_client_options_default() {
        let o = ClientOptions::default();

        assert_eq!(o.timeout_connect, Duration::from_secs(10));
        assert_eq!(o.timeout_read, Duration::from_secs(60));
        assert_eq!(o.timeout, Duration::from_secs(120));
        assert_eq!(o.happy_eyeballs_timeout, Duration::from_millis(500));
        assert_eq!(o.http_version, HttpVersion::All);
        assert_eq!(o.user_agent, "Crab");

        // The pool is cleaned up and capped unless the caller opts out
        assert_eq!(o.pool_idle_timeout, Some(Duration::from_secs(90)));
        assert_eq!(o.pool_idle_max, Some(32));
        // Room for 16 streams' worth of unread data on a connection
        assert_eq!(o.http2_stream_window, 1024 * 1024);
        assert_eq!(o.http2_connection_window, 16 * 1024 * 1024);
        assert_eq!(o.http2_windows(), (1024 * 1024, 16 * 1024 * 1024));
        assert_eq!(o.http2_unread_body_timeout, Some(Duration::from_secs(30)));

        assert_eq!(o.tcp_keepalive_delay, None);
        assert_eq!(o.tcp_keepalive_interval, None);
        assert_eq!(o.tcp_keepalive_retries, None);
        assert_eq!(o.http2_keepalive, None);
        assert_eq!(o.http2_keepalive_timeout, None);
        assert!(!o.http2_keepalive_idle);
        assert!(o.tls_config.is_none());
        assert_eq!(o.tls_fixed_name, None);
        assert!(o.dns_overrides.is_empty());
    }

    #[test]
    fn test_http2_windows() {
        let windows = |stream, connection| {
            ClientOptions {
                http2_stream_window: stream,
                http2_connection_window: connection,
                ..Default::default()
            }
            .http2_windows()
        };

        assert_eq!(windows(100_000, 400_000), (100_000, 400_000));
        // The connection's window can't be smaller than a stream's
        assert_eq!(windows(400_000, 100_000), (400_000, 400_000));
        // A stream's window can be smaller than the connection's initial window
        assert_eq!(windows(32 * 1024, 256 * 1024), (32 * 1024, 256 * 1024));
        assert_eq!(windows(32 * 1024, 32 * 1024), (32 * 1024, 65_535));
        assert_eq!(windows(16 * 1024, 0), (16 * 1024, 65_535));
        // Both are kept within their limits: `h2` would panic above the protocol's maximum
        assert_eq!(
            windows(0, 0),
            (HTTP2_STREAM_WINDOW_MIN, HTTP2_CONNECTION_WINDOW_MIN)
        );
        assert_eq!(
            windows(u32::MAX, u32::MAX),
            (HTTP2_WINDOW_MAX, HTTP2_WINDOW_MAX)
        );
        assert_eq!(
            windows(1024, u32::MAX),
            (HTTP2_STREAM_WINDOW_MIN, HTTP2_WINDOW_MAX)
        );
    }

    /// Spawns an HTTP/1.1 server that answers every request with a keep-alive `200 ok`.
    /// Sends a message on the returned channel whenever a client closes a connection.
    pub(super) async fn spawn_close_tracking_server()
    -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = [0; 4096];
                    let mut req = vec![];
                    // Requests have no body, so each ends with an empty line
                    while let Ok(n @ 1..) = stream.read(&mut buf).await {
                        req.extend_from_slice(&buf[..n]);
                        while let Some(pos) = req.windows(4).position(|x| x == b"\r\n\r\n") {
                            req.drain(..pos + 4);
                            let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                            if stream.write_all(resp).await.is_err() {
                                return;
                            }
                        }
                    }
                    let _ = tx.send(());
                });
            }
        });

        (addr, rx)
    }

    #[test]
    fn test_metrics_registration() {
        let registry = Registry::new();
        let metrics = Metrics::new(&registry);

        // Touch every metric so the families carry a child with our label
        metrics.requests.with_label_values(&["foo:443"]).inc_by(3);
        metrics
            .requests_inflight
            .with_label_values(&["foo:443"])
            .set(5);
        metrics
            .request_duration
            .with_label_values(&["foo:443"])
            .observe(0.5);

        let families = registry.gather();
        let mut names = families
            .iter()
            .map(|x| x.name().to_owned())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            vec![
                "http_client_request_duration_sec",
                "http_client_requests_inflight",
                "http_client_requests_total",
            ]
        );

        // Every metric is labelled by host and only by host
        for f in &families {
            assert_eq!(f.get_metric().len(), 1);
            let labels = f.get_metric()[0].get_label();
            assert_eq!(labels.len(), 1);
            assert_eq!(labels[0].name(), "host");
            assert_eq!(labels[0].value(), "foo:443");
        }

        let by_name = |name: &str| {
            families
                .iter()
                .find(|x| x.name() == name)
                .unwrap()
                .get_metric()[0]
                .clone()
        };

        assert_eq!(
            by_name("http_client_requests_total").get_counter().value(),
            3.0
        );
        assert_eq!(
            by_name("http_client_requests_inflight").get_gauge().value(),
            5.0
        );

        let hist = by_name("http_client_request_duration_sec");
        let hist = hist.get_histogram();
        assert_eq!(hist.get_sample_count(), 1);
        assert_eq!(
            hist.get_bucket()
                .iter()
                .map(|x| x.upper_bound())
                .collect::<Vec<_>>(),
            vec![0.01, 0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 3.2]
        );
    }
}

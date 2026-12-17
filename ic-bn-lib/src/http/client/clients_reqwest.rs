use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use ahash::RandomState;
use anyhow::Context;
use async_trait::async_trait;
use moka::sync::{Cache, CacheBuilder};
use prometheus::Registry;
use reqwest::{Request, Response, dns::Resolve};
use scopeguard::defer;
use url::Url;

use super::{Client, ClientStats, ClientWithStats, Metrics, Stats};
use crate::{
    dns::resolvers::CloneableDnsResolver,
    http::{
        Error,
        client::{ClientOptions, HttpVersion},
    },
};

// Extracts host:port from the URL
fn extract_host(url: &Url) -> String {
    format!(
        "{}:{}",
        url.host_str()
            .and_then(|x| x.split('@').next_back())
            .unwrap_or_default(),
        url.port_or_known_default().unwrap_or_default()
    )
}

/// Create a new `reqwest::Client` from `ClientOptions` and a resolver
pub fn new<R: Resolve + 'static>(
    opts: ClientOptions,
    resolver: Option<R>,
) -> Result<reqwest::Client, Error> {
    let (stream_window, connection_window) = opts.http2_windows();

    let mut client = reqwest::Client::builder()
        .connect_timeout(opts.timeout_connect)
        .read_timeout(opts.timeout_read)
        .timeout(opts.timeout)
        .pool_idle_timeout(opts.pool_idle_timeout)
        .tcp_nodelay(true)
        .tcp_keepalive(opts.tcp_keepalive_delay)
        .tcp_keepalive_interval(opts.tcp_keepalive_interval)
        .tcp_keepalive_retries(opts.tcp_keepalive_retries)
        .http2_keep_alive_interval(opts.http2_keepalive)
        .http2_keep_alive_while_idle(opts.http2_keepalive_idle)
        .http2_initial_stream_window_size(stream_window)
        .http2_initial_connection_window_size(connection_window)
        .user_agent(opts.user_agent)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();

    for (host, addr) in &opts.dns_overrides {
        client = client.resolve(host, *addr);
    }

    match opts.http_version {
        HttpVersion::Http1 => {
            client = client.http1_only();
        }
        HttpVersion::Http2 => {
            client = client.http2_prior_knowledge();
        }
        _ => {}
    }

    if let Some(v) = opts.http2_keepalive_timeout {
        client = client.http2_keep_alive_timeout(v);
    }

    if let Some(v) = opts.pool_idle_max {
        client = client.pool_max_idle_per_host(v);
    }

    if let Some(v) = opts.tls_config {
        client = client.use_preconfigured_tls(v);
    }

    if let Some(v) = resolver {
        client = client.dns_resolver(Arc::new(v));
    }

    Ok(client.build().context("unable to create reqwest client")?)
}

/// Reqwest-based HTTP client
#[derive(Clone, Debug)]
pub struct ReqwestClient(reqwest::Client);

impl ReqwestClient {
    pub fn new<R: Resolve + 'static>(
        opts: ClientOptions,
        resolver: Option<R>,
    ) -> Result<Self, Error> {
        Ok(Self(new(opts, resolver)?))
    }
}

#[async_trait]
impl Client for ReqwestClient {
    async fn execute(&self, req: Request) -> Result<Response, reqwest::Error> {
        self.0.execute(req).await
    }
}

/// Reqwest-based HTTP client that pools a number of `Client`s and uses them in a round-robin fashion
#[derive(Clone, Debug)]
pub struct ReqwestClientRoundRobin {
    inner: Arc<ReqwestClientRoundRobinInner>,
}

#[derive(Debug)]
struct ReqwestClientRoundRobinInner {
    cli: Vec<reqwest::Client>,
    next: AtomicUsize,
}

impl ReqwestClientRoundRobin {
    pub fn new<R: CloneableDnsResolver>(
        opts: ClientOptions,
        resolver: Option<R>,
        count: usize,
    ) -> Result<Self, Error> {
        let inner = ReqwestClientRoundRobinInner {
            cli: (0..count)
                .map(|_| new(opts.clone(), resolver.clone()))
                .collect::<Result<Vec<_>, _>>()?,
            next: AtomicUsize::new(0),
        };

        Ok(Self {
            inner: Arc::new(inner),
        })
    }
}

#[async_trait]
impl Client for ReqwestClientRoundRobin {
    async fn execute(&self, req: Request) -> Result<Response, reqwest::Error> {
        let next = self.inner.next.fetch_add(1, Ordering::SeqCst) % self.inner.cli.len();
        self.inner.cli[next].execute(req).await
    }
}

/// Client that pools a defined number of `Client`s and picks the least loaded one for the next request.
#[derive(Clone, Debug)]
pub struct ReqwestClientLeastLoaded {
    inner: Arc<Vec<ReqwestClientLeastLoadedInner>>,
    metrics: Option<Metrics>,
}

#[derive(Debug)]
struct ReqwestClientLeastLoadedInner {
    cli: reqwest::Client,
    outstanding: Cache<String, Arc<AtomicUsize>, RandomState>,
}

impl ReqwestClientLeastLoaded {
    pub fn new<R: CloneableDnsResolver>(
        opts: ClientOptions,
        resolver: Option<R>,
        count: usize,
        registry: Option<&Registry>,
    ) -> Result<Self, Error> {
        let inner = (0..count)
            .map(|_| -> Result<_, _> {
                Ok::<_, Error>(ReqwestClientLeastLoadedInner {
                    cli: new(opts.clone(), resolver.clone())?,
                    // Creates a cache with some sensible max capacity to hold target hosts.
                    // If the host isn't contacted in 10min then we remove it.
                    // TODO should we make this configurable? Probably ok like this
                    outstanding: CacheBuilder::new(16384)
                        .time_to_idle(Duration::from_secs(600))
                        .build_with_hasher(RandomState::default()),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            inner: Arc::new(inner),
            metrics: registry.map(Metrics::new),
        })
    }
}

#[async_trait]
impl Client for ReqwestClientLeastLoaded {
    async fn execute(&self, req: Request) -> Result<Response, reqwest::Error> {
        // Extract host:port from the request URL
        let host = extract_host(req.url());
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

        // The future can be cancelled so we have to use defer to make sure the counter is decreased
        defer! {
            counter.fetch_sub(1, Ordering::SeqCst);
            self.metrics
                .as_ref()
                .inspect(|x| x.requests_inflight.with_label_values(labels).dec());
        }

        counter.fetch_add(1, Ordering::SeqCst);
        self.metrics
            .as_ref()
            .inspect(|x| x.requests_inflight.with_label_values(labels).inc());

        // Execute the request & observe duration
        let start = Instant::now();
        let result = cli.execute(req).await;
        self.metrics.as_ref().inspect(|x| {
            x.request_duration
                .with_label_values(labels)
                .observe(start.elapsed().as_secs_f64())
        });

        result
    }
}

impl Stats for ReqwestClientLeastLoaded {
    fn stats(&self) -> ClientStats {
        ClientStats {
            pool_size: self.inner.len(),
            outstanding: self
                .inner
                .iter()
                .flat_map(|x| x.outstanding.iter().map(|x| x.1.load(Ordering::SeqCst)))
                .sum(),
        }
    }
}

impl ClientWithStats for ReqwestClientLeastLoaded {
    fn to_client(self: Arc<Self>) -> Arc<dyn Client> {
        self
    }
}

#[cfg(test)]
mod test {
    use std::net::SocketAddr;

    use axum::{
        Router,
        body::Body as AxumBody,
        extract::{ConnectInfo, State},
        response::IntoResponse,
        routing::get,
    };
    use bytes::Bytes;
    use futures::StreamExt;
    use http::Version;

    use super::super::test::spawn_close_tracking_server;
    use super::*;
    use crate::dns::resolvers::SingleResolver;

    #[test]
    fn test_extract_host() {
        assert_eq!(
            extract_host(&Url::parse("https://foo:123/bar/beef").unwrap()),
            "foo:123"
        );

        assert_eq!(
            extract_host(&Url::parse("https://foo:443/bar/beef").unwrap()),
            "foo:443"
        );

        assert_eq!(
            extract_host(&Url::parse("https://foo/bar/beef").unwrap()),
            "foo:443"
        );

        assert_eq!(
            extract_host(&Url::parse("http://foo:80/bar/beef").unwrap()),
            "foo:80"
        );

        assert_eq!(
            extract_host(&Url::parse("http://foo/bar/beef").unwrap()),
            "foo:80"
        );

        assert_eq!(
            extract_host(&Url::parse("https://top:secret@foo:123/bar/beef").unwrap()),
            "foo:123"
        );
    }

    /// Size of the chunks that the big test body is sent in
    const CHUNK: usize = 16 * 1024;

    fn client(opts: ClientOptions) -> reqwest::Client {
        new(opts, None::<SingleResolver>).unwrap()
    }

    /// Serves `/big` (2MiB) and `/small` over HTTP/1.1 and cleartext HTTP/2. Every response
    /// tells which connection it came over in `x-peer`. Returns the number of bytes of `/big`
    /// bodies taken by the server's HTTP stack, which only takes more while the client's
    /// receive windows have room.
    async fn spawn_flow_server() -> (SocketAddr, Arc<AtomicUsize>) {
        async fn big(
            State(pulled): State<Arc<AtomicUsize>>,
            ConnectInfo(peer): ConnectInfo<SocketAddr>,
        ) -> axum::response::Response {
            let stream = futures::stream::iter(0..(2 * 1024 * 1024 / CHUNK)).map(move |_| {
                pulled.fetch_add(CHUNK, Ordering::SeqCst);
                Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; CHUNK]))
            });
            (
                [("x-peer", peer.to_string())],
                AxumBody::from_stream(stream),
            )
                .into_response()
        }

        async fn small(ConnectInfo(peer): ConnectInfo<SocketAddr>) -> axum::response::Response {
            ([("x-peer", peer.to_string())], "small-body").into_response()
        }

        let pulled = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route("/big", get(big))
            .route("/small", get(small))
            .with_state(pulled.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        (addr, pulled)
    }

    /// Leaves `count` responses bigger than a stream window unread until the server has filled
    /// the client's windows, then returns the body of a response on the same connection
    /// if it gets through, and how much of the big ones the server has sent.
    async fn small_with_unread_big(opts: ClientOptions, count: usize) -> (Option<String>, usize) {
        let (addr, pulled) = spawn_flow_server().await;
        let cli = client(ClientOptions {
            http_version: HttpVersion::Http2,
            ..opts
        });

        let mut unread = vec![];
        for _ in 0..count {
            let resp = cli.get(format!("http://{addr}/big")).send().await.unwrap();
            assert_eq!(resp.version(), Version::HTTP_2);
            unread.push(resp);
        }

        // Wait until the server has sent some data and stopped
        let mut last = 0;
        for i in 0.. {
            assert!(i < 50, "the server never stopped sending");
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = pulled.load(Ordering::SeqCst);
            if now >= CHUNK && now == last {
                break;
            }
            last = now;
        }

        // The headers aren't flow-controlled, the body is
        let resp = cli
            .get(format!("http://{addr}/small"))
            .send()
            .await
            .unwrap();
        for x in &unread {
            assert_eq!(x.headers()["x-peer"], resp.headers()["x-peer"]);
        }

        let body = tokio::time::timeout(Duration::from_secs(1), resp.text())
            .await
            .ok()
            .map(|x| x.unwrap());

        (body, pulled.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn unread_responses_do_not_stall_others_on_the_connection() {
        let opts = ClientOptions::default();
        let stream_window = opts.http2_stream_window as usize;

        let (body, sent) = small_with_unread_big(opts, 4).await;
        assert_eq!(
            body.as_deref(),
            Some("small-body"),
            "the response should not have stalled"
        );
        // Although each unread response holds a full stream window
        assert!(sent >= 4 * (stream_window - CHUNK));
    }

    /// The scenario does stall a connection whose window fits only one stream's,
    /// as with the adaptive flow control that was used before
    #[tokio::test]
    async fn unread_response_stalls_others_when_the_connection_window_fits_one_stream() {
        let opts = ClientOptions {
            http2_stream_window: 65_535,
            http2_connection_window: 65_535,
            ..Default::default()
        };
        assert_eq!(small_with_unread_big(opts, 1).await.0, None);
    }

    /// The pool closes idle connections on its own, so it holds nothing for the hosts
    /// that aren't contacted again.
    #[tokio::test]
    async fn idle_connections_are_closed_without_further_requests() {
        let (addr, mut closed) = spawn_close_tracking_server().await;
        let cli = client(ClientOptions {
            pool_idle_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        });

        let body = cli.get(format!("http://{addr}/")).send().await.unwrap();
        assert_eq!(body.text().await.unwrap(), "ok");

        tokio::time::timeout(Duration::from_secs(5), closed.recv())
            .await
            .expect("the idle connection should have been closed")
            .unwrap();
    }

    /// Without pooling each connection is closed right after its response
    #[tokio::test]
    async fn without_pooling_connections_are_closed_after_the_response() {
        let (addr, mut closed) = spawn_close_tracking_server().await;
        let cli = client(ClientOptions {
            pool_idle_max: Some(0),
            pool_idle_timeout: None,
            ..Default::default()
        });

        for _ in 0..2 {
            let body = cli.get(format!("http://{addr}/")).send().await.unwrap();
            assert_eq!(body.text().await.unwrap(), "ok");

            tokio::time::timeout(Duration::from_secs(2), closed.recv())
                .await
                .expect("the connection should have been closed")
                .unwrap();
        }
    }
}

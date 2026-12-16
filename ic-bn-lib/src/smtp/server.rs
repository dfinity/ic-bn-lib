use std::{
    fmt::Display,
    io::{self, Write as _},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::{
    net::{TcpListener, TcpStream},
    select,
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker, time::FutureExt};
use tracing::{debug, info, warn};

use crate::{
    IpFamily as _,
    network::{ListenerOpts, listener::listen_tcp},
    smtp::{
        KeyedPermits, Metrics, client_key,
        inbound::{SessionConfig, manager::SessionManager, network_key, prefix_key},
    },
    tasks::Run,
};

/// Limits on the sessions open at once: by all clients, by those of each
/// IPv6 /32 (see `prefix_key()`), by those of each network (see `network_key()`)
/// and by each client (see `client_key()`)
struct SessionLimits {
    total: Arc<Semaphore>,
    prefix: KeyedPermits<IpAddr>,
    network: KeyedPermits<IpAddr>,
    client: KeyedPermits<IpAddr>,
}

/// Slots of a session, given back when it's over
type SessionSlots = [OwnedSemaphorePermit; 4];

impl SessionLimits {
    fn new(cfg: &SessionConfig) -> Self {
        Self {
            total: Arc::new(Semaphore::new(cfg.max_sessions.max(1))),
            prefix: KeyedPermits::new(cfg.max_prefix_sessions),
            network: KeyedPermits::new(cfg.max_network_sessions),
            client: KeyedPermits::new(cfg.max_client_sessions),
        }
    }

    /// Takes a slot of each kind for a session of the client, if they're all
    /// free. Otherwise tells which limit was hit.
    fn try_acquire(&self, remote_ip: IpAddr) -> Result<SessionSlots, &'static str> {
        let client = self
            .client
            .try_acquire(client_key(remote_ip))
            .ok_or("client")?;
        let network = self
            .network
            .try_acquire(network_key(remote_ip))
            .ok_or("network")?;
        let prefix = self
            .prefix
            .try_acquire(prefix_key(remote_ip))
            .ok_or("prefix")?;
        let total = self
            .total
            .clone()
            .try_acquire_owned()
            .map_err(|_| "total")?;

        Ok([client, network, prefix, total])
    }
}

/// Listens for new SMTP connections and creates sessions
pub struct Server {
    listen_addr: SocketAddr,
    listener: TcpListener,
    params: Arc<SessionConfig>,
    limits: SessionLimits,
    /// Reply to the connections refused by the limits
    busy_reply: Bytes,
    tracker: TaskTracker,
    metrics: Metrics,
}

impl Display for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SMTP/Server({})", self.listen_addr)
    }
}

impl Server {
    /// Creates a new `Server` to listen on `listen_addr`
    pub fn new(listen_addr: SocketAddr, cfg: SessionConfig, metrics: Metrics) -> io::Result<Self> {
        let listener = listen_tcp(listen_addr, ListenerOpts::default())?;
        Self::new_with_listener(listener, cfg, metrics)
    }

    /// Creates a new `Server` from a pre-built `TcpListener`
    pub fn new_with_listener(
        listener: TcpListener,
        params: SessionConfig,
        metrics: Metrics,
    ) -> io::Result<Self> {
        let busy_reply = Bytes::from(format!(
            "421 4.7.0 {} Too many connections, try again later.\r\n",
            params.hostname()
        ));

        Ok(Self {
            listen_addr: listener.local_addr()?,
            listener,
            limits: SessionLimits::new(&params),
            busy_reply,
            params: Arc::new(params),
            tracker: TaskTracker::new(),
            metrics,
        })
    }

    async fn handle_connection(
        &self,
        res: io::Result<(TcpStream, SocketAddr)>,
        token: &CancellationToken,
    ) {
        match res {
            Ok((stream, addr)) => {
                let remote_ip = addr.ip().to_canonical();

                // A connection past the limits is refused right away, before
                // anything is set up for it: with a `421` reply in place of the
                // greeting (service not available, closing the channel: RFC 5321
                // section 4.2.3), as busy MTAs do, so that the sender knows to try
                // again later. Only if it can be written without waiting: straight to
                // the non-blocking socket. Tokio's `try_write()` doesn't try before the
                // reactor reported the socket writable, unless the tokio version takes
                // that for granted for accepted sockets.
                let slots = match self.limits.try_acquire(remote_ip) {
                    Ok(v) => v,
                    Err(limit) => {
                        debug!(
                            "{self}: Refused connection from {remote_ip}: too many sessions ({limit})"
                        );
                        self.metrics
                            .sessions_refused
                            .with_label_values(&[remote_ip.family(), limit])
                            .inc();

                        if let Ok(stream) = stream.into_std() {
                            let _ = (&stream).write(&self.busy_reply);
                        }
                        return;
                    }
                };

                info!("{self}: New connection from {remote_ip}");

                let (params, token) = (self.params.clone(), token.child_token());
                // Metrics are cheap to clone (Arc inside)
                let metrics = self.metrics.clone();
                self.tracker.spawn(async move {
                    // Held for as long as the session is open
                    let _slots = slots;
                    SessionManager::handle_connection(stream, addr, params, metrics, token).await;
                });
            }

            Err(e) => {
                warn!("{self}: Unable to accept connection: {e:#}");
                // Throttle a bit to avoid busy loop when accept() fails instantly
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }

    /// Main connection handling loop
    pub async fn serve(&self, token: CancellationToken) -> io::Result<()> {
        warn!("{self}: Accepting connections");

        loop {
            select! {
                res = self.listener.accept() => {
                    self.handle_connection(res, &token).await;
                }

                () = token.cancelled() => {
                    warn!("{self}: Shutting down, closing connections");

                    self.tracker.close();
                    if self.tracker.wait().timeout(Duration::from_secs(30)).await.is_err() {
                        warn!("{self}: Timed out waiting for connections to close");
                    }

                    break;
                }
            }
        }

        Ok(())
    }
}

#[async_trait]
impl Run for Server {
    async fn run(&self, token: CancellationToken) -> Result<(), anyhow::Error> {
        self.serve(token).await?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

    use prometheus::Registry;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    const GREETING: &str = "220 mx.test.local ESMTP IC SMTP Gateway\r\n";

    fn cfg() -> SessionConfig {
        SessionConfig::new("mx.test.local", 1024)
    }

    fn metrics() -> Metrics {
        Metrics::new(&Registry::new())
    }

    const fn loopback() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    }

    /// Reads until at least `expect.len()` bytes arrive or EOF
    async fn read_reply(stream: &mut TcpStream, expect: usize) -> String {
        let mut buf = vec![];
        while buf.len() < expect {
            let mut chunk = [0; 512];
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        String::from_utf8(buf).unwrap()
    }

    #[tokio::test]
    async fn test_new_binds_ephemeral_port() {
        let server = Server::new(loopback(), cfg(), metrics()).unwrap();

        assert_eq!(server.listen_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(
            server.listen_addr.port(),
            0,
            "port 0 must be resolved to the actual one"
        );
        assert_eq!(
            server.listen_addr,
            server.listener.local_addr().unwrap(),
            "cached address must match the listener's"
        );
        assert_eq!(
            server.to_string(),
            format!("SMTP/Server({})", server.listen_addr)
        );
        assert!(!server.tracker.is_closed());
        assert!(server.tracker.is_empty());
    }

    #[tokio::test]
    async fn test_new_with_listener_uses_listener_address() {
        let listener = listen_tcp(loopback(), ListenerOpts::default()).unwrap();
        let addr = listener.local_addr().unwrap();

        let server = Server::new_with_listener(listener, cfg(), metrics()).unwrap();
        assert_eq!(server.listen_addr, addr);
        assert_eq!(server.to_string(), format!("SMTP/Server({addr})"));
    }

    #[tokio::test]
    async fn test_new_fails_when_address_is_taken() {
        // Keep the listener alive to hold the port
        let listener = listen_tcp(loopback(), ListenerOpts::default()).unwrap();
        let addr = listener.local_addr().unwrap();

        let Err(err) = Server::new(addr, cfg(), metrics()) else {
            panic!("binding an already-bound port must fail");
        };
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn test_serve_returns_on_cancelled_token() {
        let server = Server::new(loopback(), cfg(), metrics()).unwrap();

        let token = CancellationToken::new();
        token.cancel();
        server
            .serve(token)
            .timeout(Duration::from_secs(5))
            .await
            .expect("serve() must return promptly when the token is cancelled")
            .unwrap();

        // Shutdown closes the tracker so no new sessions can be spawned
        assert!(server.tracker.is_closed());
    }

    #[tokio::test]
    async fn test_run_returns_on_cancelled_token() {
        let server = Server::new(loopback(), cfg(), metrics()).unwrap();

        let token = CancellationToken::new();
        token.cancel();
        Run::run(&server, token)
            .timeout(Duration::from_secs(5))
            .await
            .expect("run() must return promptly when the token is cancelled")
            .unwrap();

        assert!(server.tracker.is_closed());
    }

    #[tokio::test]
    async fn test_serve_accepts_multiple_connections() {
        let server = Server::new(loopback(), cfg(), metrics()).unwrap();
        let addr = server.listen_addr;

        let token = CancellationToken::new();
        let handle = tokio::spawn({
            let token = token.child_token();
            async move { server.serve(token).await }
        });

        // The accept loop must keep serving after the first connection
        let mut streams = vec![];
        for _ in 0..3 {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            assert_eq!(read_reply(&mut stream, GREETING.len()).await, GREETING);
            streams.push(stream);
        }

        // The session is alive and responds to commands
        let stream = &mut streams[0];
        stream.write_all(b"NOOP\r\n").await.unwrap();
        assert!(read_reply(stream, 4).await.starts_with("250"));

        // Cancelling the token shuts down both the acceptor and the sessions
        token.cancel();
        handle
            .timeout(Duration::from_secs(10))
            .await
            .expect("server must shut down")
            .unwrap()
            .unwrap();
    }

    fn ip(v: &str) -> IpAddr {
        v.parse().unwrap()
    }

    /// A session takes a slot of its client, of its network & a global one
    #[test]
    fn test_session_limits() {
        let mut cfg = cfg();
        cfg.max_sessions = 5;
        cfg.max_network_sessions = 3;
        cfg.max_client_sessions = 2;
        let limits = SessionLimits::new(&cfg);

        let a = limits.try_acquire(ip("10.0.0.1")).unwrap();
        let _b = limits.try_acquire(ip("10.0.0.1")).unwrap();
        assert_eq!(limits.try_acquire(ip("10.0.0.1")).unwrap_err(), "client");

        let _c = limits.try_acquire(ip("10.0.0.2")).unwrap();
        assert_eq!(limits.try_acquire(ip("10.0.0.3")).unwrap_err(), "network");

        // An IPv6 client is its /64, its network the /48
        let _d = limits.try_acquire(ip("2001:db8:0:1::1")).unwrap();
        let _e = limits.try_acquire(ip("2001:db8:0:1::2")).unwrap();
        assert_eq!(
            limits.try_acquire(ip("2001:db8:0:1::3")).unwrap_err(),
            "client"
        );
        assert_eq!(
            limits.try_acquire(ip("2001:db8:1::1")).unwrap_err(),
            "total"
        );

        // A session that ends gives its slots back
        drop(a);
        let _a = limits.try_acquire(ip("10.0.0.1")).unwrap();
        assert_eq!(limits.try_acquire(ip("10.0.1.1")).unwrap_err(), "total");
    }

    /// The clients of the /48s of one IPv6 /32 share its limit, so its holder
    /// can't take all of the sessions. IPv4 networks aren't grouped further.
    #[test]
    fn test_session_limits_per_ipv6_prefix() {
        let mut small = cfg();
        small.max_sessions = 10;
        small.max_prefix_sessions = 4;
        small.max_network_sessions = 2;
        small.max_client_sessions = 1;
        let limits = SessionLimits::new(&small);

        let mut held = vec![];
        for i in 1..=4 {
            held.push(limits.try_acquire(ip(&format!("2001:db8:{i}::1"))).unwrap());
        }
        assert_eq!(
            limits.try_acquire(ip("2001:db8:5::1")).unwrap_err(),
            "prefix"
        );
        held.push(limits.try_acquire(ip("2001:db9::1")).unwrap());

        for i in 0..5 {
            held.push(limits.try_acquire(ip(&format!("10.0.{i}.1"))).unwrap());
        }
        assert_eq!(limits.try_acquire(ip("10.0.9.1")).unwrap_err(), "total");
        assert_eq!(held.len(), 10);
        drop(held);

        // With the defaults, the /48s of one /32 get a quarter of the sessions
        let defaults = cfg();
        assert_eq!(defaults.max_prefix_sessions, defaults.max_sessions / 4);
        let limits = SessionLimits::new(&defaults);
        let mut slots = vec![];
        let mut refused = None;
        for i in 0..defaults.max_sessions {
            let network = i / defaults.max_client_sessions;
            let client = i % defaults.max_client_sessions;
            match limits.try_acquire(ip(&format!("2001:db8:{network:x}:{client:x}::1"))) {
                Ok(v) => slots.push(v),
                Err(e) => {
                    refused = Some(e);
                    break;
                }
            }
        }
        assert_eq!(refused, Some("prefix"));
        assert_eq!(slots.len(), defaults.max_prefix_sessions);
        assert!(limits.try_acquire(ip("2001:db9::1")).is_ok());
    }

    /// Connections past the limits are refused with a 421 reply & closed, while
    /// other clients are still served
    #[tokio::test]
    async fn test_connections_past_the_limits_are_refused() {
        let mut cfg = cfg();
        cfg.max_sessions = 4;
        cfg.max_network_sessions = 3;
        cfg.max_client_sessions = 2;
        let registry = Registry::new();
        let server = Server::new(loopback(), cfg, Metrics::new(&registry)).unwrap();
        let token = CancellationToken::new();

        // Connects to the server as if from `remote`
        let connect = async |remote: &str| {
            let client = TcpStream::connect(server.listen_addr).await.unwrap();
            let (stream, _) = server.listener.accept().await.unwrap();
            server
                .handle_connection(Ok((stream, remote.parse().unwrap())), &token)
                .await;
            client
        };

        let mut a1 = connect("10.0.0.1:1000").await;
        let mut a2 = connect("10.0.0.1:1001").await;
        let mut a3 = connect("10.0.0.1:1002").await;
        let mut b = connect("192.0.2.1:1000").await;

        assert_eq!(read_reply(&mut a1, GREETING.len()).await, GREETING);
        assert_eq!(read_reply(&mut a2, GREETING.len()).await, GREETING);
        // Read to the end: the connection is closed after the reply
        assert_eq!(
            read_reply(&mut a3, 4096).await,
            "421 4.7.0 mx.test.local Too many connections, try again later.\r\n"
        );
        assert_eq!(read_reply(&mut b, GREETING.len()).await, GREETING);

        let refused = registry
            .gather()
            .into_iter()
            .find(|x| x.name() == "smtp_sessions_refused")
            .unwrap();
        let labels = refused.get_metric()[0]
            .get_label()
            .iter()
            .map(|x| (x.name().to_string(), x.value().to_string()))
            .collect::<Vec<_>>();
        assert_eq!(
            labels,
            vec![
                ("ip_family".to_string(), "v4".to_string()),
                ("limit".to_string(), "client".to_string())
            ]
        );
        assert_eq!(refused.get_metric()[0].get_counter().value, Some(1.0));

        // A session that ends makes room for another one of the client
        a1.write_all(b"QUIT\r\n").await.unwrap();
        assert!(read_reply(&mut a1, 4096).await.starts_with("221"));
        for _ in 0..500 {
            if server.tracker.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(server.tracker.len(), 2);

        let mut a4 = connect("10.0.0.1:1003").await;
        assert_eq!(read_reply(&mut a4, GREETING.len()).await, GREETING);
    }

    /// The 421 reply doesn't wait for the reactor to report the new socket writable
    #[tokio::test]
    async fn test_refused_connection_gets_the_reply_before_any_readiness_event() {
        let mut cfg = cfg();
        cfg.max_client_sessions = 1;
        let server = Server::new(loopback(), cfg, metrics()).unwrap();
        let _slots = server.limits.try_acquire(ip("10.0.0.1")).unwrap();

        let mut client = TcpStream::connect(server.listen_addr).await.unwrap();
        let (stream, _) = server.listener.accept().await.unwrap();
        // Registered anew: the reactor reported nothing about it yet
        let stream = TcpStream::from_std(stream.into_std().unwrap()).unwrap();
        server
            .handle_connection(
                Ok((stream, "10.0.0.1:1000".parse().unwrap())),
                &CancellationToken::new(),
            )
            .await;

        assert_eq!(
            read_reply(&mut client, 4096).await,
            "421 4.7.0 mx.test.local Too many connections, try again later.\r\n"
        );
    }
}

mod backend_service;
mod handlers;
mod metrics;
mod models;
#[cfg(feature = "custom-domains-openapi")]
mod openapi;
pub mod router;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context, anyhow};
use axum::{
    Router,
    extract::{ConnectInfo, Request},
    middleware::{Next, from_fn},
    response::Response,
};
use base64::{Engine, prelude::BASE64_STANDARD};
use chacha20poly1305::Key;
use prometheus::Registry;
use tokio::fs;
use tokio_util::sync::CancellationToken;

use crate::{
    custom_domains::{
        base::{
            cli::CustomDomainsCli,
            types::{
                acme::AcmeClientConfig,
                cipher::CertificateCipher,
                validator::Validator,
                worker::{Worker, WorkerConfig, WorkerMetrics},
            },
        },
        client::CanisterClient,
    },
    dns::Options as DnsOptions,
    http::{middleware::RemoteAddr, server::conn::ConnInfo},
    ic_agent::{Agent, identity::Secp256k1Identity},
    reqwest,
    tls::acme::instant_acme::AccountCredentials,
};
use router::{RateLimitConfig, create_router};

/// Sets up everything required to run Custom Domains.
/// Returns Worker, Axum Router and a CanisterClient to access data.
pub async fn setup(
    cli: &CustomDomainsCli,
    dns_opts: DnsOptions,
    token: CancellationToken,
    hostname: &str,
    metrics_registry: Registry,
    rate_limiter_bypass_token: Option<String>,
) -> Result<(Vec<Worker>, Router, Arc<CanisterClient>), anyhow::Error> {
    let cipher = {
        let key = BASE64_STANDARD
            .decode(&cli.custom_domains_encryption_key)
            .context("unable to decode base64 encryption key")?;

        if key.len() != 32 {
            return Err(anyhow!("encryption key must be exactly 32 bytes long"));
        }

        let key = Key::from_slice(&key);
        let cipher = CertificateCipher::new(key, cli.custom_domains_encryption_mode);
        Arc::new(cipher)
    };

    let agent = {
        let key = fs::read(&cli.custom_domains_ic_identity)
            .await
            .context("unable to read identity from file")?;
        let identity =
            Secp256k1Identity::from_pem(key.as_slice()).context("failed to create IC identity")?;

        let client = reqwest::ClientBuilder::new()
            .resolve(
                &cli.custom_domains_ic_domain.to_string(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0),
            )
            .build()
            .context("unable to build Reqwest client")?;

        let agent = Agent::builder()
            .with_identity(identity)
            .with_url(format!("https://{}", cli.custom_domains_ic_domain))
            .with_arc_http_middleware(Arc::new(client))
            .build()?;

        if let Some(path) = &cli.custom_domains_ic_root_key {
            let root_key = fs::read(path).await.context("unable to read IC root key")?;
            agent.set_root_key(root_key);
        }

        agent
    };

    let validator = {
        Arc::new(
            Validator::new(
                cli.custom_domains_delegation_domain.clone(),
                cli.custom_domains_validation_domains.clone(),
                dns_opts.clone(),
            )
            .context("unable to create validator")?,
        )
    };

    let repository = Arc::new(CanisterClient::new(
        agent,
        cli.custom_domains_canister_id,
        cipher,
        cli.custom_domains_canister_poll_interval,
        cli.custom_domains_canister_refresh_interval,
        0,
        None,
    ));

    let acme_client = {
        let creds = fs::read(&cli.custom_domains_acme_account)
            .await
            .context("unable to read ACME credentials from disk")?;
        let creds: AccountCredentials =
            serde_json::from_slice(&creds).context("unable to parse ACME credentials as JSON")?;

        let cfg = AcmeClientConfig::new(cli.custom_domains_cloudflare_token.clone())
            .with_acme_url(cli.custom_domains_acme_url.clone())
            .with_credentials(creds)
            .with_cloudflare_url(cli.custom_domains_cloudflare_url.clone())
            .with_delegation_domain(cli.custom_domains_delegation_domain.to_string())
            .with_dns_options(dns_opts);

        Arc::new(cfg.build().await.context("unable to build ACME client")?)
    };

    let metrics = Arc::new(WorkerMetrics::new(&metrics_registry));
    let mut workers = vec![];

    for i in 0..cli.custom_domains_workers_count {
        let worker = Worker::new(
            format!("{hostname}-{i}"),
            repository.clone(),
            validator.clone(),
            acme_client.clone(),
            WorkerConfig::default(),
            metrics.clone(),
            token.clone(),
        );

        workers.push(worker);
    }

    // Throttle registrations per client IP, so that a single client can't fill the
    // registry with entries that are only cleaned up after UNREGISTERED_DOMAIN_EXPIRATION_TIME.
    // The rate limiter keys on the `RemoteAddr` request extension (set by the request-meta
    // middleware); without it, the connection's peer address is used, and only requests
    // without any known address share a single bucket, see `default_remote_addr`.
    let router = create_router(
        repository.clone(),
        validator,
        metrics_registry,
        RateLimitConfig {
            limit_create: Some(1),
            ..Default::default()
        },
        false,
        rate_limiter_bypass_token,
    )
    .layer(from_fn(default_remote_addr));

    Ok((workers, router, repository))
}

/// Gives requests without a client address (when the router isn't served behind the
/// request-meta middleware) the connection's peer address if known, or else a common one,
/// so that they are rate limited instead of being refused for lack of a rate-limiting key.
async fn default_remote_addr(mut request: Request, next: Next) -> Response {
    if request.extensions().get::<RemoteAddr>().is_none() {
        let extensions = request.extensions();
        let ip = extensions
            .get::<Arc<ConnInfo>>()
            .map(|conn| conn.remote_addr.ip())
            .or_else(|| {
                extensions
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|conn| conn.0.ip().to_canonical())
            })
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        request.extensions_mut().insert(RemoteAddr(ip));
    }

    next.run(request).await
}

#[cfg(test)]
mod test {
    use std::{path::PathBuf, str::FromStr, time::Duration};

    use base64::prelude::BASE64_URL_SAFE;
    use fqdn::FQDN;

    use super::*;
    use crate::{
        custom_domains::base::types::cipher::EncryptionMode, principal, reqwest::Url,
        tls::acme::AcmeUrl,
    };

    /// A CLI config whose file paths do not exist, so `setup()` can never reach
    /// the network: it fails on the first thing it needs from disk.
    fn cli(encryption_key: &str) -> CustomDomainsCli {
        CustomDomainsCli {
            custom_domains_ic_domain: FQDN::from_str("icp0.io").unwrap(),
            custom_domains_validation_domains: vec![FQDN::from_str("icp0.io").unwrap()],
            custom_domains_ic_identity: PathBuf::from("/nonexistent/ic-bn-lib-test/identity.pem"),
            custom_domains_ic_root_key: None,
            custom_domains_canister_id: principal!("rrkah-fqaaa-aaaaa-aaaaq-cai"),
            custom_domains_canister_poll_interval: Duration::from_secs(5),
            custom_domains_canister_refresh_interval: Duration::from_secs(300),
            custom_domains_cloudflare_url: Url::parse("http://127.0.0.1:1/").unwrap(),
            custom_domains_cloudflare_token: "token".to_string(),
            custom_domains_encryption_key: encryption_key.to_string(),
            custom_domains_encryption_mode: EncryptionMode::Legacy,
            custom_domains_delegation_domain: FQDN::from_str("icp2.io").unwrap(),
            custom_domains_acme_url: AcmeUrl::LetsEncryptStaging,
            custom_domains_acme_account: PathBuf::from("/nonexistent/ic-bn-lib-test/acme.json"),
            custom_domains_workers_count: 1,
        }
    }

    #[tokio::test]
    async fn test_requests_without_remote_addr_are_rate_limited_together() {
        use axum::{body::Body, http::StatusCode, routing::post};
        use tower::ServiceExt;

        use crate::http::middleware::rate_limiter::{NeverBypasser, layer_by_ip};

        let limiter = layer_by_ip(1, 2, StatusCode::TOO_MANY_REQUESTS, NeverBypasser).unwrap();
        let router = Router::new()
            .route("/", post(async || StatusCode::ACCEPTED).layer(limiter))
            .layer(from_fn(default_remote_addr));

        let send = |remote_addr: Option<IpAddr>, peer_addr: Option<IpAddr>| {
            let router = router.clone();
            async move {
                let mut request = Request::post("/").body(Body::empty()).unwrap();
                if let Some(ip) = remote_addr {
                    request.extensions_mut().insert(RemoteAddr(ip));
                }
                if let Some(ip) = peer_addr {
                    request.extensions_mut().insert(Arc::new(ConnInfo {
                        remote_addr: crate::network::Addr::Tcp(SocketAddr::new(ip, 4433)),
                        ..Default::default()
                    }));
                }
                router.oneshot(request).await.unwrap().status()
            }
        };

        // Requests without any client address share one bucket instead of failing
        assert_eq!(send(None, None).await, StatusCode::ACCEPTED);
        assert_eq!(send(None, None).await, StatusCode::ACCEPTED);
        assert_eq!(send(None, None).await, StatusCode::TOO_MANY_REQUESTS);

        // A known client address keeps its own bucket
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(send(Some(ip), None).await, StatusCode::ACCEPTED);

        // Without request metadata, the connection's peer address is used as the key
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(send(None, Some(peer)).await, StatusCode::ACCEPTED);
        assert_eq!(send(None, Some(peer)).await, StatusCode::ACCEPTED);
        assert_eq!(send(None, Some(peer)).await, StatusCode::TOO_MANY_REQUESTS);
        let other_peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        assert_eq!(send(None, Some(other_peer)).await, StatusCode::ACCEPTED);

        // ... also when it comes from Axum's `ConnectInfo`
        let send_connect_info = |ip: IpAddr| {
            let router = router.clone();
            async move {
                let mut request = Request::post("/").body(Body::empty()).unwrap();
                request
                    .extensions_mut()
                    .insert(ConnectInfo(SocketAddr::new(ip, 4433)));
                router.oneshot(request).await.unwrap().status()
            }
        };
        let axum_peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4));
        assert_eq!(send_connect_info(axum_peer).await, StatusCode::ACCEPTED);
        assert_eq!(send_connect_info(axum_peer).await, StatusCode::ACCEPTED);
        assert_eq!(
            send_connect_info(axum_peer).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        let other_axum_peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5));
        assert_eq!(
            send_connect_info(other_axum_peer).await,
            StatusCode::ACCEPTED
        );
    }

    async fn setup_err(encryption_key: &str) -> String {
        let err = setup(
            &cli(encryption_key),
            DnsOptions::simple(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], 53),
            CancellationToken::new(),
            "test-host",
            Registry::new(),
            None,
        )
        .await;

        match err {
            Ok(_) => panic!("setup() was expected to fail"),
            Err(e) => e.to_string(),
        }
    }

    #[tokio::test]
    async fn setup_rejects_an_unparseable_base64_encryption_key() {
        assert_eq!(
            setup_err("this is not base64!").await,
            "unable to decode base64 encryption key"
        );
    }

    #[tokio::test]
    async fn setup_rejects_encryption_keys_that_are_not_exactly_32_bytes() {
        // Boundary: 31 and 33 bytes are both rejected, and so is an empty key
        // (which is valid base64 for zero bytes).
        for len in [0usize, 1, 31, 33, 64] {
            let key = BASE64_STANDARD.encode(vec![0x42; len]);
            assert_eq!(
                setup_err(&key).await,
                "encryption key must be exactly 32 bytes long",
                "key of {len} bytes should have been rejected"
            );
        }
    }

    #[tokio::test]
    async fn setup_accepts_a_32_byte_key_and_then_fails_on_the_missing_identity() {
        // Proves the 32-byte boundary is inclusive: the key check passes and the
        // next step (reading the IC identity from disk) is what fails.
        let key = BASE64_STANDARD.encode([0x42; 32]);
        assert_eq!(setup_err(&key).await, "unable to read identity from file");
    }

    #[tokio::test]
    async fn setup_requires_the_standard_base64_alphabet() {
        // The key is decoded with `BASE64_STANDARD`, so the URL-safe alphabet and any
        // embedded whitespace are rejected even when the decoded byte count would be right.
        let key = [0xFF_u8; 32];
        let url_safe = BASE64_URL_SAFE.encode(key);
        assert!(url_safe.contains('_'), "expected '_' in {url_safe}");

        assert_eq!(
            setup_err(&url_safe).await,
            "unable to decode base64 encryption key"
        );

        let mut with_newline = BASE64_STANDARD.encode(key);
        with_newline.insert(4, '\n');
        assert_eq!(
            setup_err(&with_newline).await,
            "unable to decode base64 encryption key"
        );

        // The very same 32 bytes in the standard alphabet get past the key check.
        assert_eq!(
            setup_err(&BASE64_STANDARD.encode(key)).await,
            "unable to read identity from file"
        );
    }
}

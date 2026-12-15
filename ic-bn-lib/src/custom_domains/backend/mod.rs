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
use axum::Router;
use base64::{Engine, prelude::BASE64_STANDARD};
use chacha20poly1305::Key;
use prometheus::Registry;
use tokio::fs;
use tokio_util::sync::CancellationToken;

use crate::{
    custom_domains::{
        base::{
            cli::CustomDomainsCli,
            traits::{repository::Repository, validation::ValidatesDomains},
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
    ic_agent::{Agent, identity::Secp256k1Identity},
    reqwest,
    tls::acme::instant_acme::AccountCredentials,
};
use router::{RateLimitConfig, create_router};

/// Sets up everything required to run Custom Domains.
/// Returns Worker, Axum Router and a CanisterClient to access data.
///
/// Every API route of the Router is rate limited per client IP (see the `custom_domains_rate_limit_*`
/// options), so requests must carry the `RemoteAddr` extension, e.g. by serving the Router behind
/// the `request_meta` middleware. Requests without it are rejected with 500, unless they carry
/// the rate limiter bypass token.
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

        let key = <&Key>::try_from(key.as_slice())
            .map_err(|_| anyhow!("encryption key must be exactly 32 bytes long"))?;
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

    let repository = Arc::new(
        CanisterClient::new(
            agent,
            cli.custom_domains_canister_id,
            cipher,
            cli.custom_domains_canister_poll_interval,
            cli.custom_domains_canister_refresh_interval,
            0,
            None,
        )
        .with_min_download_interval(cli.custom_domains_canister_min_download_interval),
    );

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
            .with_dns_options(dns_opts.clone());

        Arc::new(cfg.build().await.context("unable to build ACME client")?)
    };

    let validator = {
        Arc::new(
            Validator::new(
                cli.custom_domains_delegation_domain.clone(),
                cli.custom_domains_validation_domains.clone(),
                dns_opts,
            )
            .context("unable to create validator")?
            .with_caa_issuers(cli.acme_caa_issuers(acme_client.account_id()))
            .with_caa_account_uri(Some(acme_client.account_id().to_string())),
        )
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

    let router = build_router(
        cli,
        repository.clone(),
        validator,
        metrics_registry,
        rate_limiter_bypass_token,
    );

    Ok((workers, router, repository))
}

/// Builds the API router of `setup()`, with every route rate limited as configured on the CLI
fn build_router(
    cli: &CustomDomainsCli,
    repository: Arc<dyn Repository>,
    validator: Arc<dyn ValidatesDomains>,
    metrics_registry: Registry,
    rate_limiter_bypass_token: Option<String>,
) -> Router {
    create_router(
        repository,
        validator,
        metrics_registry,
        rate_limits(cli),
        false,
        rate_limiter_bypass_token,
    )
}

/// Per-client-IP rate limits for every API route, as configured on the CLI
const fn rate_limits(cli: &CustomDomainsCli) -> RateLimitConfig {
    RateLimitConfig {
        limit_get: Some(cli.custom_domains_rate_limit_get),
        limit_create: Some(cli.custom_domains_rate_limit_create),
        limit_patch: Some(cli.custom_domains_rate_limit_update),
        limit_delete: Some(cli.custom_domains_rate_limit_delete),
        limit_validate: Some(cli.custom_domains_rate_limit_validate),
    }
}

#[cfg(test)]
mod test {
    use std::{path::PathBuf, str::FromStr, time::Duration};

    use base64::prelude::BASE64_URL_SAFE;
    use fqdn::FQDN;

    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::{Service, ServiceExt};

    use super::*;
    use crate::{
        custom_domains::base::{
            traits::{
                repository::MockRepository,
                validation::{MockValidatesDomains, ValidationError},
            },
            types::cipher::EncryptionMode,
        },
        http::middleware::RemoteAddr,
        principal,
        reqwest::Url,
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
            custom_domains_canister_min_download_interval: Duration::from_secs(30),
            custom_domains_cloudflare_url: Url::parse("http://127.0.0.1:1/").unwrap(),
            custom_domains_cloudflare_token: "token".to_string(),
            custom_domains_encryption_key: encryption_key.to_string(),
            custom_domains_encryption_mode: EncryptionMode::Legacy,
            custom_domains_delegation_domain: FQDN::from_str("icp2.io").unwrap(),
            custom_domains_acme_url: AcmeUrl::LetsEncryptStaging,
            custom_domains_acme_account: PathBuf::from("/nonexistent/ic-bn-lib-test/acme.json"),
            custom_domains_acme_caa_issuers: None,
            custom_domains_workers_count: 1,
            custom_domains_rate_limit_get: 5,
            custom_domains_rate_limit_create: 1,
            custom_domains_rate_limit_update: 1,
            custom_domains_rate_limit_delete: 1,
            custom_domains_rate_limit_validate: 1,
        }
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

    #[tokio::test]
    async fn setup_rate_limits_every_route_per_client_ip() {
        let mut cli = cli("");
        // The slowest refill (one token per second) leaves slow runners ample time per burst
        cli.custom_domains_rate_limit_get = 1;
        let burst = |limit: u32| 2 * limit as usize;
        let (get, create, update, delete, validate) = (
            burst(cli.custom_domains_rate_limit_get),
            burst(cli.custom_domains_rate_limit_create),
            burst(cli.custom_domains_rate_limit_update),
            burst(cli.custom_domains_rate_limit_delete),
            burst(cli.custom_domains_rate_limit_validate),
        );

        // Only requests within the burst may reach the handlers. Validation fails, so no task
        // is ever submitted.
        let invalid = || ValidationError::ExistingDnsTxtCanisterId { src: String::new() };
        let mut validator = MockValidatesDomains::new();
        validator
            .expect_validate()
            .times(create + update + validate)
            .returning(move |_| Box::pin(async move { Err(invalid()) }));
        validator
            .expect_validate_deletion()
            .times(delete)
            .returning(move |_| Box::pin(async move { Err(invalid()) }));
        let mut repository = MockRepository::new();
        repository
            .expect_get_domain_status()
            .times(get)
            .returning(|_| Box::pin(async { Ok(None) }));
        repository.expect_try_add_task().never();

        let mut router = build_router(
            &cli,
            Arc::new(repository),
            Arc::new(validator),
            Registry::new(),
            None,
        )
        .into_service();

        let client = RemoteAddr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        for (method, uri, burst) in [
            ("GET", "/v1/example.org", get),
            ("POST", "/v1/example.org", create),
            ("PATCH", "/v1/example.org", update),
            ("DELETE", "/v1/example.org", delete),
            ("GET", "/v1/example.org/validate", validate),
        ] {
            for i in 0..=burst {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .extension(client)
                    .body(Body::empty())
                    .unwrap();
                let status = router
                    .ready()
                    .await
                    .unwrap()
                    .call(request)
                    .await
                    .unwrap()
                    .status();

                assert_eq!(
                    status == StatusCode::TOO_MANY_REQUESTS,
                    i == burst,
                    "{method} {uri} request #{i} got {status}"
                );
            }
        }
    }

    #[test]
    fn rate_limits_map_every_option_to_its_route() {
        let mut cli = cli("");
        cli.custom_domains_rate_limit_get = 11;
        cli.custom_domains_rate_limit_create = 12;
        cli.custom_domains_rate_limit_update = 13;
        cli.custom_domains_rate_limit_delete = 14;
        cli.custom_domains_rate_limit_validate = 15;

        let limits = rate_limits(&cli);

        assert_eq!(limits.limit_get, Some(11));
        assert_eq!(limits.limit_create, Some(12));
        assert_eq!(limits.limit_patch, Some(13));
        assert_eq!(limits.limit_delete, Some(14));
        assert_eq!(limits.limit_validate, Some(15));
    }
}

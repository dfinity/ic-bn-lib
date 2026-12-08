pub mod cloudflare;
pub mod ic_dns_lb;

use std::{
    path::PathBuf,
    str::FromStr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Error, anyhow};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use core::fmt;
use derive_new::new;
use fqdn::FQDN;
use hickory_proto::rr::RecordType;
use instant_acme::{AccountCredentials, HttpClient as AcmeHttpClientTrait};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use strum_macros::{Display, EnumString};
use tokio::fs;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{
    RetryError,
    dns::resolvers::{CloneableHyperDnsResolver, Resolves},
    http::client::ClientOptions,
    retry_async,
    tasks::Run,
    tls::{
        acme::{
            AcmeCertificateClient as _, AcmeUrl, Record, TokenManager,
            client::{Client, ClientBuilder},
            private_files::{check_writable_dir, ensure_private_dir, read_private, write_private},
        },
        extract_sans, pem_convert_to_rustls_single, sni_matches,
    },
};

const ACME_RECORD: &str = "_acme-challenge";
const FILE_CERT: &str = "cert.pem";

// 60s is the lowest possible Cloudflare TTL
const TTL: u32 = 60;

/// ACME trait to manage DNS entries
#[async_trait]
pub trait DnsManager: Sync + Send {
    async fn create(
        &self,
        zone: &str,
        name: &str,
        record: Record,
        ttl: u32,
    ) -> Result<(), anyhow::Error>;

    async fn delete(&self, zone: &str, name: &str, record: &Record) -> Result<(), anyhow::Error>;
}

/// Manages ACME tokens using DNS.
/// It creates `_acme-challenge` TXT records and verifies
/// if they can be resolved using the provided resolver.
#[derive(new)]
pub struct TokenManagerDns {
    resolver: Arc<dyn Resolves>,
    manager: Arc<dyn DnsManager>,
    delegation_domain: Option<String>,
}

impl TokenManagerDns {
    /// Picks the correct zone to work on depending on if we work with a delegation domain
    fn pick_zone(&self, zone: &str) -> String {
        self.delegation_domain
            .as_ref()
            .map_or_else(|| zone.to_string(), |v| v.clone())
    }

    /// Picks the correct record to work on depending on if we work with a delegation domain
    fn pick_record(&self, zone: &str) -> String {
        self.delegation_domain.as_ref().map_or_else(
            || ACME_RECORD.to_string(),
            |_| format!("{ACME_RECORD}.{zone}"),
        )
    }
}

#[async_trait]
impl TokenManager for TokenManagerDns {
    async fn verify(&self, zone: &str, token: &str) -> Result<(), Error> {
        // Try to resolve the hostname with backoff and verify that the record is there and correct.
        // Retry for up to double the DNS TTL.

        let host = format!("{}.{}", self.pick_record(zone), self.pick_zone(zone));

        retry_async! {
        async {
            self.resolver.flush_cache();

            // Get all TXT records for given hostname
            let records = self
                .resolver
                .resolve(RecordType::TXT, &host)
                .await
                .map_err(|e| RetryError::Transient(e.into()))?;

            // See if any of them matches given token
            records
                .iter()
                .find(|&x| x.record_type() == RecordType::TXT && x.data.to_string() == token)
                .ok_or_else(|| RetryError::Transient(anyhow!("requested record not found")))?;

            Ok(())
        }, Duration::from_secs(2 * TTL as u64)}
    }

    async fn set(&self, zone: &str, token: &str) -> Result<(), Error> {
        self.manager
            .create(
                &self.pick_zone(zone),
                &self.pick_record(zone),
                Record::Txt(token.into()),
                TTL,
            )
            .await
    }

    async fn unset(&self, zone: &str, token: &str) -> Result<(), Error> {
        self.manager
            .delete(
                &self.pick_zone(zone),
                &self.pick_record(zone),
                &Record::Txt(token.into()),
            )
            .await
    }
}

#[derive(Debug, Clone, Display, EnumString, PartialEq, Eq)]
pub enum Validity {
    Missing,
    Expires,
    SANMismatch,
    Valid,
}

#[derive(Debug, Clone, Display, EnumString, PartialEq, Eq)]
pub enum RefreshResult {
    StillValid,
    Refreshed,
}

pub struct AcmeDns {
    client: Arc<Client>,
    path: PathBuf,
    domains: Vec<FQDN>,
    names: Vec<String>,
    wildcard: bool,
    renew_before: Duration,
    cert: ArcSwapOption<CertifiedKey>,
}

pub struct Opts {
    pub acme_url: AcmeUrl,
    pub path: PathBuf,
    pub domains: Vec<FQDN>,
    pub wildcard: bool,
    pub contact: String,
    pub renew_before: Duration,
    pub account_credentials: Option<AccountCredentials>,
    pub token_manager: Arc<dyn TokenManager>,
}

impl AcmeDns {
    /// Create a new [`AcmeDns`] client from provided HTTP options & resolver
    pub async fn new_with_http_opts<R: CloneableHyperDnsResolver>(
        opts: Opts,
        http_opts: ClientOptions,
        resolver: R,
    ) -> Result<Self, Error> {
        let acme_client_builder = ClientBuilder::new_with_http_opts(http_opts, resolver);
        Self::new(opts, acme_client_builder).await
    }

    /// Create a new [`AcmeDns`] client from a provided HTTP client
    pub async fn new_with_http_client(
        opts: Opts,
        http_client: Box<dyn AcmeHttpClientTrait>,
    ) -> Result<Self, Error> {
        let acme_client_builder = ClientBuilder::new(http_client);
        Self::new(opts, acme_client_builder).await
    }

    /// Create a new [`AcmeDns`] client from a provided Acme client builder
    pub async fn new(opts: Opts, mut builder: ClientBuilder) -> Result<Self, Error> {
        builder = builder
            .with_acme_url(opts.acme_url)
            .with_token_manager(opts.token_manager);
        let account_path = opts.path.join("account.json");

        // Make sure that the directory where we store the private keys exists.
        // It might be read-only: the account & certificate stored in it can still be used,
        // and it's checked whether new ones can be stored before they're created.
        ensure_private_dir(opts.path.clone())
            .await
            .context("unable to prepare the ACME cache directory")?;

        // Generate a list of identifiers for a certificate
        let mut names = opts
            .domains
            .clone()
            .into_iter()
            .flat_map(|x| {
                let x = x.to_string();
                let mut out = vec![x.clone()];
                if opts.wildcard {
                    out.push(format!("*.{x}"));
                }
                out.into_iter()
            })
            .collect::<Vec<_>>();
        names.sort();

        // If creds were provided - use them
        if let Some(v) = opts.account_credentials {
            builder = builder
                .load_account(v)
                .await
                .context("unable to load ACME account")?;
        } else if fs::try_exists(&account_path)
            .await
            .context("unable to check account.json existence")?
        {
            let js = read_private(account_path)
                .await
                .context("unable to read account.json")?;

            // Otherwise first try to load them from file
            let creds: AccountCredentials = serde_json::from_slice(&js)
                .context("unable to parse ACME account credentials from JSON")?;

            builder = builder
                .load_account(creds)
                .await
                .context("unable to load ACME account")?;
        } else {
            // Finally just create a new account, if it can be stored
            check_writable_dir(opts.path.clone())
                .await
                .context("unable to store a new ACME account")?;

            let (builder2, creds) = builder
                .create_account(&opts.contact)
                .await
                .context("unable to create ACME account")?;
            builder = builder2;

            // Save the credentials to file
            let creds = serde_json::to_vec_pretty(&creds)
                .context("unable to serialize ACME credentials to JSON")?;
            write_private(account_path, creds)
                .await
                .context("unable to save ACME credentials to file")?;
        }

        let client = Arc::new(
            builder
                .build()
                .await
                .context("unable to create ACME client")?,
        );

        Ok(Self {
            client,
            path: opts.path,
            domains: opts.domains,
            names,
            wildcard: opts.wildcard,
            renew_before: opts.renew_before,
            cert: ArcSwapOption::empty(),
        })
    }

    /// Loads the certificates from files into storage
    async fn load(&self) -> Result<(), Error> {
        let cert_and_key = read_private(self.path.join(FILE_CERT))
            .await
            .context("unable to read cert")?;

        let ckey = pem_convert_to_rustls_single(&cert_and_key)
            .context("unable to convert certificate to Rustls format")?;

        self.cert.store(Some(Arc::new(ckey)));
        Ok(())
    }

    /// Checks if the certificate in the storage (if any) is still valid and issued for our domains
    pub async fn is_valid(&self) -> Result<Validity, Error> {
        let Some(ckey) = self.cert.load_full() else {
            return Ok(Validity::Missing);
        };

        if ckey.cert.is_empty() {
            return Ok(Validity::Missing);
        }

        let cert = X509Certificate::from_der(ckey.cert[0].as_ref())
            .context("Unable to parse DER-encoded certificate")?
            .1;

        // Check if it's time to renew
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let left = (cert.validity().not_after.timestamp() as u64).saturating_sub(now);
        if left < self.renew_before.as_secs() {
            return Ok(Validity::Expires);
        }

        // Check if cert's SANs match the domains that we have
        let mut sans = extract_sans(&cert)?;
        sans.sort();
        if sans != self.names {
            return Ok(Validity::SANMismatch);
        }

        Ok(Validity::Valid)
    }

    /// Checks if certificate is still valid & reissues if needed
    async fn refresh(&self) -> Result<RefreshResult, Error> {
        // Try to load certificate from disk first
        if self.cert.load_full().is_none() {
            let _ = self.load().await;
        }

        let validity = self.is_valid().await.context("unable to check validity")?;
        if validity == Validity::Valid {
            debug!("ACME-DNS: Certificate is still valid");
            return Ok(RefreshResult::StillValid);
        }

        debug!("ACME-DNS: Certificate validity is '{validity}', renewing");

        // Do not issue a certificate that can't be stored
        check_writable_dir(self.path.clone())
            .await
            .context("unable to store a new certificate")?;

        let cert = self
            .client
            .issue(self.names.clone(), None)
            .await
            .context("unable to issue a certificate")?;

        let cert_and_key = [cert.cert, cert.key].concat();
        write_private(self.path.join(FILE_CERT), cert_and_key)
            .await
            .context("unable to store certificate")?;

        self.load()
            .await
            .context("unable to load certificate from disk")?;

        Ok(RefreshResult::Refreshed)
    }
}

impl fmt::Debug for AcmeDns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AcmeDns")
    }
}

/// Implement certificate resolving for Rustls
impl ResolvesServerCert for AcmeDns {
    fn resolve(&self, ch: ClientHello) -> Option<Arc<CertifiedKey>> {
        let sni = FQDN::from_str(ch.server_name()?).ok()?;
        // Make sure SNI matches our domains
        sni_matches(&sni, &self.domains, self.wildcard).then_some(self.cert.load_full())?
    }
}

#[async_trait]
impl Run for AcmeDns {
    async fn run(&self, _: CancellationToken) -> Result<(), Error> {
        let result = self
            .refresh()
            .await
            .context("unable to refresh")
            .map(|_| ());

        // An issuance can leave removing its challenges to the background. Once this returns,
        // the task may get stopped and the runtime shut down, which would abandon that. So wait
        // for it: it's immediate unless a certificate was just issued.
        self.client.wait_for_cleanup().await;

        result
    }
}

#[cfg(test)]
mod test {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use fqdn::fqdn;
    use tempfile::tempdir;

    use super::*;
    use crate::{
        tasks::TaskManager,
        tests::pebble::{Env, dns::TokenManagerPebble},
        tls::{
            acme::client::{
                HttpClient,
                test::{CA, MockCa, MockTokenManager, Stall, sorted},
            },
            extract_sans_der,
        },
    };

    /// A refresh can leave removing the challenges to the background, after the issuance
    /// returned. Stopping the task right after must not abandon that.
    #[tokio::test]
    async fn test_acme_dns_stop_waits_for_challenge_cleanup() {
        let dir = tempdir().unwrap();
        // Removing a challenge takes longer than the issuance waits for it
        let token_manager = Arc::new(
            MockTokenManager::new(2, Arc::default()).with_unset_delay(Duration::from_secs(1)),
        );
        let builder = ClientBuilder::new(Box::new(MockCa::new(Stall::Never, Arc::default())))
            .with_cleanup_wait(Duration::from_millis(100));

        let opts = Opts {
            acme_url: AcmeUrl::Custom(format!("{CA}/dir").parse().unwrap()),
            path: dir.path().join("acme"),
            domains: vec![fqdn!("foo.test")],
            contact: "foo@bar.com".into(),
            wildcard: true,
            renew_before: Duration::from_secs(30),
            account_credentials: None,
            token_manager: token_manager.clone(),
        };
        let acme_dns = Arc::new(AcmeDns::new(opts, builder).await.unwrap());

        let mut tasks = TaskManager::new();
        tasks.add_interval("acme_dns", acme_dns, Duration::from_secs(3600));
        tasks.start();

        // Stop while the certificate is being issued
        tokio::time::timeout(Duration::from_secs(5), async {
            while token_manager.set.lock().unwrap().len() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the certificate must be issued");
        tokio::time::timeout(Duration::from_secs(10), tasks.stop())
            .await
            .expect("the task must stop");

        assert_eq!(sorted(&token_manager.unset), sorted(&token_manager.set));
        assert!(token_manager.records.lock().unwrap().is_empty());
    }

    /// Test helpers shared across the `dns` module's submodules (e.g. `cloudflare`,
    /// `ic_dns_lb`) for mocking out DNS provider HTTP APIs.
    pub mod support {
        use std::net::SocketAddr;

        use axum::{
            Router,
            http::{HeaderMap, header::AUTHORIZATION},
        };
        use axum_server::tls_rustls::RustlsConfig;
        use url::Url;

        use crate::tests::{TEST_CERT_1, TEST_KEY_1};

        /// Installs the process-level rustls `CryptoProvider` required by rustls 0.23+.
        /// Idempotent, so it's safe to call at the start of every test.
        pub fn install_crypto_provider() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }

        /// Checks an `Authorization` header against an expected bearer token.
        pub fn check_bearer_auth(headers: &HeaderMap, expected_token: &str) -> bool {
            headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == format!("Bearer {expected_token}"))
        }

        /// Builds a `reqwest::Client` that accepts the self-signed test certificate used by
        /// `spawn_https_mock_server`.
        pub fn insecure_http_client() -> reqwest::Client {
            reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                // Sometimes the connection is torn down during a request execution
                // and that causes test flakiness. Setting 0 here disables idle connections
                // and forces it to open a new one for each request.
                .pool_max_idle_per_host(0)
                .build()
                .unwrap()
        }

        /// Spawns a server that accepts connections, but never answers, and returns its base URL
        pub async fn spawn_silent_server() -> Url {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            tokio::spawn(async move {
                while let Ok((s, _)) = listener.accept().await {
                    // Keep the connection open, but silent
                    tokio::spawn(async move {
                        let _s = s;
                        std::future::pending::<()>().await;
                    });
                }
            });

            format!("http://{addr}/").parse().unwrap()
        }

        /// Spawns `router` behind HTTPS on a random loopback port using the shared test
        /// certificate, and returns its base URL.
        pub async fn spawn_https_mock_server(router: Router) -> Url {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr: SocketAddr = listener.local_addr().unwrap();

            let config = RustlsConfig::from_pem(
                TEST_CERT_1.as_bytes().to_vec(),
                TEST_KEY_1.as_bytes().to_vec(),
            )
            .await
            .unwrap();

            tokio::spawn(async move {
                axum_server::from_tcp_rustls(listener, config)
                    .unwrap()
                    .serve(router.into_make_service())
                    .await
                    .unwrap();
            });

            format!("https://{addr}/").parse().unwrap()
        }
    }

    #[ignore]
    #[tokio::test]
    async fn test_acme_dns() {
        support::install_crypto_provider();
        let pebble_env = Env::new().await;
        let dir = tempdir().unwrap();

        let token_manager = Arc::new(TokenManagerPebble::new(
            format!("http://{}", pebble_env.addr_dns_management())
                .parse()
                .unwrap(),
        ));

        let resolver = pebble_env.resolver();
        let token_manager_dns = Arc::new(TokenManagerDns::new(resolver, token_manager, None));

        let opts = || Opts {
            acme_url: AcmeUrl::Custom(
                format!("https://{}/dir", pebble_env.addr_acme())
                    .parse()
                    .unwrap(),
            ),
            // Directory is created by the library
            path: dir.path().join("acme"),
            domains: vec![fqdn!("foo")],
            contact: "foo@bar.com".into(),
            wildcard: true,
            renew_before: Duration::from_secs(30),
            account_credentials: None,
            token_manager: token_manager_dns.clone(),
        };

        let acme_dns =
            AcmeDns::new_with_http_client(opts(), Box::new(HttpClient::default_insecure()))
                .await
                .unwrap();
        assert_eq!(acme_dns.refresh().await.unwrap(), RefreshResult::Refreshed);
        let cert = acme_dns.cert.load_full().unwrap();
        let mut sans = extract_sans_der(cert.end_entity_cert().unwrap()).unwrap();
        sans.sort();
        assert_eq!(sans, vec!["*.foo", "foo"]);

        // Directory & files with the private keys must be accessible only by the owner
        for f in ["", FILE_CERT, "account.json"] {
            let mode = std::fs::metadata(dir.path().join("acme").join(f))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{f}: {mode:o}");
        }

        assert_eq!(acme_dns.refresh().await.unwrap(), RefreshResult::StillValid);
        let cert = acme_dns.cert.load_full().unwrap();
        let mut sans = extract_sans_der(cert.end_entity_cert().unwrap()).unwrap();
        sans.sort();
        assert_eq!(sans, vec!["*.foo", "foo"]);

        // With a read-only directory the stored account & certificate are still used,
        // but a new certificate is not issued since it can't be stored (root can write anyway)
        if std::fs::metadata(dir.path()).unwrap().uid() != 0 {
            let path = dir.path().join("acme");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();

            let res = async {
                let mut acme_dns =
                    AcmeDns::new_with_http_client(opts(), Box::new(HttpClient::default_insecure()))
                        .await?;
                let still_valid = acme_dns.refresh().await?;
                // Make it time to renew
                acme_dns.renew_before = Duration::from_secs(u32::MAX.into());
                Ok::<_, Error>((still_valid, acme_dns.refresh().await))
            }
            .await;

            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            let (still_valid, renewed) = res.unwrap();
            assert_eq!(still_valid, RefreshResult::StillValid);
            let err = format!("{:#}", renewed.unwrap_err());
            assert!(
                err.contains("unable to store a new certificate") && err.contains("writable"),
                "{err}"
            );
        }
    }
}

use std::{io, path::PathBuf, sync::Arc};

use anyhow::Error;
use async_trait::async_trait;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use futures::StreamExt;
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_acme::{
    AccountCache, AcmeConfig, AcmeState, CertCache, ResolvesServerCertAcme,
    futures_rustls::rustls::ClientConfig,
};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::{
    tasks::Run,
    tls::acme::{
        AcmeUrl,
        private_files::{ensure_private_dir, read_private, write_private},
    },
};

/// Directory-based certificate & account cache.
///
/// It uses the same file names as `rustls_acme::caches::DirCache` (so existing caches
/// remain usable), but makes sure that the directory & the files that contain the private keys
/// are accessible only by the owner, regardless of the process umask.
struct PrivateDirCache(PathBuf);

impl PrivateDirCache {
    /// Generates the file name in the same way as `DirCache` does
    fn file_name(prefix: &str, items: &[String], directory_url: &str) -> String {
        let mut hasher = Sha256::new();
        for x in items {
            hasher.update(x.as_bytes());
            hasher.update([0]);
        }
        hasher.update(directory_url.as_bytes());

        format!(
            "{prefix}{}",
            BASE64_URL_SAFE_NO_PAD.encode(hasher.finalize())
        )
    }

    fn cert_file_name(domains: &[String], directory_url: &str) -> String {
        Self::file_name("cached_cert_", domains, directory_url)
    }

    fn account_file_name(contact: &[String], directory_url: &str) -> String {
        Self::file_name("cached_account_", contact, directory_url)
    }

    async fn read(&self, file_name: String) -> Result<Option<Vec<u8>>, io::Error> {
        // A directory where new files can't be stored must not prevent loading the stored ones,
        // otherwise the certificates & accounts would be needlessly issued & created again
        if let Err(e) = ensure_private_dir(self.0.clone()).await {
            warn!("ACME-ALPN: cache directory: {e}");
        }

        match read_private(self.0.join(file_name)).await {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn write(&self, file_name: String, data: &[u8]) -> Result<(), io::Error> {
        ensure_private_dir(self.0.clone()).await?;
        write_private(self.0.join(file_name), data.to_vec()).await
    }
}

#[async_trait]
impl CertCache for PrivateDirCache {
    type EC = io::Error;

    async fn load_cert(
        &self,
        domains: &[String],
        directory_url: &str,
    ) -> Result<Option<Vec<u8>>, Self::EC> {
        self.read(Self::cert_file_name(domains, directory_url))
            .await
    }

    async fn store_cert(
        &self,
        domains: &[String],
        directory_url: &str,
        cert: &[u8],
    ) -> Result<(), Self::EC> {
        self.write(Self::cert_file_name(domains, directory_url), cert)
            .await
    }
}

#[async_trait]
impl AccountCache for PrivateDirCache {
    type EA = io::Error;

    async fn load_account(
        &self,
        contact: &[String],
        directory_url: &str,
    ) -> Result<Option<Vec<u8>>, Self::EA> {
        self.read(Self::account_file_name(contact, directory_url))
            .await
    }

    async fn store_account(
        &self,
        contact: &[String],
        directory_url: &str,
        account: &[u8],
    ) -> Result<(), Self::EA> {
        self.write(Self::account_file_name(contact, directory_url), account)
            .await
    }
}

/// Simple AccountCache implementation that just gives out a predefined account.
/// Store is a noop.
struct StubAccountCache(Vec<u8>);

#[async_trait]
impl AccountCache for StubAccountCache {
    type EA = std::io::Error;

    async fn load_account(
        &self,
        _contact: &[String],
        _directory_url: &str,
    ) -> Result<Option<Vec<u8>>, Self::EA> {
        Ok(Some(self.0.clone()))
    }

    async fn store_account(
        &self,
        _contact: &[String],
        _directory_url: &str,
        _account: &[u8],
    ) -> Result<(), Self::EA> {
        Ok(())
    }
}

#[derive(derive_new::new)]
pub struct Opts {
    pub acme_url: AcmeUrl,
    pub domains: Vec<String>,
    pub contact: String,
    pub cache_path: PathBuf,
    pub account_credentials: Option<Vec<u8>>,
    pub tls_config: Option<ClientConfig>,
}

/// ACME client that obtains certificates using TLS-ALPN-01 challenge.
/// Must be used as a rustls certificate resolver.
#[derive(Debug)]
pub struct AcmeAlpn(
    Mutex<AcmeState<io::Error, io::Error>>,
    Arc<ResolvesServerCertAcme>,
);

impl AcmeAlpn {
    pub fn new(opts: Opts) -> Self {
        let state = if let Some(v) = opts.tls_config {
            AcmeConfig::new_with_client_config(opts.domains, Arc::new(v))
        } else {
            AcmeConfig::new(opts.domains)
        }
        .contact_push(format!("mailto:{}", opts.contact))
        .directory(opts.acme_url.to_string());

        let cert_cache = PrivateDirCache(opts.cache_path);

        // If the credentials were provided - use a stub account cache
        let state = if let Some(v) = opts.account_credentials {
            state.cache_compose(cert_cache, StubAccountCache(v))
        } else {
            state.cache(cert_cache)
        }
        .state();

        let cert_resolver = state.resolver();
        Self(Mutex::new(state), cert_resolver)
    }
}

impl ResolvesServerCert for AcmeAlpn {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.1.resolve(client_hello)
    }
}

#[allow(clippy::significant_drop_tightening)]
#[async_trait]
impl Run for AcmeAlpn {
    async fn run(&self, token: CancellationToken) -> Result<(), Error> {
        // Tokio Mutex here is just to make it Send+Sync
        let mut state = self.0.lock().await;

        warn!("ACME-ALPN: started");
        loop {
            tokio::select! {
                biased; // Poll top-down

                () = token.cancelled() => {
                    warn!("ACME-ALPN: exiting");
                    return Ok(());
                },

                // Kick the ACME process forward
                x = state.next() => {
                    match x {
                        Some(Ok(v)) => warn!("ACME-ALPN: success: {v:?}"),
                        Some(Err(e)) => warn!("ACME-ALPN: error: {e:#}"),
                        _ => warn!("ACME-ALPN: unexpected None"),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::{str::FromStr, time::Duration};

    use super::*;

    fn opts(url: &str, credentials: Option<Vec<u8>>) -> (tempfile::TempDir, Opts) {
        let dir = tempfile::tempdir().unwrap();

        let opts = Opts::new(
            AcmeUrl::from_str(url).unwrap(),
            vec!["foo.bar".to_string(), "baz.bar".to_string()],
            "admin@foo.bar".to_string(),
            dir.path().to_path_buf(),
            credentials,
            None,
        );

        (dir, opts)
    }

    #[tokio::test]
    async fn test_private_dir_cache() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use rustls_acme::caches::DirCache;

        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode();

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("cache");
        let cache = PrivateDirCache(path.clone());
        let dir_cache = DirCache::new(path.clone());

        let domains = vec!["foo.bar".to_string(), "baz.bar".to_string()];
        let contact = vec!["mailto:admin@foo.bar".to_string()];
        let url = "https://acme.foo/directory";

        // Nothing is cached yet & the directory is created owner-only
        assert_eq!(cache.load_cert(&domains, url).await.unwrap(), None);
        assert_eq!(cache.load_account(&contact, url).await.unwrap(), None);
        assert_eq!(mode(&path) & 0o077, 0);

        // What we store is owner-only & can be loaded by the DirCache, i.e. file names are the same
        cache.store_cert(&domains, url, b"cert1").await.unwrap();
        cache.store_account(&contact, url, b"acc1").await.unwrap();
        assert_eq!(
            dir_cache.load_cert(&domains, url).await.unwrap(),
            Some(b"cert1".to_vec())
        );
        assert_eq!(
            dir_cache.load_account(&contact, url).await.unwrap(),
            Some(b"acc1".to_vec())
        );

        let mut count = 0;
        for f in std::fs::read_dir(&path).unwrap() {
            assert_eq!(mode(&f.unwrap().path()) & 0o077, 0);
            count += 1;
        }
        assert_eq!(count, 2);

        // What was stored by the DirCache (e.g. by the older versions) can be loaded,
        // and its permissions are restricted to the owner
        dir_cache.store_cert(&domains, url, b"cert2").await.unwrap();
        dir_cache
            .store_account(&contact, url, b"acc2")
            .await
            .unwrap();
        for f in std::fs::read_dir(&path).unwrap() {
            std::fs::set_permissions(f.unwrap().path(), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }

        assert_eq!(
            cache.load_cert(&domains, url).await.unwrap(),
            Some(b"cert2".to_vec())
        );
        assert_eq!(
            cache.load_account(&contact, url).await.unwrap(),
            Some(b"acc2".to_vec())
        );
        for f in std::fs::read_dir(&path).unwrap() {
            assert_eq!(mode(&f.unwrap().path()) & 0o077, 0);
        }

        // Different domains, contacts & directory URLs use different files
        assert_eq!(cache.load_cert(&domains[..1], url).await.unwrap(), None);
        assert_eq!(
            cache.load_cert(&domains, "https://foo").await.unwrap(),
            None
        );
        assert_eq!(cache.load_account(&[], url).await.unwrap(), None);

        // Directory accessible by others still works (with a warning) & the files stay owner-only
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        cache.store_cert(&domains, url, b"cert3").await.unwrap();
        assert_eq!(
            cache.load_cert(&domains, url).await.unwrap(),
            Some(b"cert3".to_vec())
        );
        for f in std::fs::read_dir(&path).unwrap() {
            assert_eq!(mode(&f.unwrap().path()) & 0o077, 0);
        }

        // Directory where files can't be created: the stored ones can still be loaded (with a warning),
        // but storing fails (root can create files anyway)
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
        let loaded = cache.load_cert(&domains, url).await;
        let stored = cache.store_cert(&domains, url, b"cert4").await;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(loaded.unwrap(), Some(b"cert3".to_vec()));
        if std::fs::metadata(tmp.path()).unwrap().uid() != 0 {
            assert!(stored.is_err());
        }
    }

    #[tokio::test]
    async fn test_stub_account_cache() {
        let cache = StubAccountCache(vec![1, 2, 3]);

        // The predefined account is given out regardless of the arguments
        assert_eq!(
            cache.load_account(&[], "").await.unwrap(),
            Some(vec![1, 2, 3])
        );
        assert_eq!(
            cache
                .load_account(
                    &["mailto:admin@foo.bar".to_string()],
                    "https://acme.foo/directory"
                )
                .await
                .unwrap(),
            Some(vec![1, 2, 3])
        );

        // Storing is a noop & doesn't affect what's loaded afterwards
        cache
            .store_account(
                &["mailto:admin@foo.bar".to_string()],
                "https://acme.foo",
                &[9, 9, 9],
            )
            .await
            .unwrap();
        assert_eq!(
            cache.load_account(&[], "").await.unwrap(),
            Some(vec![1, 2, 3])
        );

        // Empty credentials are given out as an empty vector, not as None
        assert_eq!(
            StubAccountCache(vec![])
                .load_account(&[], "")
                .await
                .unwrap(),
            Some(vec![])
        );
    }

    #[test]
    fn test_acme_alpn_new() {
        // Rustls-ACME defaults to the LE staging directory, so using the production
        // one makes sure that our URL is actually applied.
        let (_dir, o) = opts("le_prod", None);
        let dbg = format!("{:?}", AcmeAlpn::new(o));
        assert!(
            dbg.contains("https://acme-v02.api.letsencrypt.org/directory"),
            "{dbg}"
        );
        assert!(!dbg.contains("staging"), "{dbg}");

        // Domains are passed through as-is & the contact gets a mailto: prefix
        assert!(dbg.contains("\"foo.bar\""), "{dbg}");
        assert!(dbg.contains("\"baz.bar\""), "{dbg}");
        assert!(dbg.contains("\"mailto:admin@foo.bar\""), "{dbg}");

        // A custom directory URL is used verbatim
        let (_dir, o) = opts("http://127.0.0.1:1/directory", Some(b"account".to_vec()));
        let dbg = format!("{:?}", AcmeAlpn::new(o));
        assert!(dbg.contains("http://127.0.0.1:1/directory"), "{dbg}");
    }

    /// The certificate resolver that we hand over to Rustls must be the very same one
    /// that the ACME state pushes the certificates & challenges into.
    #[tokio::test]
    async fn test_acme_alpn_resolver() {
        let (_dir, o) = opts("le_stag", None);
        let acme = AcmeAlpn::new(o);
        let resolver = acme.0.lock().await.resolver();
        assert!(Arc::ptr_eq(&resolver, &acme.1));
    }

    #[tokio::test]
    async fn test_acme_alpn_run_stops_on_cancel() {
        let (_dir, o) = opts("http://127.0.0.1:1/directory", Some(b"account".to_vec()));
        let acme = AcmeAlpn::new(o);

        let token = CancellationToken::new();
        // Cancel upfront: the select! is biased, so the ACME state is never polled
        // and no network access is attempted.
        token.cancel();

        let res = tokio::time::timeout(Duration::from_secs(10), acme.run(token.clone()))
            .await
            .expect("run() did not return after the token was cancelled");
        assert!(res.is_ok(), "{res:?}");

        // The state mutex must be released after run() has returned
        assert!(acme.0.try_lock().is_ok());
    }
}

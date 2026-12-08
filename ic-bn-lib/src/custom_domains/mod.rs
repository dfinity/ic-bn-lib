use std::{
    fmt::{self, Debug},
    path::PathBuf,
    str::FromStr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ahash::{HashMap, HashMapExt};
use anyhow::{Context as _, Error, anyhow};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bytes::Bytes;
use candid::Principal;
use derive_new::new;
use fqdn::{FQDN, Fqdn};
use http::header::AUTHORIZATION;
use reqwest::{Method, Request, Url};
use serde::Deserialize;
use tracing::{info, warn};

use crate::{
    custom_domains::flags::{DomainFlag, DomainFlags},
    http::{Client, body::buffer_body, client::basic_auth},
};

pub mod backend;
pub mod base;
pub mod client;
pub mod flags;
#[cfg(test)]
mod tests;

/// Represents a custom domain with a corresponding canister ID
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomDomain {
    pub name: FQDN,
    pub canister_id: Principal,
    /// Opaque timestamp to reflect when the domain was created, can be zero
    pub timestamp: u64,
    pub priority: u8,
    pub flags: Option<DomainFlags>,
}

impl CustomDomain {
    pub const fn new(name: FQDN, canister_id: Principal) -> Self {
        Self {
            name,
            canister_id,
            timestamp: 0,
            priority: 0,
            flags: None,
        }
    }

    pub fn has_flag(&self, flag: DomainFlag) -> bool {
        self.flags.is_some_and(|x| x.has_flag(flag))
    }

    pub fn set_flag(&mut self, flag: DomainFlag) {
        match &mut self.flags {
            Some(v) => v.set_flag(flag),
            None => self.flags = Some(DomainFlags::new([flag])),
        }
    }

    pub const fn unset_flag(&mut self, flag: DomainFlag) {
        if let Some(v) = &mut self.flags {
            v.unset_flag(flag)
        }
    }

    pub const fn set_priority(&mut self, prio: u8) {
        self.priority = prio;
    }

    pub fn with_flag(mut self, flag: DomainFlag) -> Self {
        match &mut self.flags {
            Some(v) => v.set_flag(flag),
            None => self.flags = Some(DomainFlags::new([flag])),
        }

        self
    }

    pub const fn with_priority(mut self, prio: u8) -> Self {
        self.priority = prio;
        self
    }
}

/// Provides a list of custom domains
#[async_trait]
pub trait ProvidesCustomDomains: Sync + Send + std::fmt::Debug {
    async fn get_custom_domains(&self) -> Result<Vec<CustomDomain>, Error>;
}

/// Looks up a custom domain canister id by a hostname
pub trait LooksUpCustomDomain: Sync + Send + std::fmt::Debug {
    fn lookup_custom_domain(&self, hostname: &Fqdn) -> Option<Principal>;
}

/// Maximum size of a custom domains provider response body, measured after content decoding.
/// The body comes from an external endpoint, so it must be capped to bound memory usage.
const MAX_RESPONSE_SIZE: usize = 32 * 1024 * 1024;

/// Displays a URL with its user-info redacted: it may carry Basic-auth credentials,
/// which must not end up in the logs
struct RedactedUrl<'a>(&'a Url);

impl fmt::Display for RedactedUrl<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = self.0;
        if url.username().is_empty() && url.password().is_none() {
            return write!(f, "{url}");
        }

        // A URL that has user-info can have it changed, so these can't fail
        let mut url = url.clone();
        if !url.username().is_empty() {
            let _ = url.set_username("***");
        }
        if url.password().is_some() {
            let _ = url.set_password(Some("***"));
        }

        write!(f, "{url}")
    }
}

/// Gets the body of the given URL
async fn get_url_body(cli: &Arc<dyn Client>, url: &Url, timeout: Duration) -> Result<Bytes, Error> {
    let mut url = url.clone();
    // A password alone counts too: left in the URL, it would show up in request errors
    let auth_header = if !url.username().is_empty() || url.password().is_some() {
        let hdr = basic_auth(url.username(), url.password());

        // Clear the user/pass from the URL
        let _ = url.set_username("");
        let _ = url.set_password(None);

        Some(hdr)
    } else {
        None
    };

    let mut req = Request::new(Method::GET, url);
    *req.timeout_mut() = Some(timeout);

    // Add HTTP Basic auth header if the URL contains at least a username
    if let Some(v) = auth_header {
        req.headers_mut().insert(AUTHORIZATION, v);
    }

    let response = cli
        .execute(req)
        .await
        .context("failed to make HTTP request")?;

    if !response.status().is_success() {
        return Err(anyhow!("bad response code: {}", response.status()));
    }

    if response
        .content_length()
        .is_some_and(|x| x > MAX_RESPONSE_SIZE as u64)
    {
        return Err(anyhow!("response body exceeds {MAX_RESPONSE_SIZE} bytes"));
    }

    // Read the (already decompressed) body with a size limit
    buffer_body(reqwest::Body::from(response), MAX_RESPONSE_SIZE, timeout)
        .await
        .context("failed to fetch response body")
}

/// Fetches a list of custom domains from the given URL in JSON format
async fn get_custom_domains_from_url(
    cli: &Arc<dyn Client>,
    url: &Url,
    timeout: Duration,
    priority: u8,
    flags: Option<DomainFlags>,
) -> Result<Vec<CustomDomain>, Error> {
    let body = get_url_body(cli, url, timeout)
        .await
        .context("unable to fetch custom domains list JSON")?;

    let domains: HashMap<String, Principal> =
        serde_json::from_slice(&body).context("failed to parse JSON body")?;

    let mut domains_parsed = HashMap::with_capacity(domains.len());
    for (domain, canister) in domains {
        let fqdn = FQDN::from_str(&domain)
            .with_context(|| format!("unable to parse '{domain}' as FQDN"))?;

        domains_parsed.insert(fqdn, canister);
    }

    Ok(domains_parsed
        .into_iter()
        .map(|(k, v)| CustomDomain {
            name: k,
            canister_id: v,
            timestamp: 0,
            priority,
            flags,
        })
        .collect::<Vec<_>>())
}

/// Generic custom domain provider that fetches a JSON-serialized list from the given URL
#[derive(new)]
pub struct GenericProvider {
    http_client: Arc<dyn Client>,
    url: Url,
    timeout: Duration,
    priority: u8,
    flags: Option<DomainFlags>,
}

impl Debug for GenericProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GenericProvider({})", RedactedUrl(&self.url))
    }
}

#[async_trait]
impl ProvidesCustomDomains for GenericProvider {
    async fn get_custom_domains(&self) -> Result<Vec<CustomDomain>, Error> {
        get_custom_domains_from_url(
            &self.http_client,
            &self.url,
            self.timeout,
            self.priority,
            self.flags,
        )
        .await
    }
}

#[derive(Deserialize)]
struct TimestampedResponse {
    timestamp: u64,
    url: String,
}

/// Generic custom domain provider that fetches a JSON-serialized `TimestampedResponse` from the given URL and remembers the timestamp.
///
/// If it changes, then it fetches a JSON-serialized list from the embedded URL (it can be relative or absolute).
#[derive(new)]
pub struct GenericProviderTimestamped {
    http_client: Arc<dyn Client>,
    url: Url,
    timeout: Duration,
    priority: u8,
    flags: Option<DomainFlags>,
    #[new(default)]
    timestamp: AtomicU64,
    #[new(default)]
    cache: ArcSwapOption<Vec<CustomDomain>>,
}

impl Debug for GenericProviderTimestamped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GenericProviderTimestamped({})", RedactedUrl(&self.url))
    }
}

#[async_trait]
impl ProvidesCustomDomains for GenericProviderTimestamped {
    async fn get_custom_domains(&self) -> Result<Vec<CustomDomain>, Error> {
        let body = get_url_body(&self.http_client, &self.url, self.timeout)
            .await
            .context("failed to get timestamp JSON")?;

        let resp: TimestampedResponse = serde_json::from_slice(&body)
            .context("unable to parse response as TimestampedResponse")?;

        // Get the old timestamp
        let old_timestamp = self.timestamp.load(Ordering::SeqCst);

        // Return the cached value if we have one & the timestamps are the same
        if old_timestamp == resp.timestamp
            && let Some(v) = self.cache.load_full()
        {
            info!("{self:?}: timestamp unchanged ({} domains)", v.len());
            return Ok(v.as_ref().clone());
        }

        // Try to parse the response URL and use it if we can do it
        let domains_url = if let Ok(v) = Url::parse(&resp.url) {
            v
        } else {
            // Otherwise treat it as a path relative to our base URL
            let mut u = self.url.clone();
            u.set_path(&resp.url);
            u
        };

        // Otherwise fetch a fresh version from the provided URL
        let domains = get_custom_domains_from_url(
            &self.http_client,
            &domains_url,
            self.timeout,
            self.priority,
            self.flags,
        )
        .await
        .context("unable to fetch custom domains")?;

        warn!("{self:?}: new timestamp, got {} domains", domains.len());

        // Store the new version in cache
        self.cache.store(Some(Arc::new(domains.clone())));
        self.timestamp.store(resp.timestamp, Ordering::SeqCst);

        Ok(domains)
    }
}

#[derive(Deserialize)]
struct DiffResponse {
    timestamp: u64,
    created: HashMap<String, Principal>,
    deleted: Vec<String>,
}

struct DiffResponseParsed {
    timestamp: u64,
    created: HashMap<FQDN, Principal>,
    deleted: Vec<FQDN>,
}

impl TryFrom<DiffResponse> for DiffResponseParsed {
    type Error = Error;

    fn try_from(v: DiffResponse) -> Result<Self, Self::Error> {
        let mut created = HashMap::with_capacity(v.created.len());
        let mut deleted = Vec::with_capacity(v.deleted.len());

        for (domain, canister) in v.created {
            let fqdn = FQDN::from_str(&domain)
                .with_context(|| format!("unable to parse '{domain}' as FQDN"))?;

            created.insert(fqdn, canister);
        }

        for domain in v.deleted {
            let fqdn = FQDN::from_str(&domain)
                .with_context(|| format!("unable to parse '{domain}' as FQDN"))?;

            deleted.push(fqdn);
        }

        Ok(Self {
            timestamp: v.timestamp,
            created,
            deleted,
        })
    }
}

#[derive(new)]
pub struct GenericProviderDiff {
    http_client: Arc<dyn Client>,
    url: Url,
    timeout: Duration,
    priority: u8,
    flags: Option<DomainFlags>,
    full_refresh_interval: Duration,
    #[new(default)]
    timestamp: AtomicU64,
    #[new(default)]
    cache: Mutex<HashMap<FQDN, Principal>>,
    #[new(default)]
    last_full_refresh: Mutex<Option<Instant>>,
}

impl GenericProviderDiff {
    async fn get_response(&self, url: &Url) -> Result<DiffResponseParsed, Error> {
        let body = get_url_body(&self.http_client, url, self.timeout)
            .await
            .context("unable to fetch custom domains JSON")?;

        let resp: DiffResponse =
            serde_json::from_slice(&body).context("failed to parse JSON body")?;

        resp.try_into().context("unable to parse DiffResponse")
    }

    /// Downloads the initial snapshot of data
    async fn seed(&self) -> Result<(), Error> {
        let resp = self
            .get_response(&self.url)
            .await
            .context("unable to get seed response")?;

        *self.cache.lock().unwrap() = resp.created;
        *self.last_full_refresh.lock().unwrap() = Some(Instant::now());
        self.timestamp.store(resp.timestamp, Ordering::SeqCst);

        Ok(())
    }

    /// Converts from internal hashmap to a vec
    fn convert(&self) -> Vec<CustomDomain> {
        self.cache
            .lock()
            .unwrap()
            .clone()
            .into_iter()
            .map(|(name, canister_id)| CustomDomain {
                name,
                canister_id,
                timestamp: 0,
                priority: self.priority,
                flags: self.flags,
            })
            .collect()
    }
}

impl Debug for GenericProviderDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GenericProviderDiff({})", RedactedUrl(&self.url))
    }
}

#[async_trait]
impl ProvidesCustomDomains for GenericProviderDiff {
    async fn get_custom_domains(&self) -> Result<Vec<CustomDomain>, Error> {
        let ts = self.timestamp.load(Ordering::SeqCst);

        let time_to_refresh = self
            .last_full_refresh
            .lock()
            .unwrap()
            .is_none_or(|x| x.elapsed() > self.full_refresh_interval);

        // If the timestamp is zero - we need to seed our cache with full snapshot
        if ts == 0 || time_to_refresh {
            self.seed()
                .await
                .context("unable to download initial snapshot")?;

            return Ok(self.convert());
        }

        // Otherwise get the incremental changes since the timestamp
        let mut url = self.url.clone();
        url.set_query(Some(&format!("timestamp={ts}")));

        let resp = self
            .get_response(&url)
            .await
            .context("unable to get diff reponse")?;

        // Apply the requested changes to the local snapshot
        let mut cache = self.cache.lock().unwrap();

        for (k, v) in resp.created {
            cache.insert(k, v);
        }

        for k in resp.deleted {
            cache.remove(&k);
        }
        drop(cache);

        self.timestamp.store(resp.timestamp, Ordering::SeqCst);

        Ok(self.convert())
    }
}

/// Local file-based custom domain provider.
///
/// Reads domain-to-canister mappings from a file with one mapping per line in the format `domain:principal`.
/// Empty lines are ignored, and whitespace is trimmed.
///
/// # Example File Format
///
/// ```text
/// example.com:aaaaa-aa
/// test.org:qoctq-giaaa-aaaaa-aaaea-cai
/// my-domain.net:ryjl3-tyaaa-aaaaa-aaaba-cai
///
/// another-domain.com:2vxsx-fae
/// ```
#[derive(new)]
pub struct LocalFileProvider {
    file_path: PathBuf,
    priority: u8,
    flags: Option<DomainFlags>,
}

impl Debug for LocalFileProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LocalFileProvider({})", self.file_path.display())
    }
}

#[async_trait]
impl ProvidesCustomDomains for LocalFileProvider {
    async fn get_custom_domains(&self) -> Result<Vec<CustomDomain>, Error> {
        let body = std::fs::read_to_string(&self.file_path).context("unable to read file")?;

        let mut domains = Vec::new();
        for line in body.lines() {
            // Skip empty lines
            if line.trim().is_empty() {
                continue;
            }

            // Split by colon
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() != 2 {
                return Err(anyhow!(
                    "invalid line format '{}', expected 'domain:principal'",
                    line
                ));
            }

            let domain_str = parts[0].trim();
            let principal_str = parts[1].trim();

            // Parse domain as FQDN
            let name = FQDN::from_str(domain_str)
                .with_context(|| format!("unable to parse '{}' as FQDN", domain_str))?;

            // Parse principal
            let canister_id = Principal::from_text(principal_str)
                .with_context(|| format!("unable to parse '{}' as principal", principal_str))?;

            domains.push(CustomDomain {
                name,
                canister_id,
                timestamp: 0,
                priority: self.priority,
                flags: self.flags,
            });
        }

        Ok(domains)
    }
}

#[cfg(test)]
mod test {
    use ::http::Response as HttpResponse;
    use async_trait::async_trait;
    use fqdn::fqdn;
    use itertools::Itertools;
    use serde_json::json;

    use crate::{custom_domains::flags::FLAG_PRERENDER, hval, principal};

    use super::*;

    #[derive(Debug)]
    struct MockClient;

    #[async_trait]
    impl Client for MockClient {
        async fn execute(&self, r: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
            assert_eq!(r.url().as_str(), "http://foo/beef");

            // Check HTTP Basic Auth
            assert_eq!(
                r.headers().get(AUTHORIZATION),
                Some(&hval!("Basic Zm9vOmJhcg=="))
            );

            Ok(HttpResponse::new(
                json!({
                    "foo.bar": "aaaaa-aa",
                    "2athis-domain-is-exactly-fifty-one-characters-l.com": "qoctq-giaaa-aaaaa-aaaea-cai"
                }).to_string(),
            )
            .into())
        }
    }

    #[derive(Debug)]
    struct MockClientBadDomain;

    #[async_trait]
    impl Client for MockClientBadDomain {
        async fn execute(&self, _: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
            Ok(HttpResponse::new(json!({"foo.bar!!!!": "aaaaa-aa"}).to_string()).into())
        }
    }

    #[derive(Debug)]
    struct MockClientBadCanister;

    #[async_trait]
    impl Client for MockClientBadCanister {
        async fn execute(&self, _: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
            Ok(HttpResponse::new(json!({"foo.bar": "aaaaa-aa!!!"}).to_string()).into())
        }
    }

    #[derive(Debug)]
    struct MockClientTimestamped(AtomicU64);

    #[async_trait]
    impl Client for MockClientTimestamped {
        async fn execute(
            &self,
            req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            if req.url().as_str().contains("subdomains") {
                return Ok(HttpResponse::new(
                    if req.url().as_str() == "http://foo/subdomains1" {
                        json!({"2athis-domain-is-exactly-fifty-one-characters-l.com": "aaaaa-aa", "bar.foo": "qoctq-giaaa-aaaaa-aaaea-cai"})
                    } else if req.url().as_str() == "https://caffeine.ai/subdomains2" {
                        json!({"foo.barr": "aaaaa-aa", "bar.foos": "qoctq-giaaa-aaaaa-aaaea-cai"})
                    } else {
                        panic!("shouldn't happen");
                    }
                    .to_string(),
                )
                .into());
            }

            let i = self.0.fetch_add(1, Ordering::SeqCst);
            return Ok(HttpResponse::new(
                if i <= 1 {
                    json!({"timestamp": 1743756162, "url": "/subdomains1"})
                } else {
                    json!({"timestamp": 1743756163, "url": "https://caffeine.ai/subdomains2"})
                }
                .to_string(),
            )
            .into());
        }
    }

    #[derive(Debug)]
    struct MockClientDiff;

    #[async_trait]
    impl Client for MockClientDiff {
        async fn execute(
            &self,
            req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            if req.url().as_str().ends_with("timestamp=10") {
                return Ok(HttpResponse::new(
                    json!({
                        "timestamp": 20,
                        "created": {
                            "foo.bar3": "aaaaa-aa",
                            "foo.bar4": "qoctq-giaaa-aaaaa-aaaea-cai"
                        },
                        "deleted": ["2athis-domain-is-exactly-fifty-one-characters-l.com", "foo.bar0"],
                    })
                    .to_string(),
                )
                .into());
            }

            if req.url().as_str().ends_with("timestamp=20") {
                return Ok(HttpResponse::new(
                    json!({
                        "timestamp": 30,
                        "created": {
                            "foo.bar5": "qoctq-giaaa-aaaaa-aaaea-cai"
                        },
                        "deleted": ["foo.bar2", "foo.bar3", "foo.bar4"],
                    })
                    .to_string(),
                )
                .into());
            }

            return Ok(HttpResponse::new(
                json!({
                    "timestamp": 10,
                    "created": {
                        "2athis-domain-is-exactly-fifty-one-characters-l.com": "aaaaa-aa",
                        "foo.bar2": "qoctq-giaaa-aaaaa-aaaea-cai"
                    },
                    "deleted": [],
                })
                .to_string(),
            )
            .into());
        }
    }

    #[tokio::test]
    async fn test_generic_provider_diff() {
        let cli = Arc::new(MockClientDiff);
        let prov = GenericProviderDiff::new(
            cli,
            "http://foo".try_into().unwrap(),
            Duration::ZERO,
            0,
            Some(DomainFlags::new([FLAG_PRERENDER])),
            Duration::from_secs(300),
        );

        // Check that 1st call provides the seed set
        let domains: Vec<CustomDomain> = prov
            .get_custom_domains()
            .await
            .unwrap()
            .into_iter()
            .sorted_by_key(|x| x.name.clone())
            .collect();

        assert_eq!(
            domains,
            vec![
                CustomDomain::new(fqdn!("foo.bar2"), principal!("qoctq-giaaa-aaaaa-aaaea-cai"))
                    .with_flag(FLAG_PRERENDER),
                CustomDomain::new(
                    fqdn!("2athis-domain-is-exactly-fifty-one-characters-l.com"),
                    principal!("aaaaa-aa"),
                )
                .with_flag(FLAG_PRERENDER)
            ]
        );

        // Check that 2nd call does the updates
        let domains: Vec<CustomDomain> = prov
            .get_custom_domains()
            .await
            .unwrap()
            .into_iter()
            .sorted_by_key(|x| x.name.clone())
            .collect();

        assert_eq!(
            domains,
            vec![
                CustomDomain::new(fqdn!("foo.bar2"), principal!("qoctq-giaaa-aaaaa-aaaea-cai"))
                    .with_flag(FLAG_PRERENDER),
                CustomDomain::new(fqdn!("foo.bar3"), principal!("aaaaa-aa"))
                    .with_flag(FLAG_PRERENDER),
                CustomDomain::new(fqdn!("foo.bar4"), principal!("qoctq-giaaa-aaaaa-aaaea-cai"))
                    .with_flag(FLAG_PRERENDER),
            ]
        );

        // Check that 3rd call does the updates
        let domains: Vec<CustomDomain> = prov
            .get_custom_domains()
            .await
            .unwrap()
            .into_iter()
            .sorted_by_key(|x| x.name.clone())
            .collect();

        assert_eq!(
            domains,
            vec![
                CustomDomain::new(fqdn!("foo.bar5"), principal!("qoctq-giaaa-aaaaa-aaaea-cai"))
                    .with_flag(FLAG_PRERENDER)
            ]
        );
    }

    #[tokio::test]
    async fn test_generic_provider_timestamped() {
        let cli = Arc::new(MockClientTimestamped(AtomicU64::new(0)));
        let prov = GenericProviderTimestamped::new(
            cli,
            "http://foo".try_into().unwrap(),
            Duration::ZERO,
            0,
            Some(DomainFlags::new([FLAG_PRERENDER])),
        );

        // Check that 1st call provides the 1st set of domains
        let domains: Vec<CustomDomain> = prov
            .get_custom_domains()
            .await
            .unwrap()
            .into_iter()
            .sorted_by_key(|x| x.name.clone())
            .collect();

        assert_eq!(
            domains,
            vec![
                CustomDomain::new(fqdn!("bar.foo"), principal!("qoctq-giaaa-aaaaa-aaaea-cai"))
                    .with_flag(FLAG_PRERENDER),
                CustomDomain::new(
                    fqdn!("2athis-domain-is-exactly-fifty-one-characters-l.com"),
                    principal!("aaaaa-aa")
                )
                .with_flag(FLAG_PRERENDER),
            ]
        );

        // Check that 2nd call provides the same set (timestamp not changed)
        let domains: Vec<CustomDomain> = prov
            .get_custom_domains()
            .await
            .unwrap()
            .into_iter()
            .sorted_by_key(|x| x.name.clone())
            .collect();

        assert_eq!(
            domains,
            vec![
                CustomDomain::new(fqdn!("bar.foo"), principal!("qoctq-giaaa-aaaaa-aaaea-cai"))
                    .with_flag(FLAG_PRERENDER),
                CustomDomain::new(
                    fqdn!("2athis-domain-is-exactly-fifty-one-characters-l.com"),
                    principal!("aaaaa-aa")
                )
                .with_flag(FLAG_PRERENDER)
            ]
        );

        // Check that 3rd call provides different set
        let domains: Vec<CustomDomain> = prov
            .get_custom_domains()
            .await
            .unwrap()
            .into_iter()
            .sorted_by_key(|x| x.name.clone())
            .collect();

        assert_eq!(
            domains,
            vec![
                CustomDomain::new(fqdn!("bar.foos"), principal!("qoctq-giaaa-aaaaa-aaaea-cai"))
                    .with_flag(FLAG_PRERENDER),
                CustomDomain::new(fqdn!("foo.barr"), principal!("aaaaa-aa"))
                    .with_flag(FLAG_PRERENDER)
            ]
        );

        // Check that 4th call provides same set again
        let domains: Vec<CustomDomain> = prov
            .get_custom_domains()
            .await
            .unwrap()
            .into_iter()
            .sorted_by_key(|x| x.name.clone())
            .collect();

        assert_eq!(
            domains,
            vec![
                CustomDomain::new(fqdn!("bar.foos"), principal!("qoctq-giaaa-aaaaa-aaaea-cai"))
                    .with_flag(FLAG_PRERENDER),
                CustomDomain::new(fqdn!("foo.barr"), principal!("aaaaa-aa"))
                    .with_flag(FLAG_PRERENDER),
            ]
        );
    }

    #[tokio::test]
    async fn test_generic_provider() {
        let cli = Arc::new(MockClient);
        let prov = GenericProvider::new(
            cli,
            "http://foo:bar@foo/beef".try_into().unwrap(),
            Duration::ZERO,
            0,
            Some(DomainFlags::new([FLAG_PRERENDER])),
        );

        let domains: Vec<CustomDomain> = prov
            .get_custom_domains()
            .await
            .unwrap()
            .into_iter()
            .sorted_by_key(|x| x.name.clone())
            .collect();

        assert_eq!(
            domains,
            vec![
                CustomDomain::new(fqdn!("foo.bar"), principal!("aaaaa-aa"))
                    .with_flag(FLAG_PRERENDER),
                CustomDomain::new(
                    fqdn!("2athis-domain-is-exactly-fifty-one-characters-l.com"),
                    principal!("qoctq-giaaa-aaaaa-aaaea-cai")
                )
                .with_flag(FLAG_PRERENDER),
            ]
        );

        let cli = Arc::new(MockClientBadDomain);
        let prov = GenericProvider::new(
            cli,
            "http://foo".try_into().unwrap(),
            Duration::ZERO,
            0,
            None,
        );
        assert!(prov.get_custom_domains().await.is_err());

        let cli = Arc::new(MockClientBadCanister);
        let prov = GenericProvider::new(
            cli,
            "http://foo".try_into().unwrap(),
            Duration::ZERO,
            0,
            None,
        );
        assert!(prov.get_custom_domains().await.is_err());
    }

    #[tokio::test]
    async fn test_local_file_provider_valid() {
        use std::io::Write;
        let mut temp_file = tempfile::NamedTempFile::new().unwrap();

        // Write valid domain:principal pairs
        writeln!(temp_file, "foo.bar:aaaaa-aa").unwrap();
        writeln!(temp_file, "test.example.com:qoctq-giaaa-aaaaa-aaaea-cai").unwrap();
        writeln!(
            temp_file,
            "2athis-domain-is-exactly-fifty-one-characters-l.com:ryjl3-tyaaa-aaaaa-aaaba-cai"
        )
        .unwrap();
        temp_file.flush().unwrap();

        let prov = LocalFileProvider::new(
            temp_file.path().to_path_buf(),
            0,
            Some(DomainFlags::new([FLAG_PRERENDER])),
        );
        let mut domains: Vec<CustomDomain> = prov.get_custom_domains().await.unwrap();
        domains.sort_by(|a, b| a.name.cmp(&b.name));

        assert_eq!(domains.len(), 3);
        assert_eq!(
            domains,
            vec![
                CustomDomain::new(fqdn!("foo.bar"), principal!("aaaaa-aa"))
                    .with_flag(FLAG_PRERENDER),
                CustomDomain::new(
                    fqdn!("test.example.com"),
                    principal!("qoctq-giaaa-aaaaa-aaaea-cai"),
                )
                .with_flag(FLAG_PRERENDER),
                CustomDomain::new(
                    fqdn!("2athis-domain-is-exactly-fifty-one-characters-l.com"),
                    principal!("ryjl3-tyaaa-aaaaa-aaaba-cai"),
                )
                .with_flag(FLAG_PRERENDER),
            ]
        );
    }

    #[tokio::test]
    async fn test_local_file_provider_missing_colon() {
        use std::io::Write;
        let mut temp_file = tempfile::NamedTempFile::new().unwrap();

        // Write invalid format (no colon)
        writeln!(temp_file, "foo.bar aaaaa-aa").unwrap();
        temp_file.flush().unwrap();

        let prov = LocalFileProvider::new(temp_file.path().to_path_buf(), 0, None);
        let result = prov.get_custom_domains().await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("invalid line format"));
    }

    #[tokio::test]
    async fn test_local_file_provider_file_not_found() {
        let prov = LocalFileProvider::new("/nonexistent/path/to/file.txt".into(), 0, None);
        let result = prov.get_custom_domains().await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("unable to read file"));
    }

    /// Valid domains JSON padded with whitespace up to `size` bytes
    fn padded_json(size: usize) -> Vec<u8> {
        let mut body = br#"{"foo.bar":"aaaaa-aa"}"#.to_vec();
        body.resize(size, b' ');
        body
    }

    const CHUNK: &[u8] = &[b' '; 64 * 1024];

    /// Streams an endless body without `Content-Length`, counting the bytes handed out
    #[derive(Debug)]
    struct MockClientEndless(Arc<std::sync::atomic::AtomicUsize>);

    #[async_trait]
    impl Client for MockClientEndless {
        async fn execute(&self, _: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
            let sent = self.0.clone();
            let stream = futures::stream::repeat_with(move || {
                sent.fetch_add(CHUNK.len(), Ordering::SeqCst);
                Ok::<_, std::io::Error>(Bytes::from_static(CHUNK))
            });

            Ok(HttpResponse::new(reqwest::Body::wrap_stream(stream)).into())
        }
    }

    #[derive(Debug)]
    struct MockClientLarge;

    #[async_trait]
    impl Client for MockClientLarge {
        async fn execute(&self, _: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
            Ok(HttpResponse::new(padded_json(MAX_RESPONSE_SIZE + 1)).into())
        }
    }

    #[tokio::test]
    async fn test_providers_reject_oversized_body() {
        let url: Url = "http://foo".try_into().unwrap();
        let timeout = Duration::from_secs(30);
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let endless: Arc<dyn Client> = Arc::new(MockClientEndless(sent.clone()));

        let providers: Vec<Box<dyn ProvidesCustomDomains>> = vec![
            Box::new(GenericProvider::new(
                endless.clone(),
                url.clone(),
                timeout,
                0,
                None,
            )),
            Box::new(GenericProviderTimestamped::new(
                endless.clone(),
                url.clone(),
                timeout,
                0,
                None,
            )),
            Box::new(GenericProviderDiff::new(
                endless,
                url.clone(),
                timeout,
                0,
                None,
                Duration::from_secs(300),
            )),
            Box::new(GenericProvider::new(
                Arc::new(MockClientLarge),
                url,
                timeout,
                0,
                None,
            )),
        ];

        for prov in providers {
            sent.store(0, Ordering::SeqCst);
            let err = prov.get_custom_domains().await.unwrap_err();
            let err = format!("{err:#}");
            assert!(
                err.contains("too big") || err.contains("exceeds"),
                "{prov:?}: {err}"
            );
            // Reading must stop at the limit
            assert!(sent.load(Ordering::SeqCst) <= MAX_RESPONSE_SIZE + CHUNK.len());
        }
    }

    #[tokio::test]
    async fn test_providers_reject_gzip_bomb() {
        use std::io::Write;

        let gzip = |data: &[u8]| {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };

        let small = gzip(&padded_json(1024));
        let bomb = gzip(&padded_json(MAX_RESPONSE_SIZE + 1));
        // The limit must apply to the decoded size, not to what goes over the wire
        assert!(bomb.len() < MAX_RESPONSE_SIZE);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ts = json!({"timestamp": 1, "url": format!("http://{addr}/bomb")}).to_string();

        let gz = |body: Vec<u8>| {
            move || async move { ([(::http::header::CONTENT_ENCODING, "gzip")], body) }
        };
        let router = axum::Router::new()
            .route("/small", axum::routing::get(gz(small)))
            .route("/bomb", axum::routing::get(gz(bomb)))
            .route("/ts", axum::routing::get(move || async move { ts }));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let cli: Arc<dyn Client> = Arc::new(
            crate::http::ReqwestClient::new(
                crate::http::client::ClientOptions::default(),
                None::<crate::dns::resolvers::SingleResolver>,
            )
            .unwrap(),
        );
        let timeout = Duration::from_secs(30);
        let url = |path: &str| Url::parse(&format!("http://{addr}{path}")).unwrap();

        // A small compressed body is still accepted
        let domains = GenericProvider::new(cli.clone(), url("/small"), timeout, 0, None)
            .get_custom_domains()
            .await
            .unwrap();
        assert_eq!(
            domains,
            vec![CustomDomain::new(fqdn!("foo.bar"), principal!("aaaaa-aa"))]
        );

        // Directly configured URL
        let err = GenericProvider::new(cli.clone(), url("/bomb"), timeout, 0, None)
            .get_custom_domains()
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("too big"), "{err:#}");

        // URL taken from the timestamped response
        let err = GenericProviderTimestamped::new(cli, url("/ts"), timeout, 0, None)
            .get_custom_domains()
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("too big"), "{err:#}");
    }

    const USER: &str = "cred-user-1";
    const PASS: &str = "cred-pass-2";

    /// Serves the lists of all provider kinds. Checks that the credentials are sent
    /// in the `Authorization` header only.
    #[derive(Debug)]
    struct MockClientAuth;

    #[async_trait]
    impl Client for MockClientAuth {
        async fn execute(&self, r: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
            let url = r.url().as_str();
            assert!(!url.contains(USER) && !url.contains(PASS), "{url}");
            assert_eq!(
                r.headers().get(AUTHORIZATION),
                Some(&basic_auth(USER, Some(PASS)))
            );

            let body = match r.url().path() {
                "/list" => json!({"foo.bar": "aaaaa-aa"}),
                "/timestamped" => json!({"timestamp": 1, "url": "/list"}),
                "/diff" => {
                    json!({"timestamp": 10, "created": {"foo.bar": "aaaaa-aa"}, "deleted": []})
                }
                p => panic!("unexpected path {p}"),
            };

            Ok(HttpResponse::new(body.to_string()).into())
        }
    }

    /// Collects the log output
    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for LogBuffer {
        type Writer = Self;

        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    /// Credentials in a provider URL must not show up in its `Debug` output or its logs
    #[tokio::test]
    async fn test_providers_do_not_leak_url_credentials() {
        use tracing::instrument::WithSubscriber;

        let providers = || -> Vec<Box<dyn ProvidesCustomDomains>> {
            let cli: Arc<dyn Client> = Arc::new(MockClientAuth);
            let url = |path: &str| Url::parse(&format!("http://{USER}:{PASS}@foo{path}")).unwrap();
            let timeout = Duration::from_secs(10);

            vec![
                Box::new(GenericProvider::new(
                    cli.clone(),
                    url("/list"),
                    timeout,
                    0,
                    None,
                )),
                Box::new(GenericProviderTimestamped::new(
                    cli.clone(),
                    url("/timestamped"),
                    timeout,
                    0,
                    None,
                )),
                Box::new(GenericProviderDiff::new(
                    cli,
                    url("/diff"),
                    timeout,
                    0,
                    None,
                    Duration::from_secs(300),
                )),
            ]
        };

        let run = async |providers: &[Box<dyn ProvidesCustomDomains>]| {
            for prov in providers {
                // Twice: e.g. the timestamped provider logs differently if the timestamp is
                // unchanged, the diff one fetches a diff after the initial snapshot.
                for _ in 0..2 {
                    let domains = prov.get_custom_domains().await.unwrap();
                    assert_eq!(
                        domains,
                        vec![CustomDomain::new(fqdn!("foo.bar"), principal!("aaaaa-aa"))]
                    );
                }
            }
        };

        // Tracing caches whether a log callsite is enabled when it's first hit. Other tests hit
        // these concurrently, which can race with the registration of the subscriber below and
        // leave its logs out. So hit them first: the registration then updates the cache.
        run(&providers()).await;

        let logs = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish();

        let providers = providers();
        run(&providers).with_subscriber(subscriber).await;

        for prov in &providers {
            let debug = format!("{prov:?}");
            assert!(debug.contains("http://***:***@foo/"), "{debug}");
            assert!(!debug.contains(USER) && !debug.contains(PASS), "{debug}");
        }

        let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        // Logged on both the new & the unchanged timestamp
        assert_eq!(
            logs.matches("GenericProviderTimestamped(http://***:***@foo/timestamped)")
                .count(),
            2,
            "{logs}"
        );
        assert!(!logs.contains(USER) && !logs.contains(PASS), "{logs}");
    }

    /// Credentials in a provider URL must not show up in the errors either, which can e.g.
    /// carry the request URL
    #[tokio::test]
    async fn test_provider_errors_do_not_leak_url_credentials() {
        // Nothing listens on the port, so requests fail
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let cli: Arc<dyn Client> = Arc::new(
            crate::http::ReqwestClient::new(
                crate::http::client::ClientOptions::default(),
                None::<crate::dns::resolvers::SingleResolver>,
            )
            .unwrap(),
        );
        let timeout = Duration::from_secs(10);

        // A password without a username, too
        for userinfo in [format!("{USER}:{PASS}"), format!(":{PASS}")] {
            let url = Url::parse(&format!("http://{userinfo}@{addr}/list")).unwrap();

            let providers: Vec<Box<dyn ProvidesCustomDomains>> = vec![
                Box::new(GenericProvider::new(
                    cli.clone(),
                    url.clone(),
                    timeout,
                    0,
                    None,
                )),
                Box::new(GenericProviderTimestamped::new(
                    cli.clone(),
                    url.clone(),
                    timeout,
                    0,
                    None,
                )),
                Box::new(GenericProviderDiff::new(
                    cli.clone(),
                    url,
                    timeout,
                    0,
                    None,
                    Duration::from_secs(300),
                )),
            ];

            for prov in providers {
                let err = prov.get_custom_domains().await.unwrap_err();
                let msgs = format!("{prov:?} {err:#} {err:?}");

                // The request URL is part of the error, without the user-info
                assert!(msgs.contains(&format!("http://{addr}/list")), "{msgs}");
                assert!(!msgs.contains(USER) && !msgs.contains(PASS), "{msgs}");
            }
        }
    }

    #[test]
    fn test_redacted_url() {
        let redact = |url: &str| RedactedUrl(&Url::parse(url).unwrap()).to_string();

        assert_eq!(redact("http://foo/bar"), "http://foo/bar");
        assert_eq!(redact("http://user:pass@foo/bar"), "http://***:***@foo/bar");
        assert_eq!(redact("http://user@foo/bar"), "http://***@foo/bar");
        assert_eq!(redact("http://:pass@foo/bar"), "http://:***@foo/bar");
    }
}

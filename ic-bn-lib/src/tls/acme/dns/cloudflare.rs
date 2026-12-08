use std::time::Duration;

use anyhow::{Context, Error, anyhow, bail};
use async_trait::async_trait;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use tracing::debug;

use super::{DnsManager, Record};

pub const DEFAULT_CLOUDFLARE_URL: &str = "https://api.cloudflare.com/";

/// Limit for a single request of the default HTTP client: a stalled API call must fail
/// on its own, so that the ACME challenges can still be cleaned up in time.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(20);
const TIMEOUT_CONNECT: Duration = Duration::from_secs(10);

/// Creates an HTTP client that bounds every request by `timeout`
fn http_client(timeout: Duration) -> Result<Client, Error> {
    Client::builder()
        .connect_timeout(TIMEOUT_CONNECT.min(timeout))
        .timeout(timeout)
        .build()
        .context("failed to initialize HTTP client")
}

#[derive(Deserialize)]
struct ApiResponse<T> {
    success: bool,
    errors: Vec<ApiError>,
    result: T,
    /// Only present on paginated list endpoints (e.g. list dns_records) -- absent (and thus
    /// `None`) on zone lookups, creates and deletes.
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

impl<T> ApiResponse<T> {
    fn join_errors(&self) -> String {
        self.errors
            .iter()
            .map(|e| e.message.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Pagination metadata returned by Cloudflare's paginated list endpoints, e.g.
/// `GET /client/v4/zones/<zone_id>/dns_records`.
#[allow(unused)]
#[derive(Debug, Deserialize)]
struct ResultInfo {
    count: u32,
    page: u32,
    per_page: u32,
    total_count: u32,
    total_pages: u32,
}

#[allow(unused)]
#[derive(Deserialize, Debug)]
struct ApiError {
    code: u32,
    message: String,
}

#[derive(Debug, Deserialize)]
struct Zone {
    id: String,
}

#[derive(Debug, Deserialize)]
pub struct DnsRecord {
    id: String,
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    content: String,
}

#[derive(Serialize)]
struct CreateDnsRecordBody<'a> {
    #[serde(rename = "type")]
    record_type: &'a str,
    name: &'a str,
    content: &'a str,
    ttl: u32,
}

pub struct Cloudflare {
    client: Client,
    base_url: Url,
    token: String,
}

impl Cloudflare {
    /// Create a new Cloudflare client with a default HTTP client
    pub fn new(base_url: Url, token: String) -> Result<Self, Error> {
        Self::new_with_http_client(base_url, token, http_client(TIMEOUT)?)
    }

    /// Create a new Cloudflare client with a provided HTTP client.
    /// The client should have a request timeout, otherwise a stalled API call hangs forever.
    pub fn new_with_http_client(
        base_url: Url,
        token: String,
        client: Client,
    ) -> Result<Self, Error> {
        if base_url.cannot_be_a_base() {
            bail!("Invalid URL (cannot be a base)");
        }

        Ok(Self {
            client,
            base_url,
            token,
        })
    }

    /// GET /client/v4/zones?name=<zone>
    pub async fn find_zone(&self, zone: &str) -> Result<String, Error> {
        let url = self
            .base_url
            .join("client/v4/zones")
            .context("failed to build zones URL")?;

        let resp: ApiResponse<Vec<Zone>> = self
            .client
            .get(url)
            .bearer_auth(&self.token)
            .query(&[("name", zone)])
            .send()
            .await
            .context("zones request failed")?
            .error_for_status()
            .context("zones request returned error status")?
            .json()
            .await
            .context("failed to deserialize zones response")?;

        if !resp.success {
            let msgs = resp
                .errors
                .iter()
                .map(|e| e.message.as_str())
                .collect::<Vec<_>>();

            return Err(anyhow!("zones API error: {}", msgs.join(", ")));
        }

        resp.result
            .into_iter()
            .next()
            .map(|x| x.id)
            .ok_or_else(|| anyhow!("zone '{zone}' not found"))
    }

    /// GET /client/v4/zones/<zone_id>/dns_records?name=<name>&page=<page>&per_page=<per_page>
    ///
    /// This endpoint is paginated, so we page through all results, requesting the largest
    /// page size allowed by the API each time.
    pub async fn find_records(&self, zone_id: &str, name: &str) -> Result<Vec<DnsRecord>, Error> {
        /// Documented maximum `per_page` for this endpoint.
        const MAX_PER_PAGE: u32 = 50;

        /// Defensive upper bound on the number of pages we'll ever fetch
        const MAX_PAGES: u32 = 100;

        let url = self
            .base_url
            .join(&format!("client/v4/zones/{zone_id}/dns_records"))
            .context("failed to build dns_records URL")?;

        let mut records = Vec::new();
        let mut page: u32 = 1;

        loop {
            let query = [
                ("name", name.to_string()),
                ("page", page.to_string()),
                ("per_page", MAX_PER_PAGE.to_string()),
            ];

            let resp: ApiResponse<Vec<DnsRecord>> = self
                .client
                .get(url.clone())
                .bearer_auth(&self.token)
                .query(&query)
                .send()
                .await
                .context("list dns_records request failed")?
                .error_for_status()
                .context("list dns_records request returned error status")?
                .json()
                .await
                .context("failed to deserialize dns_records response")?;

            if !resp.success {
                return Err(anyhow!("dns_records API error: {}", resp.join_errors()));
            }

            let page_len = resp.result.len() as u32;
            let result_info = resp.result_info;
            records.extend(resp.result);

            // Preferred: rely on the server-reported page/total_pages, since Cloudflare
            // explicitly returns both for this endpoint. Fall back to fetching until an
            // empty page shows up if result_info is ever missing -- this is what
            // Cloudflare's own official SDK falls back to as well. We can't use
            // `page_len < per_page` as a fallback signal here since we don't know what
            // page size the server actually used without result_info.
            let last_page = match result_info {
                Some(info) if info.total_pages > 0 => page >= info.total_pages,
                _ => page_len == 0,
            };

            if last_page || page >= MAX_PAGES {
                break;
            }

            page += 1;
        }

        debug!(
            "Cloudflare: found {} dns_records matching '{name}' in zone {zone_id}",
            records.len()
        );

        Ok(records)
    }
}

#[async_trait]
impl DnsManager for Cloudflare {
    /// POST /client/v4/zones/<zone_id>/dns_records
    async fn create(&self, zone: &str, name: &str, record: Record, ttl: u32) -> Result<(), Error> {
        let zone_id = self
            .find_zone(zone)
            .await
            .with_context(|| format!("unable to find zone '{zone}'"))?;

        let content = match record {
            Record::Txt(ref s) => s.as_str(),
        };

        let url = self
            .base_url
            .join(&format!("client/v4/zones/{zone_id}/dns_records"))
            .context("failed to build create dns_record URL")?;

        debug!("Cloudflare: creating TXT record {name} in zone {zone}: {content}");

        let body = CreateDnsRecordBody {
            record_type: "TXT",
            name,
            content,
            ttl,
        };

        let resp: ApiResponse<serde_json::Value> = self
            .client
            .post(url)
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .context("create dns_record request failed")?
            .error_for_status()
            .context("create dns_record request returned error status")?
            .json()
            .await
            .context("failed to deserialize create dns_record response")?;

        if !resp.success {
            return Err(anyhow!(
                "create dns_record API error: {}",
                resp.join_errors()
            ));
        }

        Ok(())
    }

    /// DELETE /client/v4/zones/<zone_id>/dns_records/<record_id>  (once per match)
    async fn delete(&self, zone: &str, name: &str, target_record: &Record) -> Result<(), Error> {
        let zone_id = self
            .find_zone(zone)
            .await
            .with_context(|| format!("unable to find zone '{zone}'"))?;

        let fqdn = format!("{name}.{zone}");

        let records = self
            .find_records(&zone_id, &fqdn)
            .await
            .context("unable to find records")?;

        for record in records.into_iter() {
            match target_record {
                Record::Txt(v) => {
                    if !record.record_type.eq_ignore_ascii_case("TXT") || &record.content != v {
                        continue;
                    }
                }
            }

            debug!(
                "Cloudflare: deleting record {} ({}) in zone {zone}",
                record.name, record.content
            );

            let url = self
                .base_url
                .join(&format!(
                    "client/v4/zones/{zone_id}/dns_records/{}",
                    record.id
                ))
                .context("failed to build delete dns_record URL")?;

            let resp: ApiResponse<serde_json::Value> = self
                .client
                .delete(url)
                .bearer_auth(&self.token)
                .send()
                .await
                .context("delete dns_record request failed")?
                .error_for_status()
                .context("delete dns_record request returned error status")?
                .json()
                .await
                .context("failed to deserialize delete dns_record response")?;

            if !resp.success {
                return Err(anyhow!(
                    "Delete dns_record '{}' API error: {}",
                    record.id,
                    resp.join_errors()
                ));
            }
        }

        Ok(())
    }
}

/// Mocks the Cloudflare API v4 (https://developers.cloudflare.com/api/) over HTTPS
/// so that `Cloudflare` can be exercised without talking to the real service.
#[cfg(test)]
mod test {
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
        time::Instant,
    };

    use axum::{
        Json, Router,
        extract::{Path, Query, State},
        http::{HeaderMap, StatusCode},
        response::{IntoResponse, Response},
        routing::{delete, get},
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        dns::resolvers::Resolves,
        hickory_resolver::{
            net::NetError,
            proto::rr::{Record as DnsRecord, RecordType},
        },
        tls::acme::{
            AcmeCertificateClient, TokenManager,
            client::test::{MockCa, Stall, mock_client, names},
            dns::{
                TokenManagerDns,
                test::support::{
                    check_bearer_auth, insecure_http_client, install_crypto_provider,
                    spawn_https_mock_server, spawn_silent_server,
                },
            },
        },
    };

    const TOKEN: &str = "test-api-token";

    #[derive(Clone)]
    struct MockRecord {
        id: String,
        name: String,
        record_type: String,
        content: String,
        ttl: u32,
    }

    /// In-memory state backing the mock server, shared between the server tasks and the test
    /// so assertions can inspect what was persisted and error injection flags can be flipped.
    struct MockState {
        token: String,
        zones: HashMap<String, String>,
        records: HashMap<String, Vec<MockRecord>>,
        next_id: u64,
        fail_create: bool,
        fail_delete: bool,
        create_calls: Vec<(String, u32)>,
        delete_calls: Vec<String>,
        /// How long every request takes
        delay: Duration,
    }

    impl MockState {
        fn new() -> Self {
            Self {
                token: TOKEN.into(),
                zones: HashMap::new(),
                records: HashMap::new(),
                next_id: 1,
                fail_create: false,
                fail_delete: false,
                create_calls: Vec::new(),
                delete_calls: Vec::new(),
                delay: Duration::ZERO,
            }
        }

        fn next_id(&mut self) -> String {
            let id = format!("{:032x}", self.next_id);
            self.next_id += 1;
            id
        }

        fn add_zone(&mut self, name: &str) -> String {
            let id = self.next_id();
            self.zones.insert(name.to_string(), id.clone());
            self.records.entry(id.clone()).or_default();
            id
        }

        fn add_record(
            &mut self,
            zone_id: &str,
            name: &str,
            record_type: &str,
            content: &str,
        ) -> String {
            let id = self.next_id();
            self.records
                .entry(zone_id.to_string())
                .or_default()
                .push(MockRecord {
                    id: id.clone(),
                    name: name.to_string(),
                    record_type: record_type.to_string(),
                    content: content.to_string(),
                    ttl: 60,
                });
            id
        }
    }

    type SharedState = Arc<Mutex<MockState>>;

    async fn delay(state: &SharedState) {
        let delay = state.lock().unwrap().delay;
        tokio::time::sleep(delay).await;
    }

    /// Cloudflare-shaped error envelope: HTTP status codes for auth/lookup failures follow
    /// https://developers.cloudflare.com/api/ (non-2xx), while application-level failures
    /// (e.g. record already exists) come back as HTTP 200 with `success: false`.
    fn error_response(status: StatusCode, code: u32, message: &str) -> Response {
        (
            status,
            Json(json!({
                "success": false,
                "errors": [{"code": code, "message": message}],
                "messages": [],
                "result": null
            })),
        )
            .into_response()
    }

    fn unauthorized() -> Response {
        error_response(StatusCode::BAD_REQUEST, 9109, "Invalid access token")
    }

    fn invalid_zone() -> Response {
        error_response(StatusCode::BAD_REQUEST, 1003, "Invalid zone identifier")
    }

    async fn list_zones(
        State(state): State<SharedState>,
        headers: HeaderMap,
        Query(params): Query<HashMap<String, String>>,
    ) -> Response {
        delay(&state).await;

        let result: Vec<Value> = {
            let state = state.lock().unwrap();
            if !check_bearer_auth(&headers, &state.token) {
                return unauthorized();
            }

            let name = params.get("name").cloned().unwrap_or_default();
            state
                .zones
                .get(&name)
                .map(|id| vec![json!({"id": id, "name": name})])
                .unwrap_or_default()
        };
        let count = result.len();

        Json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": result,
            "result_info": {"count": count, "page": 1, "per_page": 20, "total_count": count, "total_pages": 1},
        }))
        .into_response()
    }

    /// The mock caps its page size at this many records regardless of what the client asks
    /// for via `per_page`, purely so that tests can exercise multi-page pagination without
    /// needing to create huge numbers of fake records.
    const MOCK_MAX_PAGE_SIZE: usize = 2;

    async fn list_dns_records(
        State(state): State<SharedState>,
        Path(zone_id): Path<String>,
        headers: HeaderMap,
        Query(params): Query<HashMap<String, String>>,
    ) -> Response {
        delay(&state).await;

        let records: Vec<MockRecord> = {
            let state = state.lock().unwrap();
            if !check_bearer_auth(&headers, &state.token) {
                return unauthorized();
            }

            let Some(records) = state.records.get(&zone_id) else {
                return invalid_zone();
            };
            let records = records.clone();
            drop(state);
            records
        };

        let name_filter = params.get("name");
        let filtered: Vec<&MockRecord> = records
            .iter()
            .filter(|r| name_filter.is_none_or(|n| &r.name == n))
            .collect();
        let total_count = filtered.len();

        let requested_per_page: usize = params
            .get("per_page")
            .and_then(|v| v.parse().ok())
            .unwrap_or(20);
        let per_page = requested_per_page.clamp(1, MOCK_MAX_PAGE_SIZE);

        let page: usize = params
            .get("page")
            .and_then(|v| v.parse().ok())
            .filter(|&p: &usize| p >= 1)
            .unwrap_or(1);

        let total_pages = total_count.div_ceil(per_page);

        let result: Vec<Value> = filtered
            .into_iter()
            .skip((page - 1) * per_page)
            .take(per_page)
            .map(|r| {
                json!({
                    "id": r.id,
                    "zone_id": zone_id,
                    "name": r.name,
                    "type": r.record_type,
                    "content": r.content,
                    "ttl": r.ttl,
                    "proxied": false,
                })
            })
            .collect();
        let count = result.len();

        Json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": result,
            "result_info": {
                "count": count,
                "page": page,
                "per_page": per_page,
                "total_count": total_count,
                "total_pages": total_pages,
            },
        }))
        .into_response()
    }

    #[derive(Deserialize)]
    struct CreateBody {
        #[serde(rename = "type")]
        record_type: String,
        name: String,
        content: String,
        ttl: u32,
    }

    async fn create_dns_record(
        State(state): State<SharedState>,
        Path(zone_id): Path<String>,
        headers: HeaderMap,
        Json(body): Json<CreateBody>,
    ) -> Response {
        delay(&state).await;

        let id = {
            let mut state = state.lock().unwrap();
            if !check_bearer_auth(&headers, &state.token) {
                return unauthorized();
            }
            if !state.records.contains_key(&zone_id) {
                return invalid_zone();
            }
            if state.fail_create {
                return error_response(StatusCode::OK, 81058, "Record already exists.");
            }

            state.create_calls.push((body.content.clone(), body.ttl));

            // Like Cloudflare, store a name relative to the zone as a full one
            let zone = state
                .zones
                .iter()
                .find(|(_, id)| **id == zone_id)
                .map(|(name, _)| name.clone())
                .unwrap_or_default();
            let name = if body.name == zone || body.name.ends_with(&format!(".{zone}")) {
                body.name.clone()
            } else {
                format!("{}.{zone}", body.name)
            };

            state.add_record(&zone_id, &name, &body.record_type, &body.content)
        };

        Json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "id": id,
                "zone_id": zone_id,
                "name": body.name,
                "type": body.record_type,
                "content": body.content,
                "ttl": body.ttl,
                "proxied": false,
            },
        }))
        .into_response()
    }

    async fn delete_dns_record(
        State(state): State<SharedState>,
        Path((zone_id, record_id)): Path<(String, String)>,
        headers: HeaderMap,
    ) -> Response {
        delay(&state).await;

        {
            let mut state = state.lock().unwrap();
            if !check_bearer_auth(&headers, &state.token) {
                return unauthorized();
            }
            if state.fail_delete {
                return error_response(StatusCode::OK, 81044, "Record does not exist.");
            }

            let Some(records) = state.records.get_mut(&zone_id) else {
                return invalid_zone();
            };

            let before = records.len();
            records.retain(|r| r.id != record_id);
            if records.len() == before {
                return error_response(StatusCode::NOT_FOUND, 81044, "Record does not exist.");
            }

            state.delete_calls.push(record_id.clone());
        }

        Json(json!({
            "success": true,
            "errors": [],
            "messages": [],
            "result": {"id": record_id},
        }))
        .into_response()
    }

    /// Builds the mock Cloudflare API router, ready to be handed to `spawn_https_mock_server`.
    fn mock_router(state: SharedState) -> Router {
        Router::new()
            .route("/client/v4/zones", get(list_zones))
            .route(
                "/client/v4/zones/{zone_id}/dns_records",
                get(list_dns_records).post(create_dns_record),
            )
            .route(
                "/client/v4/zones/{zone_id}/dns_records/{record_id}",
                delete(delete_dns_record),
            )
            .with_state(state)
    }

    struct TestEnv {
        client: Cloudflare,
        state: SharedState,
        base_url: Url,
    }

    /// Boots a fresh mock server + matching `Cloudflare` client. Each test gets its own server
    /// instance (cheap, unlike the real Pebble-based ACME tests) so they can run independently.
    async fn setup() -> TestEnv {
        install_crypto_provider();

        let state: SharedState = Arc::new(Mutex::new(MockState::new()));
        let base_url = spawn_https_mock_server(mock_router(state.clone())).await;

        let client = client_with_token(base_url.clone(), TOKEN);

        TestEnv {
            client,
            state,
            base_url,
        }
    }

    fn client_with_token(base_url: Url, token: &str) -> Cloudflare {
        Cloudflare::new_with_http_client(base_url, token.to_string(), insecure_http_client())
            .unwrap()
    }

    #[tokio::test]
    async fn find_zone_returns_id_when_zone_exists() {
        let env = setup().await;
        let zone_id = env.state.lock().unwrap().add_zone("example.com");

        let found = env.client.find_zone("example.com").await.unwrap();
        assert_eq!(found, zone_id);
    }

    #[tokio::test]
    async fn find_zone_errors_when_zone_missing() {
        let env = setup().await;

        let err = env.client.find_zone("missing.com").await.unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
    }

    #[tokio::test]
    async fn find_zone_errors_on_unauthorized() {
        let env = setup().await;
        env.state.lock().unwrap().add_zone("example.com");

        let client = client_with_token(env.base_url.clone(), "wrong-token");
        let err = client.find_zone("example.com").await.unwrap_err();
        assert!(err.to_string().contains("returned error status"), "{err}");
    }

    #[tokio::test]
    async fn find_records_filters_by_name() {
        let env = setup().await;
        let zone_id = {
            let mut state = env.state.lock().unwrap();
            let zone_id = state.add_zone("example.com");
            state.add_record(&zone_id, "_acme-challenge.example.com", "TXT", "keep-me");
            state.add_record(&zone_id, "other.example.com", "TXT", "not-this-one");
            zone_id
        };

        let records = env
            .client
            .find_records(&zone_id, "_acme-challenge.example.com")
            .await
            .unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].content, "keep-me");
        assert_eq!(records[0].record_type, "TXT");
    }

    /// The mock server only serves `MOCK_MAX_PAGE_SIZE` (2) records per page, so 5 matching
    /// records span 3 pages. This verifies `find_records` actually pages through all of them
    /// instead of silently returning just the first page.
    #[tokio::test]
    async fn find_records_paginates_across_multiple_pages() {
        let env = setup().await;
        let zone_id = {
            let mut state = env.state.lock().unwrap();
            let zone_id = state.add_zone("example.com");
            for i in 0..5 {
                state.add_record(
                    &zone_id,
                    "_acme-challenge.example.com",
                    "TXT",
                    &format!("token-{i}"),
                );
            }
            // A non-matching record shouldn't leak into the results either.
            state.add_record(&zone_id, "other.example.com", "TXT", "not-this-one");
            zone_id
        };

        let records = env
            .client
            .find_records(&zone_id, "_acme-challenge.example.com")
            .await
            .unwrap();

        assert_eq!(records.len(), 5);
        let mut contents: Vec<&str> = records.iter().map(|r| r.content.as_str()).collect();
        contents.sort_unstable();
        assert_eq!(
            contents,
            vec!["token-0", "token-1", "token-2", "token-3", "token-4"]
        );
    }

    #[tokio::test]
    async fn find_records_errors_on_invalid_zone() {
        let env = setup().await;

        let err = env
            .client
            .find_records("nonexistent-zone-id", "foo")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("returned error status"), "{err}");
    }

    #[tokio::test]
    async fn create_adds_txt_record_in_correct_zone() {
        let env = setup().await;
        let zone_id = env.state.lock().unwrap().add_zone("example.com");

        env.client
            .create(
                "example.com",
                "_acme-challenge.example.com",
                Record::Txt("the-token".into()),
                120,
            )
            .await
            .unwrap();

        let (create_calls, records) = {
            let state = env.state.lock().unwrap();
            (state.create_calls.clone(), state.records[&zone_id].clone())
        };
        assert_eq!(create_calls, vec![("the-token".to_string(), 120)]);

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "_acme-challenge.example.com");
        assert_eq!(records[0].record_type, "TXT");
        assert_eq!(records[0].content, "the-token");
    }

    #[tokio::test]
    async fn create_errors_when_zone_missing() {
        let env = setup().await;

        let err = env
            .client
            .create(
                "missing.com",
                "_acme-challenge",
                Record::Txt("x".into()),
                60,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unable to find zone"), "{err}");
    }

    #[tokio::test]
    async fn create_errors_on_api_error() {
        let env = setup().await;
        env.state.lock().unwrap().add_zone("example.com");
        env.state.lock().unwrap().fail_create = true;

        let err = env
            .client
            .create(
                "example.com",
                "_acme-challenge.example.com",
                Record::Txt("x".into()),
                60,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("create dns_record API error"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn delete_only_removes_matching_txt_record() {
        let env = setup().await;
        let (zone_id, keep_wrong_content, keep_wrong_type, remove_id) = {
            let mut state = env.state.lock().unwrap();
            let zone_id = state.add_zone("example.com");
            let keep_wrong_content = state.add_record(
                &zone_id,
                "_acme-challenge.example.com",
                "TXT",
                "different-token",
            );
            let keep_wrong_type =
                state.add_record(&zone_id, "_acme-challenge.example.com", "A", "the-token");
            let remove_id =
                state.add_record(&zone_id, "_acme-challenge.example.com", "TXT", "the-token");
            drop(state);
            (zone_id, keep_wrong_content, keep_wrong_type, remove_id)
        };

        env.client
            .delete(
                "example.com",
                "_acme-challenge",
                &Record::Txt("the-token".into()),
            )
            .await
            .unwrap();

        let (delete_calls, remaining) = {
            let state = env.state.lock().unwrap();
            let remaining: Vec<String> = state.records[&zone_id]
                .iter()
                .map(|r| r.id.clone())
                .collect();
            (state.delete_calls.clone(), remaining)
        };
        assert_eq!(delete_calls, vec![remove_id]);
        assert_eq!(remaining.len(), 2);
        assert!(remaining.contains(&keep_wrong_content));
        assert!(remaining.contains(&keep_wrong_type));
    }

    #[tokio::test]
    async fn delete_is_noop_when_nothing_matches() {
        let env = setup().await;
        let zone_id = env.state.lock().unwrap().add_zone("example.com");
        env.state.lock().unwrap().add_record(
            &zone_id,
            "_acme-challenge.example.com",
            "TXT",
            "some-token",
        );

        env.client
            .delete(
                "example.com",
                "_acme-challenge",
                &Record::Txt("no-such-token".into()),
            )
            .await
            .unwrap();

        assert!(env.state.lock().unwrap().delete_calls.is_empty());
        assert_eq!(env.state.lock().unwrap().records[&zone_id].len(), 1);
    }

    #[tokio::test]
    async fn delete_errors_on_api_error() {
        let env = setup().await;
        let zone_id = env.state.lock().unwrap().add_zone("example.com");
        env.state.lock().unwrap().add_record(
            &zone_id,
            "_acme-challenge.example.com",
            "TXT",
            "the-token",
        );
        env.state.lock().unwrap().fail_delete = true;

        let err = env
            .client
            .delete(
                "example.com",
                "_acme-challenge",
                &Record::Txt("the-token".into()),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("API error"), "{err}");
    }

    /// An API that never answers must not stall a create or a delete (i.e. an ACME challenge
    /// cleanup) forever: the default HTTP client bounds every request.
    #[tokio::test]
    async fn requests_time_out_when_api_never_answers() {
        let url = spawn_silent_server().await;
        let client = Cloudflare::new_with_http_client(
            url,
            TOKEN.into(),
            http_client(Duration::from_millis(200)).unwrap(),
        )
        .unwrap();

        let create = client.create(
            "example.com",
            "_acme-challenge.example.com",
            Record::Txt("x".into()),
            60,
        );
        let err = tokio::time::timeout(Duration::from_secs(10), create)
            .await
            .expect("create must time out on its own")
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("zones request failed"),
            "{err:#}"
        );

        let record = Record::Txt("x".into());
        let delete = client.delete("example.com", "_acme-challenge", &record);
        tokio::time::timeout(Duration::from_secs(10), delete)
            .await
            .expect("delete must time out on its own")
            .unwrap_err();
    }

    /// DNS resolver that finds nothing, so ACME challenge tokens never verify
    struct NoRecords;

    #[async_trait]
    impl Resolves for NoRecords {
        async fn resolve(&self, _: RecordType, _: &str) -> Result<Vec<DnsRecord>, NetError> {
            Ok(vec![])
        }

        fn flush_cache(&self) {}
    }

    /// Removing an ACME challenge must finish even if Cloudflare is slow and the records span
    /// several pages, without holding the issuance result back beyond the cleanup wait.
    #[tokio::test]
    async fn slow_paginated_acme_cleanup_finishes_in_the_background() {
        const ISSUE_TIMEOUT: Duration = Duration::from_secs(1);
        const CLEANUP_WAIT: Duration = Duration::from_millis(100);

        let env = setup().await;
        let (zone_id, others) = {
            let mut state = env.state.lock().unwrap();
            let zone_id = state.add_zone("deleg.test");
            // Challenges of other issuances under the same name: with ours, 3 pages
            let others = (0..4)
                .map(|i| {
                    state.add_record(
                        &zone_id,
                        "_acme-challenge.foo.test.deleg.test",
                        "TXT",
                        &format!("other-{i}"),
                    )
                })
                .collect::<Vec<_>>();
            // The deletion then takes 5 requests: zone lookup, 3 pages & the DELETE
            state.delay = Duration::from_millis(250);
            drop(state);
            (zone_id, others)
        };

        let token_manager = Arc::new(TokenManagerDns::new(
            Arc::new(NoRecords),
            Arc::new(env.client),
            Some("deleg.test".into()),
        ));
        let ca = MockCa::new(Stall::Never, Arc::default());
        let cli = mock_client(ca, token_manager, |b| {
            b.with_issue_timeout(ISSUE_TIMEOUT)
                .with_cleanup_wait(CLEANUP_WAIT)
                .with_cleanup_timeout(Duration::from_secs(10))
        })
        .await;

        // The token never verifies, so the issuance times out with the challenge set up
        let start = Instant::now();
        let err = cli
            .issue(names(), None)
            .await
            .err()
            .expect("issuance must fail");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(start.elapsed() >= ISSUE_TIMEOUT + CLEANUP_WAIT);

        // Returned while the challenge was still being removed
        let records = || {
            env.state.lock().unwrap().records[&zone_id]
                .iter()
                .map(|x| x.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(records().len(), others.len() + 1);

        tokio::time::timeout(Duration::from_secs(10), cli.wait_for_cleanup())
            .await
            .expect("the cleanup must end");
        assert_eq!(env.state.lock().unwrap().delete_calls.len(), 1);
        assert_eq!(records(), others);
    }

    /// Sets & unsets ACME challenge tokens with Cloudflare, and takes them as verified.
    /// Unsetting the 2nd token that was set starts `skew` later, like a slower request would.
    struct SkewedTokens {
        tokens: TokenManagerDns,
        set: Mutex<Vec<String>>,
        skew: Duration,
    }

    #[async_trait]
    impl TokenManager for SkewedTokens {
        async fn set(&self, id: &str, token: &str) -> Result<(), Error> {
            self.set.lock().unwrap().push(token.into());
            self.tokens.set(id, token).await
        }

        async fn unset(&self, id: &str, token: &str) -> Result<(), Error> {
            let second = self.set.lock().unwrap().get(1).is_some_and(|x| x == token);
            if second {
                tokio::time::sleep(self.skew).await;
            }

            self.tokens.unset(id, token).await
        }

        async fn verify(&self, _id: &str, _token: &str) -> Result<(), Error> {
            Ok(())
        }
    }

    /// The tokens of a domain & of its wildcard share a record name. Removing one while
    /// the records of that name are listed page by page for the other mustn't make it missed.
    #[tokio::test]
    async fn acme_cleanup_removes_tokens_sharing_a_paginated_name() {
        const DELAY: Duration = Duration::from_millis(300);

        let env = setup().await;
        let (zone_id, other) = {
            let mut state = env.state.lock().unwrap();
            let zone_id = state.add_zone("deleg.test");
            // Followed by both tokens, the 2nd one alone on the 2nd page
            let other = state.add_record(
                &zone_id,
                "_acme-challenge.foo.test.deleg.test",
                "TXT",
                "other",
            );
            state.delay = DELAY;
            drop(state);
            (zone_id, other)
        };

        let token_manager = Arc::new(SkewedTokens {
            tokens: TokenManagerDns::new(
                Arc::new(NoRecords),
                Arc::new(env.client),
                Some("deleg.test".into()),
            ),
            set: Mutex::default(),
            // Removing the 1st token takes 4 requests: zone lookup, 2 pages & the DELETE.
            // Removing the 2nd one at the same time, skewed like this, would read its 1st page
            // before that DELETE and its 2nd page after it, when it moved to the 1st page.
            skew: DELAY * 3 / 2,
        });
        let ca = MockCa::new(Stall::Never, Arc::default());
        let cli = mock_client(ca, token_manager, |b| {
            b.with_cleanup_wait(Duration::from_secs(10))
        })
        .await;

        let res = cli.issue(names(), None).await;
        assert!(res.is_ok(), "{:?}", res.err());

        let (deletes, records) = {
            let state = env.state.lock().unwrap();
            let records = state.records[&zone_id].iter().map(|x| x.id.clone());
            (state.delete_calls.len(), records.collect::<Vec<_>>())
        };
        assert_eq!(deletes, 2);
        assert_eq!(records, vec![other]);
    }

    /// Two issuances for the same identifier, whose cleanups overlap: the 1st one's goes on in
    /// the background when the 2nd one's starts. Removing a token while the records of their
    /// shared name are listed page by page for the other one mustn't make that one missed.
    #[tokio::test]
    async fn acme_cleanups_of_overlapping_issuances_remove_both_tokens() {
        const DELAY: Duration = Duration::from_millis(300);
        const ISSUE_TIMEOUT: Duration = Duration::from_millis(1500);

        let env = setup().await;
        let (zone_id, other) = {
            let mut state = env.state.lock().unwrap();
            let zone_id = state.add_zone("deleg.test");
            // Followed by the tokens of both issuances, the 2nd one alone on the 2nd page
            let other = state.add_record(
                &zone_id,
                "_acme-challenge.foo.test.deleg.test",
                "TXT",
                "other",
            );
            state.delay = DELAY;
            drop(state);
            (zone_id, other)
        };

        let token_manager = Arc::new(SkewedTokens {
            tokens: TokenManagerDns::new(
                Arc::new(NoRecords),
                Arc::new(env.client),
                Some("deleg.test".into()),
            ),
            set: Mutex::default(),
            skew: Duration::ZERO,
        });
        // One token per order. The issuances get stuck after setting it, and time out.
        let ca = MockCa::new(Stall::OrderReady, Arc::default()).with_names(vec!["foo.test".into()]);
        let cli = mock_client(ca, token_manager, |b| {
            b.with_issue_timeout(ISSUE_TIMEOUT)
                .with_cleanup_wait(Duration::from_millis(100))
                .with_cleanup_timeout(Duration::from_secs(10))
        })
        .await;

        let records = || {
            env.state.lock().unwrap().records[&zone_id]
                .iter()
                .map(|x| x.id.clone())
                .collect::<Vec<_>>()
        };

        // Removing the 1st token takes 4 requests: zone lookup, 2 pages & the DELETE.
        // The cleanup of the 2nd issuance starts this much later, so that at the same time
        // it would read its 1st page before that DELETE and its 2nd page after it.
        let start_2nd = DELAY * 3 / 2;
        let issue = async |delay| {
            tokio::time::sleep(delay).await;
            cli.issue(vec!["foo.test".into()], None).await.err()
        };

        let errors: [_; 2] = tokio::join!(
            async {
                let err = issue(Duration::ZERO).await;
                // Returned with the removal still going on
                assert_eq!(records().len(), 3);
                err
            },
            issue(start_2nd),
        )
        .into();
        for err in errors {
            let err = err.expect("issuance must fail");
            assert!(err.to_string().contains("timed out"), "{err}");
        }

        tokio::time::timeout(Duration::from_secs(10), cli.wait_for_cleanup())
            .await
            .expect("the cleanups must end");
        assert_eq!(env.state.lock().unwrap().delete_calls.len(), 2);
        assert_eq!(records(), vec![other]);
    }

    /// End-to-end lifecycle through the public `DnsManager` trait: create a TXT record,
    /// confirm it's visible, delete it, confirm it's gone.
    #[tokio::test]
    async fn create_then_delete_round_trip() {
        let env = setup().await;
        let zone_id = env.state.lock().unwrap().add_zone("example.com");

        env.client
            .create(
                "example.com",
                "_acme-challenge.example.com",
                Record::Txt("round-trip-token".into()),
                60,
            )
            .await
            .unwrap();

        let records = env
            .client
            .find_records(&zone_id, "_acme-challenge.example.com")
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].content, "round-trip-token");

        env.client
            .delete(
                "example.com",
                "_acme-challenge",
                &Record::Txt("round-trip-token".into()),
            )
            .await
            .unwrap();

        let records = env
            .client
            .find_records(&zone_id, "_acme-challenge.example.com")
            .await
            .unwrap();
        assert!(records.is_empty());
    }
}

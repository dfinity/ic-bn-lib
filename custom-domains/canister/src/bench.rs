//! Test-only endpoints for measuring how many WASM instructions `CanisterState`'s
//! full-scan methods consume as a function of the number of domains held, plus a proxy that
//! makes inter-canister `http_request` calls to test replicated-execution access control.
//!
//! Gated behind the `bench` feature so none of this ships in a production build: it lets
//! the caller inject arbitrary synthetic domain entries directly into stable storage,
//! bypassing every validation `try_add_task` normally applies.

use candid::{CandidType, Principal};
use ic_cdk::{api::instruction_counter, call::Call, update};
use ic_custom_domains_canister_api::{
    ListCertificatesPageInput, MAX_TASK_FAILURES, TaskFailReason,
};
use ic_http_types::{HttpRequest, HttpResponse};
use serde::Deserialize;

use crate::{
    get_time_secs,
    metrics::export_metrics_as_http_response,
    state::{
        CertificateEntry, DomainEntry, export_expiring_domains_as_http_response, with_state,
        with_state_mut,
    },
};

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum BenchMethod {
    HasNextTask,
    FetchNextTask,
    ComputeStats,
    DomainsNearingExpiration,
    CleanupStaleDomains,
    /// `list_certificates_page` from the given start key, with the default limit
    ListCertificatesPage(Option<String>),
    /// What `http_request` runs for `/metrics`
    MetricsHttpRequest,
    /// What `http_request` runs for `/expired_domains`
    ExpiredDomainsHttpRequest,
}

/// Inserts `count` synthetic domain entries (keyed `bench-{start_index..start_index+count}.test`)
/// with a certificate validity window far from expiration/renewal, so the seeded entries are
/// inert: scanning them costs instructions, but doesn't trigger renewals or removals, keeping
/// repeated measurements against the same seeded set stable and comparable.
#[update]
fn bench_seed_domains(count: u64, start_index: u64) {
    let now = get_time_secs();

    with_state_mut(|state| {
        for i in 0..count {
            let mut entry = DomainEntry::new(None, now);
            entry.not_before = Some(now.saturating_sub(1_000_000));
            entry.not_after = Some(now + 1_000_000_000);
            state
                .domains
                .insert(format!("bench-{}.test", start_index + i), entry);
        }
    });
}

/// Inserts `count` never-issued domain entries (keyed `{prefix}{start_index..start_index+count}
/// .unissued.test`, with a long common prefix so that they sort as one block) shaped to be
/// costly to read: long names and failure reasons of `reason_len` bytes (at most 512 are
/// stored since failure reasons are bounded, more only by earlier versions). Their `Issue`
/// tasks ran out of retries and were dropped, so none of them is dispatchable.
#[update]
fn bench_seed_unissued_domains(count: u64, start_index: u64, reason_len: u64) {
    let now = get_time_secs();
    let prefix = "u".repeat(220);
    let reason = "x".repeat(reason_len as usize);

    with_state_mut(|state| {
        for i in 0..count {
            let mut entry = DomainEntry::new(None, now);
            entry.last_fail_time = Some(now);
            entry.failures_count = MAX_TASK_FAILURES;
            entry.last_failure_reason = Some(TaskFailReason::GenericFailure(reason.clone()));
            state.domains.insert(
                format!("{prefix}{:07}.unissued.test", start_index + i),
                entry,
            );
        }
    });
}

/// Inserts a domain with an issued certificate under `name`, nearing expiration if `expiring`
#[update]
fn bench_seed_certified_domain(name: String, expiring: bool) {
    let now = get_time_secs();

    with_state_mut(|state| {
        let mut entry = DomainEntry::new(None, now);
        entry.canister_id = Some(Principal::management_canister());
        entry.not_before = Some(now.saturating_sub(1_000_000));
        entry.not_after = Some(now + if expiring { 1_000 } else { 1_000_000_000 });
        state.domains.insert(name.clone(), entry);
        state.certificates.insert(name, CertificateEntry::default());
    });
}

#[update]
fn bench_domain_count() -> u64 {
    with_state(|state| state.domains.len())
}

/// Runs `method` once against the current state and returns the number of WASM instructions
/// it consumed (via `ic_cdk::api::instruction_counter`), isolated from the seeding cost above.
#[update]
fn bench_measure(method: BenchMethod) -> u64 {
    let now = get_time_secs();
    let start = instruction_counter();

    match method {
        BenchMethod::HasNextTask => {
            let _ = with_state(|state| state.has_next_task(now));
        }
        BenchMethod::FetchNextTask => {
            let _ = with_state_mut(|state| state.fetch_next_task(now));
        }
        BenchMethod::ComputeStats => {
            let _ = with_state(|state| state.compute_stats(now, false));
        }
        BenchMethod::DomainsNearingExpiration => {
            let _ = with_state(|state| state.domains_nearing_expiration(now, false));
        }
        BenchMethod::CleanupStaleDomains => {
            with_state_mut(|state| state.cleanup_stale_domains(now));
        }
        BenchMethod::ListCertificatesPage(start_key) => {
            let input = ListCertificatesPageInput {
                start_key,
                limit: None,
            };
            let _ = with_state(|state| state.list_certificates_page(input));
        }
        BenchMethod::MetricsHttpRequest => {
            let _ = export_metrics_as_http_response(now);
        }
        BenchMethod::ExpiredDomainsHttpRequest => {
            let _ = export_expiring_domains_as_http_response(now);
        }
    }

    instruction_counter() - start
}

/// Calls `http_request` on `target` as an inter-canister call, which runs in replicated mode
/// and bypasses `inspect_message`. Returns the HTTP status code, or the reject message.
#[update]
async fn bench_call_http_request(target: Principal, path: String) -> Result<u16, String> {
    let request = HttpRequest {
        method: "GET".to_string(),
        url: path,
        headers: vec![],
        body: Default::default(),
    };

    let response = Call::unbounded_wait(target, "http_request")
        .with_arg(request)
        .await
        .map_err(|err| err.to_string())?;

    response
        .candid::<HttpResponse>()
        .map(|response| response.status_code)
        .map_err(|err| err.to_string())
}

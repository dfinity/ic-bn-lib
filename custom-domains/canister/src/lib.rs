use std::time::Duration;

use candid::Principal;
use ic_cdk::{
    api::{
        accept_message, canister_version, data_certificate, in_replicated_execution, msg_caller,
        time,
    },
    init, inspect_message, post_upgrade, pre_upgrade, query, trap, update,
};
use ic_cdk_timers::{set_timer, set_timer_interval};
use ic_custom_domains_canister_api::{
    CertifiedListingError, FetchTaskError, FetchTaskResult, GetCertifiedListingStateResult,
    GetDomainEntryError, GetDomainEntryResult, GetDomainStatusError, GetDomainStatusResult,
    GetLastChangeTimeError, GetLastChangeTimeResult, HasNextTaskError, HasNextTaskResult, InitArg,
    InputTask, ListCertificatesPageCertifiedResult, ListCertificatesPageError,
    ListCertificatesPageInput, ListCertificatesPageResult, ListChangesCertifiedResult,
    ListChangesInput, ListDomainsPageError, ListDomainsPageInput, ListDomainsPageResult,
    RearmTimersError, RearmTimersResult, STALE_DOMAINS_CLEANUP_INTERVAL, SubmitTaskError,
    SubmitTaskResult, TaskResult, TryAddTaskError, TryAddTaskResult,
};
use ic_http_types::{HttpRequest, HttpResponse, HttpResponseBuilder};

use crate::{
    metrics::{METRICS, export_metrics_as_http_response, refresh_domain_stats},
    order_budget::{OrderBudget, OrderLimits, StoredOrderLimits, check_order_limits},
    state::{
        DOMAIN_STATS_REFRESH_INTERVAL, UtcTimestamp, clear_expiring_domains,
        export_expiring_domains_as_http_response, refresh_expiring_domains, with_state,
        with_state_mut,
    },
    storage::{AUTHORIZED_PRINCIPAL, ORDER_LIMITS, STATE},
};

/// Instructions that loading the state (which indexes the registry) and then building the
/// certified tree may take in `init`/`post_upgrade`, which may take up to 300B (with
/// deterministic time slicing), leaving room for the rest of the upgrade
const FIRST_LISTING_BUILD_STEP_INSTRUCTIONS: u64 = 100_000_000_000;

/// Instructions that each later step of the build may take, in a timer, which runs as an
/// update message (limited to 40B instructions)
const LISTING_BUILD_STEP_INSTRUCTIONS: u64 = 10_000_000_000;

/// Public metadata section (`icp:public <name>`, see `CERTIFIED_READS_METADATA`) that tells
/// clients, through a `read_state` request that the subnet certifies, that this version serves
/// certified queries
#[cfg(target_family = "wasm")]
#[unsafe(link_section = "icp:public custom_domains:certified_reads")]
#[used]
static CERTIFIED_READS_METADATA: [u8; 1] = *b"1";

#[cfg(feature = "bench")]
mod bench;
mod metrics;
mod order_budget;
mod registry;
mod state;
mod storage;
mod task_index;

/// Inspect ingress messages in the pre-consensus phase and reject early, if the caller is unauthorized
#[inspect_message]
fn inspect_message() {
    if !is_authorized_caller() {
        trap("message_inspection_failed: unauthorized call");
    }

    accept_message()
}

pub fn get_time_secs() -> UtcTimestamp {
    time() / 1_000_000_000
}

/// Sets the global timer to fire right away if it's inactive. Loading a snapshot into an
/// uninstalled canister leaves it inactive (the IC doesn't restore it), and `ic-cdk-timers`
/// never sets it again (its state, restored from the snapshot, records that it did), so no
/// timer would run anymore: neither the interval timers nor a listing build (certified queries
/// answer `NotReady` until it ends). The interval timers are always pending, so between
/// messages the global timer is inactive only then. Once it fires, `ic-cdk-timers` runs the
/// timers that are due and sets it again. An idle canister gets no update call, so
/// `has_next_task` reports a task while the timers seem stopped, for a worker to call
/// `fetch_next_task` (see `CanisterState::timers_stalled`).
pub fn rearm_global_timer() {
    #[cfg(target_family = "wasm")]
    {
        let previous = ic_cdk::api::global_timer_set(time());
        if previous != 0 {
            ic_cdk::api::global_timer_set(previous);
        }
    }
}

/// Fails closed: if no principal is configured, nobody is authorized.
/// The anonymous principal is never authorized.
fn is_authorized_caller() -> bool {
    let caller = msg_caller();
    caller != Principal::anonymous()
        && AUTHORIZED_PRINCIPAL.with(|p| *p.borrow().get() == Some(caller))
}

fn validate_caller<T>(unauthorized_error: T) -> Result<(), T> {
    if !is_authorized_caller() {
        return Err(unauthorized_error);
    }

    Ok(())
}

#[init]
fn init(init_arg: InitArg) {
    // An absent principal keeps the stored one (or none at all on a fresh install, which
    // rejects every caller), so an upgrade argument without it cannot remove access control.
    if let Some(principal) = init_arg.authorized_principal {
        if principal == Principal::anonymous() {
            trap("the anonymous principal cannot be the authorized principal");
        }
        AUTHORIZED_PRINCIPAL.with(|p| p.borrow_mut().set(Some(principal)));
    }

    // Likewise, absent order limits keep the stored ones (the defaults, if none are stored)
    if let Some(limits) = init_arg.order_limits {
        if let Err(err) = check_order_limits(&limits) {
            trap(format!("invalid order_limits: {err}"));
        }
        ORDER_LIMITS.with(|l| l.borrow_mut().set(StoredOrderLimits(Some(limits))));
    }
    let order_limits = ORDER_LIMITS
        .with(|l| l.borrow().get().0)
        .map_or_else(OrderLimits::default, OrderLimits::from);

    set_timer_interval(STALE_DOMAINS_CLEANUP_INTERVAL, async move || {
        cleanup_stale_domains(None);
    });

    // Refresh what `http_request` returns (it doesn't scan the registry), right away and then
    // periodically
    set_timer(Duration::ZERO, async { refresh_domain_snapshots() });
    set_timer_interval(DOMAIN_STATS_REFRESH_INTERVAL, || async {
        refresh_domain_snapshots()
    });

    METRICS.with(|cell| {
        let metrics = cell.borrow();
        metrics.last_upgrade_time.set(get_time_secs() as i64);
    });

    // The certified tree is kept on the heap: build it (from the stored listing, if it is up to
    // date, or else from the registry)
    with_state_mut(|state| {
        let now = get_time_secs();
        state.order_budget = OrderBudget::new(order_limits);
        state.record_timers_ran(now);
        state.init_last_change(now);
        state.start_listing_build(canister_version());
    });
    // Within what's left of the first step's budget after loading the state, which indexes the
    // registry (see `Registry::init`): an upgrade of a full registry takes no more than that
    build_listing(FIRST_LISTING_BUILD_STEP_INSTRUCTIONS.saturating_sub(state::instructions_used()));
}

/// Continues building the certified tree with at most `max_instructions` instructions, and if
/// it's not complete then, in a new message. The certified methods answer `NotReady` until then.
fn build_listing(max_instructions: u64) {
    if with_state_mut(|state| {
        let now = get_time_secs();
        state.record_timers_ran(now);
        state.record_listing_build_ran(now);
        state.build_listing_step(max_instructions, usize::MAX)
    }) {
        // Tombstones aren't dropped during the build
        set_timer(Duration::ZERO, async { prune_tombstones() });
    } else {
        set_timer(Duration::ZERO, async {
            build_listing(LISTING_BUILD_STEP_INSTRUCTIONS)
        });
    }
}

/// Drops the tombstones of the log of changes that are due (see
/// `CanisterState::prune_tombstones`), in new messages until none is
fn prune_tombstones() {
    if with_state_mut(|state| state.prune_tombstones(get_time_secs())) {
        set_timer(Duration::ZERO, async { prune_tombstones() });
    }
}

/// Refreshes the domain stats and, unless they show that no domain is nearing expiration, the
/// list of those domains, which `http_request` serves. Listing them takes another full scan,
/// which runs in a new message, as a full scan may take a large part of the instruction limit
/// of one.
fn refresh_domain_snapshots() {
    let now = get_time_secs();

    // A step of the listing build that traps schedules no next one, and the one-shot timer
    // that ran it is dropped: continue the build in a new message (see `listing_build_stalled`)
    if with_state(|state| state.listing_build_stalled(now)) {
        set_timer(Duration::ZERO, async {
            build_listing(LISTING_BUILD_STEP_INSTRUCTIONS)
        });
    }

    with_state_mut(|state| state.record_timers_ran(now));
    if refresh_domain_stats(now) == 0 {
        clear_expiring_domains(now);
    } else {
        set_timer(Duration::ZERO, async {
            refresh_expiring_domains(get_time_secs())
        });
    }
}

/// Runs one bounded cleanup pass from `start_key` and continues the sweep in a new message
/// until it reaches the end of the registry. Then drops the tombstones that are due, including
/// those of the registrations that the sweep removed.
fn cleanup_stale_domains(start_key: Option<String>) {
    let now = get_time_secs();
    match with_state_mut(|state| state.cleanup_stale_domains(now, start_key)) {
        Some(next_key) => {
            set_timer(Duration::ZERO, async move {
                cleanup_stale_domains(Some(next_key))
            });
        }
        None => {
            set_timer(Duration::ZERO, async { prune_tombstones() });
        }
    }
}

/// Run before every upgrade, to any version: records the registry that the stored listing
/// reflects, and that the tombstones are kept, so that the next version can tell whether they
/// are still up to date (see `CanisterState::start_listing_build`). It only rewrites a few bytes
/// of stable memory that `init` or `post_upgrade` allocated, so that it can't make an upgrade
/// fail.
#[pre_upgrade]
fn pre_upgrade() {
    STATE.with(|s| s.borrow_mut().save_listing_watermark(canister_version()));
}

/// Run every time a canister is upgraded
#[post_upgrade]
fn post_upgrade(init_arg: InitArg) {
    // Run the same initialization logic
    init(init_arg);

    // Upgrading from a version that kept the principal only on the heap leaves none stored:
    // fail the upgrade instead of silently locking out the authorized client. That first
    // upgrade must therefore pass a principal (see `InitArg::authorized_principal`).
    if AUTHORIZED_PRINCIPAL.with(|p| p.borrow().get().is_none()) {
        trap("no authorized principal stored or provided in the upgrade argument");
    }
}

#[query]
async fn get_domain_status(domain: String) -> GetDomainStatusResult {
    validate_caller(GetDomainStatusError::Unauthorized)?;
    let now = get_time_secs();
    with_state(|state| state.get_domain_status(domain, now))
}

#[query]
async fn get_domain_entry(domain: String) -> GetDomainEntryResult {
    validate_caller(GetDomainEntryError::Unauthorized)?;
    with_state(|state| state.get_domain_entry(domain))
}

#[query]
async fn has_next_task() -> HasNextTaskResult {
    validate_caller(HasNextTaskError::Unauthorized)?;
    let now = get_time_secs();
    with_state(|state| state.has_next_task(now))
}

#[update]
async fn fetch_next_task() -> FetchTaskResult {
    validate_caller(FetchTaskError::Unauthorized)?;
    rearm_global_timer();
    let now = get_time_secs();
    with_state_mut(|state| {
        state.record_timers_rearmed(now);
        state.fetch_next_task_with_metrics(now)
    })
}

#[update]
async fn submit_task_result(result: TaskResult) -> SubmitTaskResult {
    validate_caller(SubmitTaskError::Unauthorized)?;
    rearm_global_timer();
    let now = get_time_secs();
    with_state_mut(|state| {
        state.record_timers_rearmed(now);
        state.submit_task_result_with_metrics(result, now)
    })
}

#[update]
async fn try_add_task(task: InputTask) -> TryAddTaskResult {
    validate_caller(TryAddTaskError::Unauthorized)?;
    rearm_global_timer();
    let now = get_time_secs();
    with_state_mut(|state| {
        state.record_timers_rearmed(now);
        state.try_add_task_with_metrics(task, now)
    })
}

/// Sets the timers again if they seem to have stopped (see `rearm_global_timer`), and does
/// nothing else: for a client that reads the certified registrations, which answer `NotReady`
/// until the timers finish building the listing, when no worker calls the other update methods
#[update]
async fn rearm_timers() -> RearmTimersResult {
    validate_caller(RearmTimersError::Unauthorized)?;
    rearm_global_timer();
    let now = get_time_secs();
    with_state_mut(|state| state.record_timers_rearmed(now));
    Ok(())
}

#[query]
async fn get_last_change_time() -> GetLastChangeTimeResult {
    validate_caller(GetLastChangeTimeError::Unauthorized)?;
    with_state(|state| state.get_last_change_time())
}

#[query]
async fn list_certificates_page(input: ListCertificatesPageInput) -> ListCertificatesPageResult {
    validate_caller(ListCertificatesPageError::Unauthorized)?;
    // Called as an update, its reply may take less than a query's
    if in_replicated_execution() {
        with_state(|state| state.list_certificates_page_for_update(input))
    } else {
        with_state(|state| state.list_certificates_page(input))
    }
}

/// `last_change` with the data certificate & a witness that certify it, along with the root
/// hash of the listed registrations (see `ic_custom_domains_canister_api::certification`).
/// Only a query call gets a data certificate.
#[query]
fn get_certified_listing_state() -> GetCertifiedListingStateResult {
    validate_caller(CertifiedListingError::Unauthorized)?;
    let certificate = data_certificate().ok_or(CertifiedListingError::CertificateUnavailable)?;
    with_state(|state| state.certified_listing_state(certificate))
}

/// Like `list_certificates_page`, with the data certificate & a witness that certify the page.
/// Only a query call gets a data certificate.
#[query]
fn list_certificates_page_certified(
    input: ListCertificatesPageInput,
) -> ListCertificatesPageCertifiedResult {
    validate_caller(CertifiedListingError::Unauthorized)?;
    let certificate = data_certificate().ok_or(CertifiedListingError::CertificateUnavailable)?;
    with_state(|state| state.list_certificates_page_certified(input, certificate))
}

/// A page of the log of changes of the listed registrations, with the data certificate & a
/// witness that certify it (see `ic_custom_domains_canister_api::certification`). Only a query
/// call gets a data certificate.
#[query]
fn list_changes_certified(input: ListChangesInput) -> ListChangesCertifiedResult {
    validate_caller(CertifiedListingError::Unauthorized)?;
    let certificate = data_certificate().ok_or(CertifiedListingError::CertificateUnavailable)?;
    with_state(|state| state.list_changes_certified(input, certificate))
}

#[query]
async fn list_domains_page(input: ListDomainsPageInput) -> ListDomainsPageResult {
    validate_caller(ListDomainsPageError::Unauthorized)?;
    with_state(|state| state.list_domains_page(input))
}

/// Serves the metrics and the domains nearing expiration. Anyone may query it, so it doesn't
/// scan the registry: it serves the stats and the list that the timers last stored (see
/// `refresh_domain_snapshots`), at most `DOMAIN_STATS_REFRESH_INTERVAL` old while the timers
/// run. The metrics tell when they were stored, as the timers can stop (see
/// `rearm_global_timer`).
#[query]
fn http_request(request: HttpRequest) -> HttpResponse {
    // In replicated mode (inter-canister call or ingress update) this canister pays for the
    // call, so only the authorized principal may make it that way.
    if in_replicated_execution() && !is_authorized_caller() {
        trap("unauthorized replicated http_request call");
    }

    match request.path() {
        "/metrics" => export_metrics_as_http_response(get_time_secs()),
        "/expired_domains" => export_expiring_domains_as_http_response(),
        _ => HttpResponseBuilder::not_found().build(),
    }
}

// The `bench` feature adds extra test-only endpoints that intentionally aren't part of
// the public candid interface, so this check doesn't apply to that build configuration.
#[cfg(all(test, not(feature = "bench")))]
mod tests {
    use std::{env, fs::read_to_string, path::PathBuf};

    use candid_parser::utils::{CandidSource, service_equal};

    use super::*;

    fn source_to_str(source: &CandidSource) -> String {
        match source {
            CandidSource::File(f) => read_to_string(f).unwrap_or_else(|_| "".to_string()),
            CandidSource::Text(t) => t.to_string(),
        }
    }

    fn check_service_equal(new_name: &str, new: CandidSource, old_name: &str, old: CandidSource) {
        let new_str = source_to_str(&new);
        let old_str = source_to_str(&old);

        match service_equal(new, old) {
            Ok(_) => {}
            Err(e) => {
                eprintln!(
                    "{new_name} is not compatible with {old_name}!\n\n\
                    {new_name}:\n{new_str}\n\n\
                    {old_name}:\n{old_str}\n"
                );
                panic!("Candid interface mismatch: {e:?}");
            }
        }
    }

    #[test]
    fn check_candid_interface_compatibility() {
        candid::export_service!();

        let new_interface = __export_service();

        // check the public interface against the actual one
        let canister_did = "canister_backend.did";
        let old_interface =
            PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join(canister_did);

        check_service_equal(
            "actual candid interface",
            candid_parser::utils::CandidSource::Text(&new_interface),
            "declared candid interface in {canister_did} file",
            candid_parser::utils::CandidSource::File(old_interface.as_path()),
        );
    }
}

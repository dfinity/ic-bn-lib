//! Test-only endpoints for measuring how many WASM instructions `CanisterState`'s
//! full-scan methods consume as a function of the number of domains held, plus a proxy that
//! makes inter-canister `http_request` calls to test replicated-execution access control.
//!
//! Gated behind the `bench` feature so none of this ships in a production build: it lets
//! the caller inject arbitrary synthetic domain entries directly into stable storage,
//! bypassing every validation `try_add_task` normally applies.

use std::time::Duration;

use candid::{CandidType, Principal};
use ic_cdk::{
    api::{canister_version, instruction_counter},
    call::Call,
    update,
};
use ic_custom_domains_canister_api::{
    ChangeKey, EXPIRED_DOMAIN_EXPIRATION_TIME, ListCertificatesPageInput, ListChangesInput,
    MAX_TASK_FAILURES, TaskFailReason, TaskKind, UNREGISTERED_DOMAIN_EXPIRATION_TIME,
};
use ic_http_types::{HttpRequest, HttpResponse};
use serde::Deserialize;

use crate::{
    get_time_secs,
    state::{
        CanisterState, CertificateEntry, DomainEntry, TASK_INDEX_REFRESH_INSTRUCTIONS, with_state,
        with_state_mut,
    },
};

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum BenchMethod {
    HasNextTask,
    FetchNextTask,
    ComputeStats,
    DomainsNearingExpiration,
    /// `list_certificates_page` from the given start key, with the default limit
    ListCertificatesPage(Option<String>),
    /// `http_request` for `/metrics`, with the decoding of its argument and the encoding of its
    /// reply (see `measure_http_request`)
    MetricsHttpRequest,
    /// `http_request` for `/expired_domains`, as above
    ExpiredDomainsHttpRequest,
    /// `list_certificates_page_certified` from the given start key, with the given limit
    /// (the default if none), and the encoding of its reply, with a stand-in for the data
    /// certificate (see `BENCH_DATA_CERTIFICATE_LEN`)
    ListCertificatesPageCertified(Option<String>, Option<u32>),
    /// `get_certified_listing_state` and the encoding of its reply, as above
    CertifiedListingState,
    /// `list_changes_certified` of the changes since the given version, with the given limit
    /// (the default if none), and the encoding of its reply, as above
    ListChangesCertified(u64, Option<u32>),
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

/// Inserts `count` live entries like `bench_seed_domains` does, but each holding a pending task
/// that ran out of retries before that cap applied to it (so `cleanup_stale_domains` has to
/// rewrite it), along with a failure reason of `reason_len` bytes, like those stored before
/// failure reasons were bounded.
#[update]
fn bench_seed_exhausted_domains(count: u64, start_index: u64, reason_len: u64) {
    let now = get_time_secs();

    with_state_mut(|state| {
        for i in 0..count {
            let mut entry = DomainEntry::new(Some(TaskKind::Update), now);
            entry.not_before = Some(now.saturating_sub(1_000_000));
            entry.not_after = Some(now + 1_000_000_000);
            entry.failures_count = MAX_TASK_FAILURES;
            entry.last_fail_time = Some(now);
            entry.last_failure_reason = Some(TaskFailReason::GenericFailure(
                "x".repeat(reason_len as usize),
            ));
            state
                .domains
                .insert(format!("bench-{}.test", start_index + i), entry);
        }
    });
}

/// Inserts `count` never-issued domain entries (keyed `{prefix}{start_index..start_index+count}
/// .r{i % groups}-pending.test`, with a long common prefix) with a pending `Issue` task, shaped to
/// be costly to read: long names, and a failure reason of `reason_len` bytes from an attempt that
/// failed long enough ago to be retried. They're spread over `groups` canisters (and as many
/// registrable domains, `r{i % groups}-pending.test`, as `test` isn't a public suffix). Then
/// evaluates them in the index of the tasks, as `fetch_next_task` does, so that what it measures
/// next doesn't depend on how many were seeded.
#[update]
fn bench_seed_pending_domains(count: u64, start_index: u64, groups: u64, reason_len: u64) {
    let now = get_time_secs();
    let prefix = "p".repeat(220);
    let reason = "x".repeat(reason_len as usize);

    with_state_mut(|state| {
        for i in start_index..start_index + count {
            let mut entry = DomainEntry::new(Some(TaskKind::Issue), now);
            entry.task_created_at = Some(now.saturating_sub(3600));
            entry.last_fail_time = Some(now.saturating_sub(3600));
            entry.failures_count = 1;
            entry.last_failure_reason = Some(TaskFailReason::GenericFailure(reason.clone()));
            entry.validated_canister_id = Some(Principal::from_slice(&(i % groups).to_be_bytes()));
            state.domains.insert(
                format!("{prefix}{i:07}.r{}-pending.test", i % groups),
                entry,
            );
        }
        state
            .domains
            .tasks_mut()
            .refresh(now, state.dispatching.as_ref(), u64::MAX);
    });
}

/// Returns the instructions that indexing the registry took when the state was last loaded,
/// in `init` or `post_upgrade` (see `Registry::init`)
#[update]
fn bench_last_index_instructions() -> u64 {
    crate::registry::LAST_INDEX_INSTRUCTIONS.get()
}

/// Evaluates the tasks of the index as `fetch_next_task` does, within the same budget, and
/// returns the instructions it took, along with the number of entries with a task, of waiting
/// tasks, of pending wakeups, and of changes still to evaluate
#[update]
fn bench_refresh_tasks() -> (u64, (u64, u64, u64, u64)) {
    let now = get_time_secs();

    with_state_mut(|state| {
        let start = instruction_counter();
        state.domains.tasks_mut().refresh(
            now,
            state.dispatching.as_ref(),
            start.saturating_add(TASK_INDEX_REFRESH_INSTRUCTIONS),
        );
        let used = instruction_counter() - start;

        let (tasks, waiting, wakeups, changed) = state.domains.tasks().sizes();
        (
            used,
            (tasks as u64, waiting as u64, wakeups as u64, changed as u64),
        )
    })
}

/// Inserts a domain with an issued certificate under `name`, nearing expiration if `expiring`,
/// stored like those of `bench_seed_expired_domains`
#[update]
fn bench_seed_certified_domain(name: String, expiring: bool) {
    let now = get_time_secs();
    let validity = if expiring { 1_000 } else { 1_000_000_000 };

    with_state_mut(|state| {
        seed_listed(state, name, now, validity, 8192, 512);
        state.flush_listing(now);
    });
}

/// Inserts `count` registrations with a certificate and a canister (keyed
/// `bench-listed-{start_index..start_index+count}.test`), with a certificate and a key of
/// `cert_len` and `key_len` bytes, through the same path as task results, so that they are
/// listed and certified. Listing each costs about 2.5M instructions (for 8.7 KB of blobs), so
/// keep `count` within a few thousands per call.
#[update]
fn bench_seed_listed(count: u64, start_index: u64, cert_len: u64, key_len: u64) {
    let now = get_time_secs();

    with_state_mut(|state| {
        for i in 0..count {
            seed_listed(
                state,
                format!("bench-listed-{}.test", start_index + i),
                now,
                1_000_000_000,
                cert_len as usize,
                key_len as usize,
            );
        }
        state.flush_listing(now);
    });
}

/// Stores a registration that `list_certificates_page` lists, with blobs whose high-valued bytes
/// CBOR encodes in two bytes each, like most bytes of a ciphertext
fn seed_listed(
    state: &mut CanisterState,
    name: String,
    now: u64,
    validity: u64,
    cert_len: usize,
    key_len: usize,
) {
    let mut entry = DomainEntry::new(None, now);
    entry.canister_id = Some(Principal::management_canister());
    entry.not_before = Some(now.saturating_sub(1_000_000));
    entry.not_after = Some(now + validity);
    state.put_domain(name.clone(), entry);
    state.put_certificate(
        name,
        CertificateEntry {
            enc_cert: vec![0xff; cert_len],
            enc_priv_key: vec![0xff; key_len],
        },
    );
}

/// Runs one step of building the certified tree (see `CanisterState::build_listing_step`), of
/// at most `max_entries` entries, and returns the instructions it took and whether the build is
/// complete. If `restart`, it starts the build anew first (which isn't measured), as after an
/// upgrade, and if `migrate`, as after the first upgrade to a version that certifies the
/// listing, which stores it for the first time.
#[update]
fn bench_listing_build_step(restart: bool, migrate: bool, max_entries: u64) -> (u64, bool) {
    with_state_mut(|state| {
        if restart {
            // As `pre_upgrade` and `post_upgrade` do. Without the registry recorded by the
            // former, the latter discards the stored listing, and the migration stores every
            // entry anew, as when none is stored yet.
            let version = canister_version();
            if migrate {
                state.listing_watermark.set(None);
            } else {
                state.save_listing_watermark(version);
            }
            state.start_listing_build(version + 1);
        }

        let start = instruction_counter();
        let complete = state.build_listing_step(u64::MAX, max_entries as usize);
        (instruction_counter() - start, complete)
    })
}

/// Starts a rebuild of the listing, as `post_upgrade` does, but continued by timers of
/// `max_entries` entries each, so that it spans many messages
#[update]
fn bench_start_listing_build(max_entries: u64) {
    with_state_mut(|state| {
        let version = canister_version();
        state.save_listing_watermark(version);
        state.start_listing_build(version + 1);
    });
    continue_listing_build(max_entries as usize);
}

fn continue_listing_build(max_entries: usize) {
    if !with_state_mut(|state| {
        state.record_timers_ran(crate::get_time_secs());
        state.build_listing_step(u64::MAX, max_entries)
    }) {
        ic_cdk_timers::set_timer(Duration::ZERO, async move {
            continue_listing_build(max_entries)
        });
    }
}

/// Whether a listing build is in progress, and the number of entries of the certified tree
#[update]
fn bench_listing_build_progress() -> (bool, u64) {
    with_state(|state| {
        (
            state.listing_build.is_some(),
            state.certified.iter().count() as u64,
        )
    })
}

/// The lowest and the highest version of the entries of the stored listing (see
/// `ListingEntry`): a build that computes the listing from the registry sets them to the
/// `last_change` of the build, while a rebuild from the stored listing keeps them
#[update]
fn bench_listing_versions() -> (u64, u64) {
    with_state(|state| {
        state.listing.values().fold((u64::MAX, 0), |(min, max), e| {
            (min.min(e.version), max.max(e.version))
        })
    })
}

/// Number of listed registrations and size of the WASM heap, in bytes
#[update]
fn bench_listing_size() -> (u64, u64) {
    #[cfg(target_family = "wasm")]
    let heap = core::arch::wasm32::memory_size::<0>() as u64 * 65536;
    #[cfg(not(target_family = "wasm"))]
    let heap = 0;
    (with_state(|state| state.listing.len()), heap)
}

/// Adds `count` tombstones (of `bench-gone-{start_index..start_index+count}.test`) to the log of
/// changes, of registrations removed from the listing at `removed_at`, at increasing versions
/// from `version` on, as removals in separate messages get
#[update]
fn bench_seed_tombstones(count: u64, start_index: u64, version: u64, removed_at: u64) {
    with_state_mut(|state| {
        for i in 0..count {
            let domain = format!("bench-gone-{}.test", start_index + i);
            state.add_tombstone(&domain, version + i, removed_at);
        }
    });
}

/// The number of tombstones and the log floor
#[update]
fn bench_tombstones() -> (u64, u64) {
    with_state(|state| (state.tombstones.len(), *state.log_floor.get()))
}

/// Runs one step of dropping the tombstones that are due (see
/// `CanisterState::prune_tombstones`), and returns the instructions it took, whether more are
/// due, and then the number of tombstones and the log floor
#[update]
fn bench_measure_prune() -> (u64, bool, u64, u64) {
    let now = get_time_secs();
    with_state_mut(|state| {
        let start = instruction_counter();
        let more = state.prune_tombstones(now);
        let used = instruction_counter() - start;
        (used, more, state.tombstones.len(), *state.log_floor.get())
    })
}

/// Inserts `count` domain entries that `cleanup_stale_domains` has to remove. They are either
/// never-issued entries whose registration has expired, like abandoned registrations (keyed
/// `bench-expired-{start_index..start_index+count}.test`), or, if `issued`, listed entries whose
/// certificate expired `EXPIRED_DOMAIN_EXPIRATION_TIME` ago, whose removal also deletes their
/// stored certificate and their listing (keyed `bench-cert-expired-{start_index..start_index+count}.test`).
/// Listing each takes ~2.5M instructions, so keep `count` within a few thousands then.
#[update]
fn bench_seed_expired_domains(count: u64, start_index: u64, issued: bool) {
    let now = get_time_secs();
    let created_at = now.saturating_sub(UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs());
    let not_after = now.saturating_sub(EXPIRED_DOMAIN_EXPIRATION_TIME.as_secs());

    with_state_mut(|state| {
        for i in 0..count {
            if !issued {
                let entry = DomainEntry::new(Some(TaskKind::Issue), created_at);
                state
                    .domains
                    .insert(format!("bench-expired-{}.test", start_index + i), entry);
                continue;
            }

            // Listed (and certified), so that removing them updates the listing too
            let domain = format!("bench-cert-expired-{}.test", start_index + i);
            let mut entry = DomainEntry::new(None, created_at);
            entry.canister_id = Some(Principal::management_canister());
            entry.not_before = Some(not_after.saturating_sub(1_000_000));
            entry.not_after = Some(not_after);
            state.put_domain(domain.clone(), entry);
            // Sized like an encrypted certificate chain and private key, with high-valued bytes,
            // which CBOR encodes in two bytes each like most bytes of a ciphertext
            let cert = CertificateEntry {
                enc_cert: vec![0xff; 8192],
                enc_priv_key: vec![0xff; 512],
            };
            state.put_certificate(domain, cert);
        }
        state.flush_listing(now);
    });
}

/// Runs one `cleanup_stale_domains` pass from `start_key` and returns the number of WASM
/// instructions it consumed, along with the key the next pass of the sweep starts from.
#[update]
fn bench_measure_cleanup(start_key: Option<String>) -> (u64, Option<String>) {
    let now = get_time_secs();
    let start = instruction_counter();
    let next_key = with_state_mut(|state| state.cleanup_stale_domains(now, start_key));

    (instruction_counter() - start, next_key)
}

#[update]
fn bench_domain_count() -> u64 {
    with_state(|state| state.domains.len())
}

/// Size of the stand-in for the data certificate of a certified query's reply (there's none in
/// an update call): more than a mainnet one with its subnet delegation takes
const BENCH_DATA_CERTIFICATE_LEN: usize = 8 * 1024;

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
            let _ = with_state(|state| state.compute_stats(now));
        }
        BenchMethod::DomainsNearingExpiration => {
            let _ = with_state(|state| state.domains_nearing_expiration(now));
        }
        BenchMethod::ListCertificatesPage(start_key) => {
            let input = ListCertificatesPageInput {
                start_key,
                limit: None,
            };
            let _ = with_state(|state| state.list_certificates_page(input));
        }
        BenchMethod::MetricsHttpRequest => return measure_http_request("/metrics"),
        BenchMethod::ExpiredDomainsHttpRequest => return measure_http_request("/expired_domains"),
        BenchMethod::ListCertificatesPageCertified(start_key, limit) => {
            let input = ListCertificatesPageInput { start_key, limit };
            let certificate = vec![0; BENCH_DATA_CERTIFICATE_LEN];
            let page =
                with_state(|state| state.list_certificates_page_certified(input, certificate));
            std::hint::black_box(candid::encode_one(page).ok());
        }
        BenchMethod::CertifiedListingState => {
            let certificate = vec![0; BENCH_DATA_CERTIFICATE_LEN];
            let listing_state = with_state(|state| state.certified_listing_state(certificate));
            std::hint::black_box(candid::encode_one(listing_state).ok());
        }
        BenchMethod::ListChangesCertified(since, limit) => {
            let input = ListChangesInput {
                start: ChangeKey::after(since),
                limit,
            };
            let certificate = vec![0; BENCH_DATA_CERTIFICATE_LEN];
            let page = with_state(|state| state.list_changes_certified(input, certificate));
            std::hint::black_box(candid::encode_one(page).ok());
        }
    }

    instruction_counter() - start
}

/// Runs `http_request` for `path` as its entry point does (see `ic_cdk::query`): decodes the
/// argument, handles the request and encodes the reply. Returns the number of instructions that
/// took, without those of making the argument. As this runs in replicated mode, `http_request`
/// traps unless the caller is the authorized principal.
fn measure_http_request(path: &str) -> u64 {
    let request = HttpRequest {
        method: "GET".to_string(),
        url: path.to_string(),
        headers: vec![],
        body: Default::default(),
    };
    let arg = candid::encode_one(request).expect("failed to encode the request");

    let start = instruction_counter();
    let mut config = candid::DecoderConfig::new();
    config.set_skipping_quota(10_000);
    let (request,) = candid::utils::decode_args_with_config::<(HttpRequest,)>(&arg, &config)
        .expect("failed to decode the request");
    let response = crate::http_request(request);
    std::hint::black_box(candid::encode_one(response).expect("failed to encode the reply"));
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

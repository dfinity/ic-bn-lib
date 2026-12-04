//! Measures how many WASM instructions `CanisterState`'s full-scan methods
//! (`has_next_task`, `fetch_next_task`, `compute_stats`, `domains_nearing_expiration`,
//! `cleanup_stale_domains`) consume as a function of the number of domains held, then
//! extrapolates the domain count at which each would hit the IC's 40B-instruction
//! per-message budget of update calls (and timers), where they run. It also checks that what
//! query calls run stays within the much lower budget of a query execution at full capacity.
//!
//! Requires a canister WASM built with the `bench` feature (see `BENCH_CANISTER_WASM_PATH`
//! in `run_tests.sh`), which adds test-only endpoints to seed synthetic domains directly into
//! stable storage and to report `ic_cdk::api::instruction_counter()` deltas around a call.

use std::time::Duration;

use anyhow::anyhow;
use candid::{CandidType, Decode, Encode, Principal};
use ic_custom_domains_canister_api::{
    CertificatesPage, InitArg, ListCertificatesPageError, ListCertificatesPageInput, TaskKind,
};
use serde::Deserialize;
use tracing::info;

use super::helpers::{TestEnv, init_logging};

/// Per-message instruction limit enforced by the IC for a single update call execution
/// (with deterministic time slicing). It does not apply to query methods.
const INSTRUCTION_LIMIT: u64 = 40_000_000_000;

/// Instruction limit enforced by the IC for a single execution of a query method, also when it
/// is called as an update call (as `CanisterClient::all_registrations(true)` does)
const QUERY_INSTRUCTION_LIMIT: u64 = 5_000_000_000;

/// Mirrors `ic_custom_domains_canister::storage::MAX_STORED_DOMAINS`
const MAX_STORED_DOMAINS: u64 = 1_000_000;

/// Mirrors `ic_custom_domains_canister::state::MAX_QUERY_SCANNED_ENTRIES`
const MAX_QUERY_SCANNED_ENTRIES: u64 = 50_000;

/// Length of the failure reasons stored since they are bounded
const MAX_FAILURE_REASON_LEN: u64 = 512;

/// Ceiling on the instructions of the query paths, well below the query instruction limit. Above
/// the 2.5B at which the canister stops its scans, to allow for the entry read when the budget
/// runs out and for building the reply.
const QUERY_BUDGET: u64 = 3_000_000_000;

/// Domain counts to sample. Kept well below `MAX_STORED_DOMAINS` (1_000_000) so the run stays
/// fast; the linear scaling law measured over these points is then extrapolated further.
const SAMPLE_POINTS: [u64; 5] = [0, 5_000, 20_000, 50_000, 100_000];

/// Synthetic domains seeded per `bench_seed_domains` call, chosen to keep each seeding call
/// itself comfortably under the instruction limit.
const SEED_CHUNK: u64 = 20_000;

/// Mirrors `ic_custom_domains_canister::bench::BenchMethod`. Candid matches enum variants by
/// name, not declaration order, so this only needs matching variant names.
#[derive(CandidType, Deserialize, Clone, Debug)]
enum BenchMethod {
    HasNextTask,
    FetchNextTask,
    ComputeStats,
    DomainsNearingExpiration,
    CleanupStaleDomains,
    ListCertificatesPage(Option<String>),
    MetricsHttpRequest,
    ExpiredDomainsHttpRequest,
}

const METHODS: [(&str, BenchMethod); 5] = [
    ("has_next_task", BenchMethod::HasNextTask),
    ("fetch_next_task", BenchMethod::FetchNextTask),
    ("compute_stats", BenchMethod::ComputeStats),
    (
        "domains_nearing_expiration",
        BenchMethod::DomainsNearingExpiration,
    ),
    ("cleanup_stale_domains", BenchMethod::CleanupStaleDomains),
];

async fn seed_up_to(env: &TestEnv, target: u64, mut current: u64) -> anyhow::Result<u64> {
    while current < target {
        let chunk = (target - current).min(SEED_CHUNK);
        let arg = Encode!(&chunk, &current)?;

        env.pic
            .update_call(env.canister_id, env.sender, "bench_seed_domains", arg)
            .await
            .map_err(|e| anyhow!("bench_seed_domains failed: {e}"))?;

        current += chunk;
    }

    Ok(current)
}

async fn measure(env: &TestEnv, method: BenchMethod) -> anyhow::Result<u64> {
    let arg = Encode!(&method)?;

    let result = env
        .pic
        .update_call(env.canister_id, env.sender, "bench_measure", arg)
        .await
        .map_err(|e| anyhow!("bench_measure failed: {e}"))?;

    Decode!(&result, u64).map_err(|e| anyhow!("failed to decode bench_measure result: {e}"))
}

/// Mirrors `ic_http_types::HttpRequest`
#[derive(CandidType)]
struct HttpRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// The subset of `ic_http_types::HttpResponse` this test needs
#[derive(CandidType, Deserialize)]
struct HttpResponse {
    body: Vec<u8>,
}

/// Returns the body of `http_request` for `path`, called as an anonymous query
async fn http_get(env: &TestEnv, path: &str) -> anyhow::Result<String> {
    let request = HttpRequest {
        method: "GET".to_string(),
        url: path.to_string(),
        headers: vec![],
        body: vec![],
    };
    let result = env
        .pic
        .query_call(
            env.canister_id,
            Principal::anonymous(),
            "http_request",
            Encode!(&request)?,
        )
        .await
        .map_err(|e| anyhow!("http_request failed: {e}"))?;

    Ok(String::from_utf8(Decode!(&result, HttpResponse)?.body)?)
}

/// Ordinary least-squares fit of `instructions ~= intercept + slope * domains`.
fn linear_fit(points: &[(f64, f64)]) -> (f64, f64) {
    let n = points.len() as f64;
    let sum_x: f64 = points.iter().map(|(x, _)| x).sum();
    let sum_y: f64 = points.iter().map(|(_, y)| y).sum();
    let sum_xx: f64 = points.iter().map(|(x, _)| x * x).sum();
    let sum_xy: f64 = points.iter().map(|(x, y)| x * y).sum();

    let slope = n.mul_add(sum_xy, -(sum_x * sum_y)) / n.mul_add(sum_xx, -(sum_x * sum_x));
    let intercept = slope.mul_add(-sum_x, sum_y) / n;

    (slope, intercept)
}

#[ignore]
#[tokio::test]
async fn test_instruction_scaling_with_domain_count() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    let mut current: u64 = 0;
    // instructions[method_index][sample_index]
    let mut instructions: Vec<Vec<u64>> = vec![Vec::new(); METHODS.len()];

    for &n in &SAMPLE_POINTS {
        current = seed_up_to(&env, n, current).await?;

        for (i, (name, method)) in METHODS.iter().enumerate() {
            let used = measure(&env, method.clone()).await?;
            info!("domains={n:>8} {name:<28} instructions={used}");
            instructions[i].push(used);

            assert!(
                used < INSTRUCTION_LIMIT,
                "{name} used {used} instructions with {n} domains, exceeding the {INSTRUCTION_LIMIT} budget"
            );
        }
    }

    info!("--- extrapolation to the 40B instruction budget ---");
    for (i, (name, _)) in METHODS.iter().enumerate() {
        let points: Vec<(f64, f64)> = SAMPLE_POINTS
            .iter()
            .zip(&instructions[i])
            .map(|(&n, &used)| (n as f64, used as f64))
            .collect();

        let (per_domain, fixed) = linear_fit(&points);
        let max_domains = if per_domain > 0.0 {
            ((INSTRUCTION_LIMIT as f64 - fixed) / per_domain) as i64
        } else {
            i64::MAX
        };

        info!(
            "{name}: ~{per_domain:.2} instructions/domain + {fixed:.0} fixed overhead => \
             estimated max ~{max_domains} domains before hitting the {INSTRUCTION_LIMIT} instruction budget"
        );
    }

    Ok(())
}

/// Seeds never-issued entries `from..to` (see `bench_seed_unissued_domains`), `chunk` per call
async fn seed_unissued(
    env: &TestEnv,
    from: u64,
    to: u64,
    reason_len: u64,
    chunk: u64,
) -> anyhow::Result<()> {
    let mut current = from;
    while current < to {
        let count = (to - current).min(chunk);
        env.pic
            .update_call(
                env.canister_id,
                env.sender,
                "bench_seed_unissued_domains",
                Encode!(&count, &current, &reason_len)?,
            )
            .await
            .map_err(|e| anyhow!("bench_seed_unissued_domains failed: {e}"))?;
        current += count;
    }

    Ok(())
}

async fn seed_certified(env: &TestEnv, names: &[String], expiring: bool) -> anyhow::Result<()> {
    for name in names {
        env.pic
            .update_call(
                env.canister_id,
                env.sender,
                "bench_seed_certified_domain",
                Encode!(name, &expiring)?,
            )
            .await
            .map_err(|e| anyhow!("bench_seed_certified_domain failed: {e}"))?;
    }

    Ok(())
}

/// Lists all certified domains page by page as `CanisterClient::all_registrations` does,
/// checking that no page uses more than `QUERY_BUDGET` instructions
async fn list_certified(env: &TestEnv) -> anyhow::Result<Vec<String>> {
    let mut listed = Vec::new();
    let mut start_key = None;
    let mut pages = 0;
    loop {
        let used = measure(env, BenchMethod::ListCertificatesPage(start_key.clone())).await?;
        info!("list_certificates_page from {start_key:?} instructions={used}");
        assert!(
            used < QUERY_BUDGET,
            "list_certificates_page used {used} instructions"
        );

        let input = ListCertificatesPageInput {
            start_key,
            limit: None,
        };
        let result = env
            .pic
            .query_call(
                env.canister_id,
                env.sender,
                "list_certificates_page",
                Encode!(&input)?,
            )
            .await
            .map_err(|e| anyhow!("list_certificates_page failed: {e}"))?;
        let page = Decode!(&result, Result<CertificatesPage, ListCertificatesPageError>)?
            .map_err(|e| anyhow!("list_certificates_page failed: {e:?}"))?;

        pages += 1;
        listed.extend(page.items.into_iter().map(|item| item.domain));
        start_key = page.next_key;
        if start_key.is_none() {
            break;
        }
    }

    info!("listed {} certified domains in {pages} pages", listed.len());
    Ok(listed)
}

/// Checks that the query-executed paths of `has_next_task` and `http_request` use less than
/// `QUERY_BUDGET` instructions
async fn check_query_methods(env: &TestEnv, label: &str) -> anyhow::Result<()> {
    for method in [
        BenchMethod::HasNextTask,
        BenchMethod::MetricsHttpRequest,
        BenchMethod::ExpiredDomainsHttpRequest,
    ] {
        let used = measure(env, method.clone()).await?;
        info!("{label} {method:?} instructions={used}");
        assert!(
            used < QUERY_BUDGET,
            "{label} {method:?} used {used} instructions"
        );
    }

    Ok(())
}

/// Fills the registry to its capacity with never-issued, non-dispatchable entries that are
/// costly to read, around a few certified domains, and checks that every query-executed
/// method stays well within the query instruction limit, and that the certified domains can
/// still be listed page by page.
#[ignore]
#[tokio::test]
async fn test_queries_within_instruction_limit_at_capacity() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    // Certified domains sorting before, within and after the block of never-issued ones
    let certified = [
        "a.test".to_string(),
        format!("{}0500000-certified.test", "u".repeat(220)),
        "z.test".to_string(),
    ];
    seed_certified(&env, &certified, false).await?;
    let unissued = MAX_STORED_DOMAINS - certified.len() as u64;

    // The largest registry that queries still scan entirely
    let scanned = MAX_QUERY_SCANNED_ENTRIES - certified.len() as u64;
    seed_unissued(&env, 0, scanned, MAX_FAILURE_REASON_LEN, SEED_CHUNK).await?;
    check_query_methods(&env, &format!("domains={MAX_QUERY_SCANNED_ENTRIES}")).await?;

    seed_unissued(&env, scanned, unissued, MAX_FAILURE_REASON_LEN, SEED_CHUNK).await?;
    let count = env
        .pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_domain_count",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("bench_domain_count failed: {e}"))?;
    assert_eq!(Decode!(&count, u64)?, MAX_STORED_DOMAINS);

    check_query_methods(&env, &format!("domains={MAX_STORED_DOMAINS}")).await?;
    assert_eq!(list_certified(&env).await?, certified);

    // At this size, `has_next_task` relies on `fetch_next_task`, and `http_request` serves the
    // stats that timers refresh, all in replicated mode, where the full scans fit into the
    // instruction limit
    for method in [
        BenchMethod::FetchNextTask,
        BenchMethod::ComputeStats,
        BenchMethod::DomainsNearingExpiration,
    ] {
        let used = measure(&env, method.clone()).await?;
        info!("domains={MAX_STORED_DOMAINS} {method:?} instructions={used}");
        assert!(
            used < INSTRUCTION_LIMIT,
            "{method:?} used {used} instructions"
        );
    }

    // As `fetch_next_task` just found no task, idle workers don't make it scan again right away
    assert_eq!(env.has_next_task().await?, Ok(false));

    env.pic.advance_time(Duration::from_secs(11 * 60)).await;
    env.ticks(100).await;

    let metrics = http_get(&env, "/metrics").await?;
    for (status, count) in [
        ("registered", certified.len() as u64),
        ("failed", unissued),
        ("registering", 0),
    ] {
        let line = format!("domains_total{{registration_status=\"{status}\"}} {count}\n");
        assert!(metrics.contains(&line), "missing {line:?} in:\n{metrics}");
    }

    Ok(())
}

/// Entries stored before failure reasons were bounded can be far costlier to read, until
/// `cleanup_stale_domains` has shortened them all. Fills the registry with fewer entries than
/// `MAX_QUERY_SCANNED_ENTRIES` but too costly for a query to scan entirely, and checks that the
/// query-executed methods still stay well within the query instruction limit, and that the
/// certified domains can still be listed page by page.
#[ignore]
#[tokio::test]
async fn test_queries_within_instruction_limit_with_legacy_failure_reasons() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    let certified = [
        "a.test".to_string(),
        format!("{}0010000-certified.test", "u".repeat(220)),
        "z.test".to_string(),
    ];
    seed_certified(&env, &certified, false).await?;
    seed_unissued(&env, 0, 20_000, 64 * 1024, 500).await?;

    let used = measure(&env, BenchMethod::ComputeStats).await?;
    info!("full scan instructions={used}");
    assert!(
        used > QUERY_INSTRUCTION_LIMIT,
        "a full scan fits into a query"
    );

    check_query_methods(&env, "legacy").await?;
    assert_eq!(list_certified(&env).await?, certified);

    // A certificate due for renewal, beyond the entries a query can scan
    let expiring = "zz-expiring.test".to_string();
    seed_certified(&env, std::slice::from_ref(&expiring), true).await?;

    // Its renewal is reported as possibly due, and found by the full scan of `fetch_next_task`
    assert_eq!(env.has_next_task().await?, Ok(true));
    let task = env
        .fetch_next_task()
        .await?
        .map_err(|e| anyhow!("fetch_next_task failed: {e:?}"))?
        .ok_or_else(|| anyhow!("no task fetched"))?;
    assert_eq!(
        (task.kind, task.domain),
        (TaskKind::Renew, expiring.clone())
    );

    // `/expired_domains` serves the list last refreshed by a timer, at install and periodically
    assert_eq!(http_get(&env, "/expired_domains").await?, "");
    env.pic.advance_time(Duration::from_secs(11 * 60)).await;
    env.ticks(100).await;
    assert_eq!(http_get(&env, "/expired_domains").await?, expiring);

    // and right after an upgrade, which clears it
    env.pic
        .upgrade_canister(
            env.canister_id,
            env.wasm.clone(),
            Encode!(&InitArg {
                authorized_principal: None
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|e| anyhow!("upgrade failed: {e:?}"))?;
    env.ticks(10).await;
    assert_eq!(http_get(&env, "/expired_domains").await?, expiring);

    Ok(())
}

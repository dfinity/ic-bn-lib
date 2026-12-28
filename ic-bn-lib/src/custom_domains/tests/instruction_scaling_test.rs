//! Measures how many WASM instructions `CanisterState`'s full-scan methods
//! (`compute_stats`, `domains_nearing_expiration`) consume as a function of the number of domains
//! held, then extrapolates the domain count at which each would hit the IC's 40B-instruction
//! per-message budget of update calls (and timers), where they run, and checks that the cost of
//! `has_next_task` and `fetch_next_task`, which read an index of the tasks instead, doesn't grow
//! with it. `cleanup_stale_domains` scans a bounded number of entries per pass instead, so each
//! of its passes is checked against the budget separately. It also checks that what query calls
//! run stays within the much lower budget of a query execution at full capacity.
//!
//! Requires a canister WASM built with the `bench` feature (see `BENCH_CANISTER_WASM_PATH`
//! in `run_tests.sh`), which adds test-only endpoints to seed synthetic domains directly into
//! stable storage and to report `ic_cdk::api::instruction_counter()` deltas around a call.

use std::time::Duration;

use anyhow::anyhow;
use candid::{CandidType, Decode, Encode, Principal};
use ic_custom_domains_canister_api::{
    CertificatesPage, DEFAULT_PAGE_LIMIT, InitArg, ListCertificatesPageError,
    ListCertificatesPageInput, MAX_PAGE_LIMIT, OrderLimits, OrderRate,
    STALE_DOMAINS_CLEANUP_INTERVAL, TaskKind,
};
use serde::Deserialize;
use tracing::info;

use super::helpers::{TestEnv, init_logging};

/// Per-message instruction limit enforced by the IC for a single update call execution
/// (with deterministic time slicing). It does not apply to query methods.
const INSTRUCTION_LIMIT: u64 = 40_000_000_000;

/// Instruction limit enforced by the IC for a single execution of a query method, also when it
/// is called as an update call (as older clients could do with `list_certificates_page`)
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

/// Ceiling on the instructions of `http_request` for `/metrics` or `/expired_domains`, with the
/// decoding of its argument and the encoding of its reply, at any size of the registry: anyone
/// may query them, so they don't scan it
const HTTP_REQUEST_BUDGET: u64 = 20_000_000;

/// Mirrors `ic_custom_domains_canister::state::MAX_EXPIRING_DOMAINS_LISTED`
const MAX_EXPIRING_DOMAINS_LISTED: usize = 1_000;

/// Mirrors `ic_custom_domains_canister::state::MAX_EXPIRING_DOMAINS_BYTES`
const MAX_EXPIRING_DOMAINS_BYTES: usize = 256 * 1024;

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
    ListCertificatesPage(Option<String>),
    MetricsHttpRequest,
    ExpiredDomainsHttpRequest,
    ListCertificatesPageCertified(Option<String>, Option<u32>),
    CertifiedListingState,
    ListChangesCertified(u64, Option<u32>),
}

const METHODS: [(&str, BenchMethod); 4] = [
    ("has_next_task", BenchMethod::HasNextTask),
    ("fetch_next_task", BenchMethod::FetchNextTask),
    ("compute_stats", BenchMethod::ComputeStats),
    (
        "domains_nearing_expiration",
        BenchMethod::DomainsNearingExpiration,
    ),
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

/// Runs one cleanup pass from `start_key`, returning the instructions it consumed and the key
/// the next pass of the sweep starts from.
async fn measure_cleanup(
    env: &TestEnv,
    start_key: Option<String>,
) -> anyhow::Result<(u64, Option<String>)> {
    let result = env
        .pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_measure_cleanup",
            Encode!(&start_key)?,
        )
        .await
        .map_err(|e| anyhow!("bench_measure_cleanup failed: {e}"))?;

    Decode!(&result, u64, Option<String>)
        .map_err(|e| anyhow!("failed to decode bench_measure_cleanup result: {e}"))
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

/// Lists all listed domains page by page with `list_certificates_page`,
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

    // A full page of certified domains follows the costly entries, so that a page reads costly
    // entries and then returns as many certificates as a page of the listing does
    let mut certified = vec![
        "a.test".to_string(),
        format!("{}0010000-certified.test", "u".repeat(220)),
    ];
    certified.extend((0..DEFAULT_PAGE_LIMIT).map(|i| format!("y{i:03}.test")));
    certified.push("z.test".to_string());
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
                authorized_principal: None,
                order_limits: None,
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|e| anyhow!("upgrade failed: {e:?}"))?;
    env.ticks(10).await;
    assert_eq!(http_get(&env, "/expired_domains").await?, expiring);

    Ok(())
}

/// Anyone may query `/metrics` and `/expired_domains`, so `http_request` serves what the timers
/// stored rather than scanning the registry. Grows a registry of entries that are costly to read
/// and checks, at each size, that what `http_request` runs takes a small number of instructions
/// that doesn't grow with it, and that anonymous queries get what the timers stored.
#[ignore]
#[tokio::test]
async fn test_http_request_cost_does_not_grow_with_the_registry() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    let expiring = ["a-expiring.test".to_string(), "z-expiring.test".to_string()];
    seed_certified(&env, &expiring, true).await?;

    let failed = |count| format!("domains_total{{registration_status=\"failed\"}} {count}\n");
    let mut baseline = None;
    let mut seeded = 0;
    for size in [
        0,
        10_000,
        MAX_QUERY_SCANNED_ENTRIES,
        4 * MAX_QUERY_SCANNED_ENTRIES,
    ] {
        seed_unissued(&env, seeded, size, MAX_FAILURE_REASON_LEN, SEED_CHUNK).await?;
        seeded = size;

        // Until the timers run, the anonymous queries get what they stored before
        let metrics = http_get(&env, "/metrics").await?;
        if size > 0 {
            assert!(!metrics.contains(&failed(size)), "{metrics}");
        }

        env.pic.advance_time(Duration::from_secs(11 * 60)).await;
        env.ticks(100).await;

        let metrics = http_get(&env, "/metrics").await?;
        assert!(metrics.contains(&failed(size)), "{metrics}");
        assert_eq!(
            http_get(&env, "/expired_domains").await?,
            expiring.join("\n")
        );

        let used = [
            measure(&env, BenchMethod::MetricsHttpRequest).await?,
            measure(&env, BenchMethod::ExpiredDomainsHttpRequest).await?,
        ];
        info!("domains={size} /metrics and /expired_domains instructions={used:?}");
        let baseline = *baseline.get_or_insert(used);
        for (used, baseline) in used.into_iter().zip(baseline) {
            assert!(
                used < HTTP_REQUEST_BUDGET,
                "{used} instructions at {size} domains"
            );
            // Reading an entry takes thousands of instructions, so a scan of even the smallest
            // of these registries would take millions more
            assert!(
                used < baseline + 50_000,
                "{used} instructions at {size} domains, {baseline} at none"
            );
        }
    }

    // What a scan of this registry takes
    let scan = measure(&env, BenchMethod::ComputeStats).await?;
    info!("domains={seeded} full scan instructions={scan}");
    assert!(scan > 100 * HTTP_REQUEST_BUDGET);

    Ok(())
}

/// `http_request` joins and Candid encodes the stored `/expired_domains` list on every query.
/// Checks that this stays within `HTTP_REQUEST_BUDGET` for the longest list the timers store:
/// `MAX_EXPIRING_DOMAINS_LISTED` names, as long as they can be to fit into
/// `MAX_EXPIRING_DOMAINS_BYTES` together.
#[ignore]
#[tokio::test]
async fn test_expired_domains_cost_at_capacity() -> anyhow::Result<()> {
    // One per line, `MAX_EXPIRING_DOMAINS_LISTED` names of this length are the longest list
    const NAME_LEN: usize = (MAX_EXPIRING_DOMAINS_BYTES + 1) / MAX_EXPIRING_DOMAINS_LISTED - 1;

    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    // More names than are listed
    let names = (0..MAX_EXPIRING_DOMAINS_LISTED + 10)
        .map(|i| {
            let suffix = format!("-{i:04}.expiring.test");
            format!("{}{suffix}", "a".repeat(NAME_LEN - suffix.len()))
        })
        .collect::<Vec<_>>();
    seed_certified(&env, &names, true).await?;

    env.pic.advance_time(Duration::from_secs(11 * 60)).await;
    env.ticks(100).await;

    let body = http_get(&env, "/expired_domains").await?;
    assert_eq!(
        body.lines().collect::<Vec<_>>(),
        names[..MAX_EXPIRING_DOMAINS_LISTED]
    );
    assert_eq!(body.len(), MAX_EXPIRING_DOMAINS_LISTED * (NAME_LEN + 1) - 1);
    // Names a byte longer wouldn't fit
    assert!(body.len() <= MAX_EXPIRING_DOMAINS_BYTES);
    assert!(body.len() + MAX_EXPIRING_DOMAINS_LISTED > MAX_EXPIRING_DOMAINS_BYTES);

    let used = measure(&env, BenchMethod::ExpiredDomainsHttpRequest).await?;
    info!(
        "/expired_domains with {MAX_EXPIRING_DOMAINS_LISTED} names in {} bytes: \
         instructions={used}",
        body.len()
    );
    assert!(used < HTTP_REQUEST_BUDGET, "{used} instructions");

    Ok(())
}

/// Seeds `count` entries that `cleanup_stale_domains` has to remove (see `bench_seed_expired_domains`)
async fn seed_expired(env: &TestEnv, count: u64, issued: bool) -> anyhow::Result<()> {
    // Issued entries also store a certificate, which makes seeding them costlier
    let max_chunk = if issued { SEED_CHUNK / 10 } else { SEED_CHUNK };
    let mut current = 0;
    while current < count {
        let chunk = (count - current).min(max_chunk);
        env.pic
            .update_call(
                env.canister_id,
                env.sender,
                "bench_seed_expired_domains",
                Encode!(&chunk, &current, &issued)?,
            )
            .await
            .map_err(|e| anyhow!("bench_seed_expired_domains failed: {e}"))?;
        current += chunk;
    }

    Ok(())
}

/// Each pass of a `cleanup_stale_domains` sweep must stay within the budget however many entries
/// expired, and one sweep must remove all of them. Live entries are ordered before the expired
/// ones, so that the first pass reaches its scan, rewrite and removal limits and the passes
/// resuming from it reach the removal limit. Some live entries hold exhausted legacy tasks and
/// oversized failure reasons, which are rewritten, and the first expired entries are issued ones,
/// whose removal also deletes a stored certificate, so that the first pass is the costliest one
/// possible.
#[ignore]
#[tokio::test]
async fn test_cleanup_of_expired_domains_stays_within_budget() -> anyhow::Result<()> {
    // The scan limit (100,000) minus the removal limit (5,000) of a pass
    const LIVE_DOMAINS: u64 = 95_000;
    // The rewrite limit of a pass
    const EXHAUSTED_DOMAINS: u64 = 1_000;
    const NEVER_ISSUED_DOMAINS: u64 = 50_000;
    const ISSUED_DOMAINS: u64 = 50_000;
    const REASON_LEN: u64 = 4096;

    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    // Live entries (`bench-{i}.test`) are ordered before the issued expired ones
    // (`bench-cert-expired-{i}.test`), which are ordered before the never-issued ones
    // (`bench-expired-{i}.test`)
    seed_exhausted(&env, EXHAUSTED_DOMAINS, REASON_LEN).await?;
    seed_up_to(&env, LIVE_DOMAINS, EXHAUSTED_DOMAINS).await?;
    seed_expired(&env, NEVER_ISSUED_DOMAINS, false).await?;
    seed_expired(&env, ISSUED_DOMAINS, true).await?;
    // The issued ones are listed, so the passes remove them from the listing as well
    assert_eq!(listed_count(&env).await?, ISSUED_DOMAINS);

    let mut remaining = NEVER_ISSUED_DOMAINS + ISSUED_DOMAINS;
    let mut start_key = None;
    loop {
        let (used, next_key) = measure_cleanup(&env, start_key.clone()).await?;
        let left = domain_count(&env).await?.saturating_sub(LIVE_DOMAINS);
        info!("cleanup_stale_domains: instructions={used} expired domains left={left}");

        assert!(
            used < INSTRUCTION_LIMIT,
            "cleanup_stale_domains used {used} instructions with {remaining} expired domains, \
             exceeding the {INSTRUCTION_LIMIT} budget"
        );
        // A pass either removes entries or moves the sweep forward
        assert!(
            left < remaining || next_key > start_key,
            "cleanup_stale_domains made no progress"
        );
        remaining = left;

        if next_key.is_none() {
            break;
        }
        start_key = next_key;
    }
    assert_eq!(remaining, 0, "a sweep left expired domains");
    assert_eq!(domain_count(&env).await?, LIVE_DOMAINS);
    assert_eq!(listed_count(&env).await?, 0);

    Ok(())
}

/// Number of listed registrations (see `bench_listing_size`)
async fn listed_count(env: &TestEnv) -> anyhow::Result<u64> {
    let result = env
        .pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_listing_size",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("bench_listing_size failed: {e}"))?;
    Ok(Decode!(&result, u64, u64)?.0)
}

/// Seeds `count` live entries that `cleanup_stale_domains` has to rewrite, keyed like those of
/// `seed_up_to` (see `bench_seed_exhausted_domains`)
async fn seed_exhausted(env: &TestEnv, count: u64, reason_len: u64) -> anyhow::Result<()> {
    let mut current = 0;
    while current < count {
        let chunk = (count - current).min(SEED_CHUNK);
        env.pic
            .update_call(
                env.canister_id,
                env.sender,
                "bench_seed_exhausted_domains",
                Encode!(&chunk, &current, &reason_len)?,
            )
            .await
            .map_err(|e| anyhow!("bench_seed_exhausted_domains failed: {e}"))?;
        current += chunk;
    }

    Ok(())
}

async fn domain_count(env: &TestEnv) -> anyhow::Result<u64> {
    let result = env
        .pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_domain_count",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("bench_domain_count failed: {e}"))?;

    Decode!(&result, u64).map_err(|e| anyhow!("failed to decode bench_domain_count result: {e}"))
}

/// The cleanup timer alone removes more expired entries than one run may, even when they are
/// ordered after more live entries than one run may scan: its runs continue the sweep in new
/// messages, well before the next cleanup interval.
#[ignore]
#[tokio::test]
async fn test_cleanup_timer_continues_until_expired_domains_are_gone() -> anyhow::Result<()> {
    const LIVE_DOMAINS: u64 = 100_000;
    const STALE_DOMAINS: u64 = 25_000;
    const MAX_TICKS: usize = 50;

    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    // Live entries (`bench-{i}.test`) are ordered before the expired ones (`bench-expired-{i}.test`)
    seed_up_to(&env, LIVE_DOMAINS, 0).await?;
    seed_expired(&env, STALE_DOMAINS, false).await?;
    assert_eq!(domain_count(&env).await?, LIVE_DOMAINS + STALE_DOMAINS);

    env.pic.advance_time(STALE_DOMAINS_CLEANUP_INTERVAL).await;
    let mut ticks = 0;
    while domain_count(&env).await? > LIVE_DOMAINS && ticks < MAX_TICKS {
        env.pic.tick().await;
        ticks += 1;
    }
    info!("cleanup timer ran for {ticks} ticks");

    assert_eq!(domain_count(&env).await?, LIVE_DOMAINS);

    Ok(())
}

/// Canisters over which the seeded pending tasks are spread (see `bench_seed_pending_domains`)
const PENDING_TASK_GROUPS: u64 = 10_000;

/// Ceiling on the instructions of a `fetch_next_task` call however many tasks are pending, far
/// below the instruction limit of an update call
const FETCH_BUDGET: u64 = 100_000_000;

/// Seeds entries `from..to` with pending tasks (see `bench_seed_pending_domains`)
async fn seed_pending(env: &TestEnv, from: u64, to: u64) -> anyhow::Result<()> {
    let mut current = from;
    while current < to {
        let count = (to - current).min(SEED_CHUNK);
        env.pic
            .update_call(
                env.canister_id,
                env.sender,
                "bench_seed_pending_domains",
                Encode!(
                    &count,
                    &current,
                    &PENDING_TASK_GROUPS,
                    &MAX_FAILURE_REASON_LEN
                )?,
            )
            .await
            .map_err(|e| anyhow!("bench_seed_pending_domains failed: {e}"))?;
        current += count;
    }

    Ok(())
}

/// Fills the registry up to its capacity with entries holding pending tasks, costly to read
/// (long names and failure reasons of the maximum length), spread over many canisters, and
/// checks that dispatching a task costs far less than the instruction limit, and about as much
/// however many tasks are pending. Indexing the registry anew, as loading it after an upgrade
/// does, fits into `post_upgrade`, and an upgrade at capacity succeeds.
#[ignore]
#[tokio::test]
async fn test_dispatch_cost_is_independent_of_pending_tasks() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    let mut seeded = 0;
    let mut steady = Vec::new();
    for target in [10_000, 100_000, MAX_STORED_DOMAINS] {
        seed_pending(&env, seeded, target).await?;
        seeded = target;

        // The first dispatch after seeding also places the groups of the seeded tasks in the
        // queue of groups
        let mut dispatches = Vec::new();
        for _ in 0..6 {
            dispatches.push(measure(&env, BenchMethod::FetchNextTask).await?);
        }
        let query = measure(&env, BenchMethod::HasNextTask).await?;
        info!("pending={target:>8} fetch_next_task={dispatches:?} has_next_task={query}");

        assert!(
            dispatches[0] < INSTRUCTION_LIMIT / 2,
            "fetch_next_task used {} instructions with {target} pending tasks",
            dispatches[0]
        );
        for used in &dispatches[1..] {
            assert!(
                *used < FETCH_BUDGET,
                "fetch_next_task used {used} instructions with {target} pending tasks"
            );
        }
        assert!(
            query < QUERY_BUDGET,
            "has_next_task used {query} instructions"
        );
        steady.push(*dispatches[1..].iter().max().unwrap());
    }

    // About as costly however many tasks are pending
    let (min, max) = (steady.iter().min().unwrap(), steady.iter().max().unwrap());
    assert!(max < &(3 * min), "fetch_next_task: {steady:?} instructions");

    // Indexing the registry anew, in `post_upgrade` (along with the first step of the listing
    // build), and evaluating its tasks, in the first calls of `fetch_next_task` afterwards.
    // Indexing a full registry takes more instructions than an update call may use, so it's
    // measured in an upgrade.
    env.pic
        .upgrade_canister(
            env.canister_id,
            env.wasm.clone(),
            Encode!(&InitArg {
                authorized_principal: None,
                order_limits: None,
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|e| anyhow!("upgrade failed: {e:?}"))?;
    let result = env
        .pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_last_index_instructions",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("bench_last_index_instructions failed: {e}"))?;
    let indexed = Decode!(&result, u64)?;
    assert!(indexed > 0, "indexing took {indexed} instructions");
    let mut steps = Vec::new();
    loop {
        let result = env
            .pic
            .update_call(
                env.canister_id,
                env.sender,
                "bench_refresh_tasks",
                Encode!()?,
            )
            .await
            .map_err(|e| anyhow!("bench_refresh_tasks failed: {e}"))?;
        let (used, (tasks, waiting, wakeups, changed)) =
            Decode!(&result, u64, (u64, u64, u64, u64))?;
        info!(
            "evaluating tasks took {used} instructions: {tasks} tasks, {waiting} waiting, \
             {wakeups} changes ahead, {changed} still to evaluate"
        );
        assert_eq!(tasks, MAX_STORED_DOMAINS);
        assert!(
            used < INSTRUCTION_LIMIT / 2,
            "evaluating took {used} instructions"
        );
        steps.push(used);
        if changed == 0 {
            break;
        }
        assert!(
            steps.len() < 50,
            "evaluating takes more than {} steps",
            steps.len()
        );
    }
    let result = env
        .pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_listing_size",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("bench_listing_size failed: {e}"))?;
    let (_, heap) = Decode!(&result, u64, u64)?;
    info!(
        "indexing took {indexed} instructions, evaluating the tasks {} steps of {steps:?} \
         instructions; heap: {heap} bytes",
        steps.len()
    );
    // `post_upgrade` takes that, and the first step of the listing build what's left of its
    // budget after it (see `init`), so the upgrade stays within that budget (see
    // `FIRST_BUILD_STEP_BUDGET`); indexing leaves the build a good part of it
    assert!(
        (indexed as f64) < FIRST_BUILD_STEP_BUDGET * 0.75,
        "indexing took {indexed} instructions"
    );

    // An upgrade at capacity succeeds, and tasks are dispatched afterwards, at the usual cost
    // once the tasks are evaluated
    env.pic
        .upgrade_canister(
            env.canister_id,
            env.wasm.clone(),
            Encode!(&InitArg {
                authorized_principal: None,
                order_limits: None,
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|e| anyhow!("upgrade failed: {e:?}"))?;
    assert_eq!(env.has_next_task().await?, Ok(true));
    let task = env
        .fetch_next_task()
        .await?
        .map_err(|e| anyhow!("fetch_next_task failed: {e:?}"))?
        .ok_or_else(|| anyhow!("no task fetched"))?;
    assert_eq!(task.kind, TaskKind::Issue);
    let mut dispatches = Vec::new();
    loop {
        let used = measure(&env, BenchMethod::FetchNextTask).await?;
        assert!(
            used < INSTRUCTION_LIMIT / 2,
            "fetch_next_task used {used} instructions"
        );
        dispatches.push(used);
        if used < FETCH_BUDGET {
            break;
        }
        assert!(
            dispatches.len() < 50,
            "fetch_next_task: {dispatches:?} instructions"
        );
    }
    info!("fetch_next_task after the upgrade: {dispatches:?} instructions");

    Ok(())
}

/// Mirrors `ic_custom_domains_canister::state::MAX_HELD_BACK_PER_FETCH`
const MAX_HELD_BACK_PER_FETCH: u64 = 100;

/// Mirrors the canister's default order limits (see `ic_custom_domains_canister::order_budget`)
const DEFAULT_ORDER_LIMITS: OrderLimits = OrderLimits {
    account: OrderRate {
        burst: 100,
        interval_secs: 48,
    },
    registrable_domain: OrderRate {
        burst: 10,
        interval_secs: 20 * 60,
    },
    canister: OrderRate {
        burst: 100,
        interval_secs: 90,
    },
};

/// A registrant with many more pending tasks than its order budget allows at once (all of them
/// under one registrable domain and one canister): once the budget is spent, a call of
/// `fetch_next_task` holds back at most `MAX_HELD_BACK_PER_FETCH` of them, each until a time of
/// its own, which costs far less than the instruction limit.
#[ignore]
#[tokio::test]
async fn test_holding_back_tasks_costs_a_bounded_amount() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;
    env.pic
        .upgrade_canister(
            env.canister_id,
            env.wasm.clone(),
            Encode!(&InitArg {
                authorized_principal: None,
                order_limits: Some(DEFAULT_ORDER_LIMITS),
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|e| anyhow!("upgrade failed: {e:?}"))?;
    let pending = 3 * MAX_HELD_BACK_PER_FETCH;
    let burst = DEFAULT_ORDER_LIMITS.registrable_domain.burst as usize;
    env.pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_seed_pending_domains",
            Encode!(&pending, &0u64, &1u64, &MAX_FAILURE_REASON_LEN)?,
        )
        .await
        .map_err(|e| anyhow!("bench_seed_pending_domains failed: {e}"))?;

    let mut dispatches = Vec::new();
    for _ in 0..burst {
        dispatches.push(measure(&env, BenchMethod::FetchNextTask).await?);
    }
    let mut holding_back = Vec::new();
    while env.has_next_task().await? == Ok(true) {
        holding_back.push(measure(&env, BenchMethod::FetchNextTask).await?);
        assert!(holding_back.len() <= 10, "{holding_back:?}");
    }
    info!("fetch_next_task: {dispatches:?} instructions, holding back: {holding_back:?}");

    // All held back, a bounded number per call
    let calls = (pending - burst as u64).div_ceil(MAX_HELD_BACK_PER_FETCH);
    assert_eq!(holding_back.len() as u64, calls);
    for used in dispatches.iter().chain(&holding_back) {
        assert!(
            *used < FETCH_BUDGET,
            "fetch_next_task used {used} instructions"
        );
    }

    Ok(())
}

/// Instruction limit of an upgrade (`pre_upgrade` and `post_upgrade` together, with deterministic
/// time slicing)
const UPGRADE_INSTRUCTION_LIMIT: f64 = 300_000_000_000.0;

/// Listed registrations seeded per `bench_seed_listed` call: listing each takes a few million
/// instructions, so that a call stays well within the update limit
const LISTED_SEED_CHUNK: u64 = 2_000;

/// Size of the certificate & key of the seeded listed registrations, like an encrypted RSA chain
/// & key (more than the usual ECDSA ones)
const LISTED_CERT_LEN: u64 = 6_000;
const LISTED_KEY_LEN: u64 = 1_800;

/// Instructions that building the certified tree may take in `post_upgrade` and in each later
/// step, in a timer (mirrors the canister's `*_LISTING_BUILD_STEP_INSTRUCTIONS`)
const FIRST_BUILD_STEP_BUDGET: f64 = 100_000_000_000.0;
// An upgrade takes at most half of what it may
const _: () = assert!(FIRST_BUILD_STEP_BUDGET < UPGRADE_INSTRUCTION_LIMIT / 2.0);
const BUILD_STEP_BUDGET: f64 = 10_000_000_000.0;

async fn seed_listed(env: &TestEnv, mut current: u64, target: u64) -> anyhow::Result<()> {
    while current < target {
        let chunk = (target - current).min(LISTED_SEED_CHUNK);
        let arg = Encode!(&chunk, &current, &LISTED_CERT_LEN, &LISTED_KEY_LEN)?;

        env.pic
            .update_call(env.canister_id, env.sender, "bench_seed_listed", arg)
            .await
            .map_err(|e| anyhow!("bench_seed_listed failed: {e}"))?;

        current += chunk;
    }

    Ok(())
}

/// Entries processed per call by `measure_listing_build`: a migration takes a few million
/// instructions per entry, so that a call stays well within the update limit
const LISTING_BUILD_STEP_ENTRIES: u64 = 2_000;

/// Builds the certified tree anew, as a rebuild after an upgrade or (if `migrate`) as the
/// first upgrade to a version that certifies the listing does (storing the listing from an
/// empty one), in steps of `LISTING_BUILD_STEP_ENTRIES`, and returns the instructions it took
async fn measure_listing_build(env: &TestEnv, migrate: bool, listed: u64) -> anyhow::Result<u64> {
    let mut total = 0;

    for step in 0..=listed / LISTING_BUILD_STEP_ENTRIES {
        let result = env
            .pic
            .update_call(
                env.canister_id,
                env.sender,
                "bench_listing_build_step",
                Encode!(&(step == 0), &migrate, &LISTING_BUILD_STEP_ENTRIES)?,
            )
            .await
            .map_err(|e| anyhow!("bench_listing_build_step failed: {e}"))?;

        let (instructions, complete) = Decode!(&result, u64, bool)?;
        total += instructions;
        if complete {
            return Ok(total);
        }
    }

    Err(anyhow!("the build of {listed} entries didn't complete"))
}

/// Building the certified tree after an upgrade scales linearly with the listed registrations
/// and (being resumable) completes in a bounded number of timer steps even at capacity; certified
/// pages stay within the query budget
#[ignore]
#[tokio::test]
async fn test_certified_listing_scaling() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    let mut rebuild = vec![];
    let mut migrate = vec![];
    let mut seeded = 0;

    for target in [2_000, 10_000, 20_000] {
        seed_listed(&env, seeded, target).await?;
        seeded = target;

        let rebuilt = measure_listing_build(&env, false, target).await?;
        let migrated = measure_listing_build(&env, true, target).await?;
        info!("{target} listed: rebuild {rebuilt}, migration {migrated} instructions");

        rebuild.push((target as f64, rebuilt as f64));
        migrate.push((target as f64, migrated as f64));
    }

    let (rebuild_per_entry, _) = linear_fit(&rebuild);
    let (migrate_per_entry, _) = linear_fit(&migrate);
    let capacity = MAX_STORED_DOMAINS as f64;
    info!(
        "per listed registration: rebuild {rebuild_per_entry:.0}, migration \
         {migrate_per_entry:.0} instructions; at {capacity} listed, a rebuild takes {:.0} \
         timer steps after post_upgrade, a migration {:.0}",
        (rebuild_per_entry.mul_add(capacity, -FIRST_BUILD_STEP_BUDGET) / BUILD_STEP_BUDGET)
            .max(0.0),
        (migrate_per_entry.mul_add(capacity, -FIRST_BUILD_STEP_BUDGET) / BUILD_STEP_BUDGET)
            .max(0.0),
    );

    // A full registry is rebuilt within ~150 timer steps (minutes), and migrated within ~400.
    // A rebuild fills two certified trees, of the registrations and of their log of changes,
    // at ~1.3M instructions per entry.
    assert!(
        rebuild_per_entry * capacity < 150.0 * BUILD_STEP_BUDGET,
        "rebuild: {rebuild_per_entry:.0} instructions per entry"
    );
    assert!(
        migrate_per_entry * capacity < 400.0 * BUILD_STEP_BUDGET,
        "migration: {migrate_per_entry:.0} instructions per entry"
    );
    // A registry like the production one (~5k listed) migrates within post_upgrade's budget,
    // so the certified methods are available right after the first upgrade
    assert!(
        migrate_per_entry * 10_000.0 < FIRST_BUILD_STEP_BUDGET,
        "migration: {migrate_per_entry:.0} instructions per entry"
    );

    // Certified pages and state stay well within a query's budget
    let page = measure(
        &env,
        BenchMethod::ListCertificatesPageCertified(None, Some(MAX_PAGE_LIMIT)),
    )
    .await?;
    let state = measure(&env, BenchMethod::CertifiedListingState).await?;
    info!("certified page of {MAX_PAGE_LIMIT}: {page}, certified state: {state} instructions");
    assert!(page < QUERY_BUDGET, "certified page: {page} instructions");
    assert!(state < 10_000_000, "certified state: {state} instructions");

    // So are pages of the log of changes
    let changes = measure(
        &env,
        BenchMethod::ListChangesCertified(0, Some(MAX_PAGE_LIMIT)),
    )
    .await?;
    info!("page of {MAX_PAGE_LIMIT} changes: {changes} instructions");
    assert!(
        changes < QUERY_BUDGET,
        "page of changes: {changes} instructions"
    );

    let result = env
        .pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_listing_size",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("bench_listing_size failed: {e}"))?;
    let (listed, heap) = Decode!(&result, u64, u64)?;
    assert_eq!(listed, seeded);
    info!(
        "heap: {heap} bytes with {listed} listed registrations ({} per registration)",
        heap / listed
    );

    Ok(())
}

/// Mirrors `ic_custom_domains_canister::state::MAX_TOMBSTONES`
const MAX_TOMBSTONES: u64 = 100_000;

/// Mirrors `ic_custom_domains_canister::state::MAX_PRUNED_TOMBSTONES`
const MAX_PRUNED_TOMBSTONES: u64 = 5_000;

/// Mirrors `ic_custom_domains_canister::state::TOMBSTONE_RETENTION`
const TOMBSTONE_RETENTION: Duration = Duration::from_hours(7 * 24);

/// Adds `count` tombstones from `start` on, removed at `removed_at`, at increasing versions from
/// `version` on, in chunks
async fn seed_tombstones(
    env: &TestEnv,
    start: u64,
    count: u64,
    version: u64,
    removed_at: u64,
) -> anyhow::Result<()> {
    const CHUNK: u64 = 10_000;
    let mut seeded = 0;
    while seeded < count {
        let chunk = (count - seeded).min(CHUNK);
        env.pic
            .update_call(
                env.canister_id,
                env.sender,
                "bench_seed_tombstones",
                Encode!(&chunk, &(start + seeded), &(version + seeded), &removed_at)?,
            )
            .await
            .map_err(|e| anyhow!("bench_seed_tombstones failed: {e}"))?;
        seeded += chunk;
    }

    Ok(())
}

/// Dropping tombstones from the log of changes at the production limits: each step drops
/// `MAX_PRUNED_TOMBSTONES` well within an update's instruction limit, and the steps go on until
/// all that are due are dropped, those older than `TOMBSTONE_RETENTION` and the oldest beyond
/// `MAX_TOMBSTONES`
#[ignore]
#[tokio::test]
async fn test_dropping_tombstones_stays_within_budget() -> anyhow::Result<()> {
    const EXPIRED: u64 = 20_000;
    const EXCESS: u64 = 10_000;

    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    // Listed registrations, which the log holds too
    seed_listed(&env, 0, 20_000).await?;

    // Removals in separate messages, at increasing versions above the log floor (an install sets
    // `last_change` a little ahead of the time), so that every drop raises the floor
    let now = env.pic.get_time().await.as_nanos_since_unix_epoch() / 1_000_000_000;
    let version = now + 10;
    let expired_at = now - TOMBSTONE_RETENTION.as_secs() - 60;
    seed_tombstones(&env, 0, EXPIRED, version, expired_at).await?;
    seed_tombstones(
        &env,
        EXPIRED,
        MAX_TOMBSTONES + EXCESS,
        version + EXPIRED,
        now,
    )
    .await?;

    let mut steps = 0;
    loop {
        let result = env
            .pic
            .update_call(
                env.canister_id,
                env.sender,
                "bench_measure_prune",
                Encode!()?,
            )
            .await
            .map_err(|e| anyhow!("bench_measure_prune failed: {e}"))?;
        let (used, more, tombstones, log_floor) = Decode!(&result, u64, bool, u64, u64)?;
        info!("prune_tombstones: instructions={used} tombstones={tombstones} floor={log_floor}");
        assert!(
            used < INSTRUCTION_LIMIT / 4,
            "dropping {MAX_PRUNED_TOMBSTONES} tombstones used {used} instructions"
        );

        steps += 1;
        if !more {
            assert_eq!(tombstones, MAX_TOMBSTONES);
            // The newest one dropped: the last of the excess
            assert_eq!(log_floor, version + EXPIRED + EXCESS - 1);
            break;
        }
    }
    assert_eq!(steps, (EXPIRED + EXCESS).div_ceil(MAX_PRUNED_TOMBSTONES));

    Ok(())
}

/// The number of tombstones and the log floor
async fn tombstones(env: &TestEnv) -> anyhow::Result<(u64, u64)> {
    let result = env
        .pic
        .update_call(env.canister_id, env.sender, "bench_tombstones", Encode!()?)
        .await
        .map_err(|e| anyhow!("bench_tombstones failed: {e}"))?;
    Ok(Decode!(&result, u64, u64)?)
}

/// The tombstones that are due are dropped on their own, in as many messages as it takes (of
/// `MAX_PRUNED_TOMBSTONES` each): once a cleanup sweep ends, and once the listing build of an
/// upgrade does
#[ignore]
#[tokio::test]
async fn test_tombstones_are_dropped_after_sweeps_and_builds() -> anyhow::Result<()> {
    const DUE: u64 = 2 * MAX_PRUNED_TOMBSTONES + 1_000;

    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;
    let secs = |t: pocket_ic::Time| t.as_nanos_since_unix_epoch() / 1_000_000_000;

    // Removed long ago, at versions above the log floor
    let now = secs(env.pic.get_time().await);
    let version = now + 10;
    let removed_at = now - TOMBSTONE_RETENTION.as_secs() - 60;
    seed_tombstones(&env, 0, DUE, version, removed_at).await?;
    assert_eq!(tombstones(&env).await?.0, DUE);

    // The next cleanup sweep, and the drops after it
    env.pic.advance_time(STALE_DOMAINS_CLEANUP_INTERVAL).await;
    env.ticks(20).await;
    assert_eq!(tombstones(&env).await?, (0, version + DUE - 1));

    // Likewise once an upgrade's listing build ends
    let now = secs(env.pic.get_time().await);
    let version = version + DUE + 10;
    let removed_at = now - TOMBSTONE_RETENTION.as_secs() - 60;
    seed_tombstones(&env, DUE, DUE, version, removed_at).await?;
    env.pic
        .upgrade_canister(
            env.canister_id,
            env.wasm.clone(),
            Encode!(&InitArg {
                authorized_principal: Some(sender),
                order_limits: None,
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|e| anyhow!("upgrade failed: {e:?}"))?;
    env.ticks(20).await;
    assert_eq!(tombstones(&env).await?, (0, version + DUE - 1));

    Ok(())
}

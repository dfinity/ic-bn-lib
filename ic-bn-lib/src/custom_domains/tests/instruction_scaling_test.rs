//! Measures how many WASM instructions `CanisterState`'s full-scan methods
//! (`has_next_task`, `fetch_next_task`, `compute_stats`, `domains_nearing_expiration`)
//! consume as a function of the number of domains held, then extrapolates the domain count at
//! which each would hit the IC's 40B-instruction per-message budget. `cleanup_stale_domains`
//! scans a bounded number of entries per pass instead, so each of its passes is checked against
//! the budget separately.
//!
//! Requires a canister WASM built with the `bench` feature (see `BENCH_CANISTER_WASM_PATH`
//! in `run_tests.sh`), which adds test-only endpoints to seed synthetic domains directly into
//! stable storage and to report `ic_cdk::api::instruction_counter()` deltas around a call.

use anyhow::anyhow;
use candid::{CandidType, Decode, Encode, Principal};
use ic_custom_domains_canister_api::STALE_DOMAINS_CLEANUP_INTERVAL;
use serde::Deserialize;
use tracing::info;

use super::helpers::{TestEnv, init_logging};

/// Per-message instruction limit enforced by the IC for a single update/query call execution.
const INSTRUCTION_LIMIT: u64 = 40_000_000_000;

/// Domain counts to sample. Kept well below `MAX_STORED_DOMAINS` (1_000_000) so the run stays
/// fast; the linear scaling law measured over these points is then extrapolated further.
const SAMPLE_POINTS: [u64; 5] = [0, 5_000, 20_000, 50_000, 100_000];

/// Synthetic domains seeded per `bench_seed_domains` call, chosen to keep each seeding call
/// itself comfortably under the instruction limit.
const SEED_CHUNK: u64 = 20_000;

/// Mirrors `ic_custom_domains_canister::bench::BenchMethod`. Candid matches enum variants by
/// name, not declaration order, so this only needs matching variant names.
#[derive(CandidType, Deserialize, Clone, Copy, Debug)]
enum BenchMethod {
    HasNextTask,
    FetchNextTask,
    ComputeStats,
    DomainsNearingExpiration,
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
            let used = measure(&env, *method).await?;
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

    Ok(())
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

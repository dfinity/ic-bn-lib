//! Checks who may run `http_request` in which execution mode.
//!
//! In replicated mode (an inter-canister call, which bypasses `inspect_message`) the canister
//! pays for the call, so only the authorized principal may call it that way. Non-replicated
//! queries (the HTTP gateway path) stay open to anyone, and serve what the timers stored
//! rather than scanning the registry, along with when they stored it.
//!
//! Requires the canister WASM built with the `bench` feature (`BENCH_CANISTER_WASM_PATH`): a
//! second instance of it acts as the calling canister via `bench_call_http_request`.

use std::time::Duration;

use anyhow::anyhow;
use candid::{CandidType, Decode, Encode, Principal};
use ic_custom_domains_canister_api::{InitArg, RearmTimersResult};
use serde::Deserialize;
use tracing::info;

use super::helpers::{TestEnv, init_logging, install_canister};

const PATHS: [&str; 2] = ["/metrics", "/expired_domains"];

/// Mirrors `ic_http_types::HttpRequest`.
#[derive(CandidType)]
struct HttpRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// The subset of `ic_http_types::HttpResponse` this test needs.
#[derive(CandidType, Deserialize)]
struct HttpResponse {
    status_code: u16,
    body: Vec<u8>,
}

/// Has `caller` call `http_request` on `target` inter-canister.
async fn call_via_canister(
    env: &TestEnv,
    caller: Principal,
    target: Principal,
    path: &str,
) -> anyhow::Result<Result<u16, String>> {
    let result = env
        .pic
        .update_call(
            caller,
            env.sender,
            "bench_call_http_request",
            Encode!(&target, &path.to_string())?,
        )
        .await
        .map_err(|e| anyhow!("bench_call_http_request failed: {e}"))?;

    Ok(Decode!(&result, Result<u16, String>)?)
}

/// Calls `http_request` as an anonymous, non-replicated query, returning the status code.
async fn query_anonymously(env: &TestEnv, path: &str) -> anyhow::Result<u16> {
    Ok(request_anonymously(env, path).await?.status_code)
}

/// Calls `http_request` as an anonymous, non-replicated query.
async fn request_anonymously(env: &TestEnv, path: &str) -> anyhow::Result<HttpResponse> {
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
        .map_err(|e| anyhow!("http_request query failed: {e}"))?;

    Ok(Decode!(&result, HttpResponse)?)
}

/// When `/metrics` says that the stats and the list of domains nearing expiration were last
/// refreshed
async fn refresh_times(env: &TestEnv) -> anyhow::Result<(u64, u64)> {
    let response = request_anonymously(env, "/metrics").await?;
    let text = String::from_utf8(response.body)?;
    let time = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .ok_or_else(|| anyhow!("no {name} in {text}"))?
            .parse::<u64>()
            .map_err(|e| anyhow!("{name}: {e}"))
    };

    Ok((
        time("last_domain_stats_refresh_time")?,
        time("last_expiring_domains_refresh_time")?,
    ))
}

async fn now_secs(env: &TestEnv) -> u64 {
    env.pic.get_time().await.as_nanos_since_unix_epoch() / 1_000_000_000
}

#[ignore]
#[tokio::test]
async fn test_http_request_execution_mode_guard() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    // A second canister to make inter-canister calls from; `sender` may call its endpoints.
    let caller = install_canister(&env.pic, env.controller, Some(sender), env.wasm.clone()).await?;

    info!("Step 1: anonymous non-replicated queries are served");
    for path in PATHS {
        assert_eq!(query_anonymously(&env, path).await?, 200, "{path}");
    }

    info!("Step 2: an unauthorized inter-canister call is refused");
    for path in PATHS {
        let result = call_via_canister(&env, caller, env.canister_id, path).await?;
        let err = result.expect_err(path);
        assert!(
            err.contains("unauthorized replicated http_request call"),
            "{path}: unexpected error: {err}"
        );
    }

    info!("Step 3: an inter-canister call from the authorized principal is served");
    env.pic
        .upgrade_canister(
            env.canister_id,
            env.wasm.clone(),
            Encode!(&InitArg {
                authorized_principal: Some(caller),
                order_limits: None,
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|err| anyhow!("Upgrade failed: {err:?}"))?;

    for path in PATHS {
        let result = call_via_canister(&env, caller, env.canister_id, path).await?;
        assert_eq!(result, Ok(200), "{path}");
        assert_eq!(query_anonymously(&env, path).await?, 200, "{path}");
    }

    Ok(())
}

/// Loading a snapshot into an uninstalled canister stops its timers until an authorized update
/// call sets them again (see `rearm_global_timer`), and with them the refreshes of what
/// `http_request` serves. `/metrics` shows when they last ran, which monitoring can alert on.
#[ignore]
#[tokio::test]
async fn test_http_request_shows_when_its_snapshots_were_refreshed() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;
    let controller = Some(env.controller);

    info!("Step 1: both are refreshed right after the install");
    env.ticks(10).await;
    let refreshed = refresh_times(&env).await?;
    let installed = now_secs(&env).await;
    assert!(refreshed.0 > 0 && refreshed.0 <= installed, "{refreshed:?}");
    assert_eq!(refreshed.1, refreshed.0);

    info!("Step 2: once a snapshot is loaded into it uninstalled, they are no longer refreshed");
    env.pic
        .stop_canister(env.canister_id, controller)
        .await
        .map_err(|e| anyhow!("stop_canister failed: {e}"))?;
    let snapshot = env
        .pic
        .take_canister_snapshot(env.canister_id, controller, None)
        .await
        .map_err(|e| anyhow!("take_canister_snapshot failed: {e}"))?;
    env.pic
        .uninstall_canister(env.canister_id, controller)
        .await
        .map_err(|e| anyhow!("uninstall_canister failed: {e}"))?;
    env.pic
        .load_canister_snapshot(env.canister_id, controller, snapshot.id)
        .await
        .map_err(|e| anyhow!("load_canister_snapshot failed: {e}"))?;
    env.pic
        .start_canister(env.canister_id, controller)
        .await
        .map_err(|e| anyhow!("start_canister failed: {e}"))?;

    env.pic.advance_time(Duration::from_secs(30 * 60)).await;
    env.ticks(100).await;
    assert_eq!(refresh_times(&env).await?, refreshed);

    info!("Step 3: they are refreshed again once an update call sets the timers again");
    let reply = env
        .pic
        .update_call(env.canister_id, env.sender, "rearm_timers", Encode!()?)
        .await
        .map_err(|e| anyhow!("rearm_timers failed: {e}"))?;
    let rearmed = Decode!(&reply, RearmTimersResult)?;
    assert!(rearmed.is_ok(), "{rearmed:?}");
    env.ticks(10).await;

    let (stats, list) = refresh_times(&env).await?;
    let rearmed_at = installed + 30 * 60;
    assert!(stats >= rearmed_at && list >= rearmed_at, "{stats} {list}");

    Ok(())
}

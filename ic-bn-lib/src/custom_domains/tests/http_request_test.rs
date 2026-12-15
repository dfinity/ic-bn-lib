//! Checks who may run `http_request` in which execution mode.
//!
//! In replicated mode (an inter-canister call, which bypasses `inspect_message`) the canister
//! pays for the call, so only the authorized principal may call it that way. Non-replicated
//! queries (the HTTP gateway path) stay open to anyone, and serve what the timers stored
//! rather than scanning the registry.
//!
//! Requires the canister WASM built with the `bench` feature (`BENCH_CANISTER_WASM_PATH`): a
//! second instance of it acts as the calling canister via `bench_call_http_request`.

use anyhow::anyhow;
use candid::{CandidType, Decode, Encode, Principal};
use ic_custom_domains_canister_api::InitArg;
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

/// Calls `http_request` as an anonymous, non-replicated query.
async fn query_anonymously(env: &TestEnv, path: &str) -> anyhow::Result<u16> {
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

    Ok(Decode!(&result, HttpResponse)?.status_code)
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

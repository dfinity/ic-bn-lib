//! Certified queries of the custom-domains canister, end to end: `CanisterClient` reading the
//! canister through PocketIC's HTTP gateway, verifying the canister's real data certificates.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use anyhow::anyhow;
use candid::{Decode, Encode, Principal};
use fqdn::FQDN;
use ic_custom_domains_canister_api::{
    CertifiedListingError, ChangeKey, GetCertifiedListingStateResult, InitArg,
    InputTask as InputTaskApi, IssueCertificateOutput, ListChangesCertifiedResult,
    ListChangesInput, RearmTimersResult, RegistrationChange, TaskKind as TaskKindApi,
    TaskOutcome as TaskOutcomeApi, TaskOutput as TaskOutputApi, TaskResult as TaskResultApi,
    TryAddTaskResult,
    certification::{
        BUILDING_CERTIFIED_DATA, CERTIFIED_READS_METADATA, decode_certificate, decode_tree,
        verify_changes, verify_state_info,
    },
};
use pocket_ic::PocketIcBuilder;

use super::{
    add_task,
    e2e_test::test_identity,
    fetch_next_task,
    helpers::{TestEnv, init_logging, unreached_order_limits},
};
use crate::{
    custom_domains::{
        ProvidesCustomDomains,
        base::{
            traits::{
                cipher::{CipherError, CiphersCertificates},
                repository::Repository,
            },
            types::task::{
                InputTask, IssueCertificateOutput as IssueOutput, TaskKind, TaskOutcome,
                TaskOutput, TaskResult,
            },
        },
        client::CanisterClient,
    },
    ic_agent::{Agent, AgentError, Identity},
    tls::ProvidesCertificates,
};

/// Leaves the data as it is: the canister stores and returns opaque blobs, and the tests seed
/// them directly
#[derive(Debug)]
struct PlainCipher;

impl CiphersCertificates for PlainCipher {
    fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CipherError> {
        Ok(data.to_vec())
    }

    fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CipherError> {
        Ok(data.to_vec())
    }
}

/// A canister the domains point to
fn target() -> Principal {
    Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap()
}

/// Registers `domains` with a certificate through the canister's methods, as workers do. The
/// canister holds at most 100 registrations without a certificate per registrable domain, so
/// they're registered 100 at a time.
async fn seed(env: &TestEnv, domains: &[String]) -> anyhow::Result<()> {
    for domains in domains.chunks(100) {
        seed_chunk(env, domains).await?;
    }

    Ok(())
}

async fn seed_chunk(env: &TestEnv, domains: &[String]) -> anyhow::Result<()> {
    for domain in domains {
        add_task(env, domain, TaskKindApi::Issue).await?;
    }

    for _ in domains {
        let task = fetch_next_task(env).await?;
        let now = env.pic.get_time().await.as_nanos_since_unix_epoch() / 1_000_000_000;
        let result = TaskResultApi {
            domain: task.domain.clone(),
            task_id: task.id,
            task_kind: task.kind,
            outcome: TaskOutcomeApi::Success(TaskOutputApi::Issue(IssueCertificateOutput {
                canister_id: target(),
                enc_cert: format!("CERT-{}", task.domain).into_bytes(),
                enc_priv_key: format!("KEY-{}", task.domain).into_bytes(),
                not_before: now,
                // Valid long after PocketIC's clock jumps to the wall-clock time when live
                not_after: now + 20 * 365 * 86_400,
            })),
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };
        env.submit_task_result(result)
            .await?
            .map_err(|e| anyhow!("{e:?}"))?;
    }

    Ok(())
}

/// Makes PocketIC serve the canister over HTTP and returns a client reading it with `identity`
async fn live_client(env: &mut TestEnv, identity: impl Identity + 'static) -> CanisterClient {
    let url = env.pic.make_live_with_params(None, None, None, None).await;
    let agent = Agent::builder()
        .with_url(url)
        .with_identity(identity)
        .build()
        .unwrap();
    agent.set_root_key(env.pic.root_key().await.unwrap());

    CanisterClient::new(
        agent,
        env.canister_id,
        Arc::new(PlainCipher),
        Duration::ZERO,
        Duration::ZERO,
        0,
        None,
    )
    .with_min_download_interval(Duration::ZERO)
}

/// Registers a domain with a certificate through the client, as workers do
async fn register_through_client(client: &CanisterClient, domain: &str) -> anyhow::Result<()> {
    let domain = FQDN::from_ascii_str(domain)?;
    client
        .try_add_task(InputTask::new(
            TaskKind::Issue,
            domain.clone(),
            false,
            Some(target()),
        ))
        .await?;

    let task = client
        .fetch_next_task()
        .await?
        .ok_or_else(|| anyhow!("no task"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();

    client
        .submit_task_result(TaskResult {
            domain,
            outcome: TaskOutcome::Success(TaskOutput::Issue(IssueOutput::new(
                target(),
                b"CERT-live".to_vec(),
                b"KEY-live".to_vec(),
                now,
                now + 90 * 86_400,
            ))),
            task_id: task.task_id,
            task_kind: task.kind,
            duration: Duration::from_secs(1),
            order_created: None,
            rate_limit: None,
        })
        .await?;

    Ok(())
}

/// The canister on a fiduciary subnet like the production one (its data certificates carry a
/// delegation from the root subnet), registered with `count` domains, and a client reading it
#[ignore]
#[tokio::test]
async fn test_certified_reads_on_a_fiduciary_subnet() -> anyhow::Result<()> {
    init_logging();

    let identity = test_identity();
    let sender = identity.sender().map_err(|e| anyhow!(e))?;
    let controller = Principal::from_text("2vxsx-fae")?;

    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_fiduciary_subnet()
        .build_async()
        .await;
    let subnet = pic
        .topology()
        .await
        .get_fiduciary()
        .ok_or_else(|| anyhow!("no fiduciary subnet"))?;
    let canister_id = pic
        .create_canister_on_subnet(Some(controller), None, subnet)
        .await;
    pic.add_cycles(canister_id, 100_000_000_000_000).await;
    let wasm = std::fs::read(std::env::var("CANISTER_WASM_PATH")?)?;
    pic.install_canister(
        canister_id,
        wasm.clone(),
        Encode!(&InitArg {
            authorized_principal: Some(sender),
            order_limits: unreached_order_limits(),
        })?,
        Some(controller),
    )
    .await;

    let mut env = TestEnv {
        pic,
        canister_id,
        sender,
        authorized_principal: Some(sender),
        controller,
        wasm,
    };

    // More than a page (of `MAX_PAGE_LIMIT`)
    let domains = (0..450)
        .map(|i| format!("d{i:03}.example.com"))
        .collect::<Vec<_>>();
    seed(&env, &domains).await?;

    let client = live_client(&mut env, identity).await;

    // The canister announces certified queries in its certified metadata
    assert_eq!(
        metadata_agent(&env)
            .await
            .read_state_canister_metadata(canister_id, CERTIFIED_READS_METADATA)
            .await?,
        b"1".to_vec()
    );

    client.refresh(true).await?;
    assert_eq!(client.get_custom_domains().await?.len(), domains.len());
    assert_eq!(client.get_certificates().await?.len(), domains.len());

    // A full download with certified queries costs the canister nothing. An update call would
    // cost it ~17M cycles, a page as an update hundreds of millions. PocketIC charges the
    // canister for its resources from time to time (a large charge, as its clock jumped when
    // it went live), so a download that a charge falls into is measured again.
    let mut spent = u128::MAX;
    for _ in 0..3 {
        let cycles = env.pic.cycle_balance(canister_id).await;
        assert_eq!(client.certified_registrations().await?.len(), domains.len());
        spent = spent.min(cycles - env.pic.cycle_balance(canister_id).await);
        if spent < 1_000_000 {
            break;
        }
    }
    assert!(spent < 1_000_000, "spent {spent} cycles");

    // A registration added since is picked up by a poll, from the log of changes: without
    // another full download
    let downloaded = client.last_full_download();
    assert!(downloaded.is_some());
    register_through_client(&client, "live.example.com").await?;
    client.refresh(false).await?;
    let custom_domains = client.get_custom_domains().await?;
    assert_eq!(custom_domains.len(), domains.len() + 1);
    assert!(
        custom_domains
            .iter()
            .any(|d| d.name == fqdn::fqdn!("live.example.com"))
    );

    // So is its deletion
    delete_through_client(&client, "live.example.com").await?;
    client.refresh(false).await?;
    let custom_domains = client.get_custom_domains().await?;
    assert_eq!(custom_domains.len(), domains.len());
    assert_eq!(client.get_certificates().await?.len(), domains.len());
    assert_eq!(client.last_full_download(), downloaded);

    Ok(())
}

/// Deletes a registration of `register_through_client` through the client, as workers do (its
/// canister is set, as it was registered with it)
async fn delete_through_client(client: &CanisterClient, domain: &str) -> anyhow::Result<()> {
    let domain = FQDN::from_ascii_str(domain)?;
    client
        .try_add_task(InputTask::new(
            TaskKind::Delete,
            domain.clone(),
            false,
            Some(target()),
        ))
        .await?;

    let task = client
        .fetch_next_task()
        .await?
        .ok_or_else(|| anyhow!("no task"))?;
    client
        .submit_task_result(TaskResult {
            domain,
            outcome: TaskOutcome::Success(TaskOutput::Delete),
            task_id: task.task_id,
            task_kind: task.kind,
            duration: Duration::from_secs(1),
            order_created: None,
            rate_limit: None,
        })
        .await?;

    Ok(())
}

/// An anonymous agent of the live PocketIC instance (public metadata needs no identity)
async fn metadata_agent(env: &TestEnv) -> Agent {
    let url = env.pic.url().expect("PocketIC is live");
    let agent = Agent::builder().with_url(url).build().unwrap();
    agent.set_root_key(env.pic.root_key().await.unwrap());
    agent
}

/// A canister that predates certified queries can't be read (the client only reads certified
/// queries), until it's upgraded, which builds the certified listing from its existing
/// registrations
#[ignore]
#[tokio::test]
async fn test_upgrade_from_canister_without_certified_reads() -> anyhow::Result<()> {
    init_logging();

    let identity = test_identity();
    let sender = identity.sender().map_err(|e| anyhow!(e))?;
    let mut env =
        TestEnv::new_with_wasm_env("LEGACY_CANISTER_WASM_PATH", Some(sender), sender).await?;

    let domains = (0..5)
        .map(|i| format!("legacy{i}.example.com"))
        .collect::<Vec<_>>();
    seed(&env, &domains).await?;

    let client = live_client(&mut env, identity).await;

    // No metadata, and the subnet certifies its absence
    let absent = metadata_agent(&env)
        .await
        .read_state_canister_metadata(env.canister_id, CERTIFIED_READS_METADATA)
        .await;
    assert!(
        matches!(absent, Err(AgentError::LookupPathAbsent(_))),
        "{absent:?}"
    );

    let err = client.refresh(false).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("no verified certified state"),
        "{err:#}"
    );
    assert!(client.get_custom_domains().await?.is_empty());

    // The upgrade builds the certified listing from the stored registrations
    env.pic
        .upgrade_canister(
            env.canister_id,
            std::fs::read(std::env::var("CANISTER_WASM_PATH")?)?,
            Encode!(&InitArg {
                authorized_principal: Some(sender),
                order_limits: None,
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|e| anyhow!("upgrade failed: {e:?}"))?;

    client.refresh(false).await?;
    assert_eq!(client.get_custom_domains().await?.len(), domains.len());
    assert_eq!(client.get_certificates().await?.len(), domains.len());

    Ok(())
}

/// Another canister the domains point to
fn other_target() -> Principal {
    Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap()
}

/// Upgrades the canister to the WASM at the path in `wasm_path_env_var`, which may be an older
/// version
async fn install_version(
    env: &TestEnv,
    wasm_path_env_var: &str,
    authorized_principal: Principal,
) -> anyhow::Result<()> {
    env.pic
        .upgrade_canister(
            env.canister_id,
            std::fs::read(std::env::var(wasm_path_env_var)?)?,
            Encode!(&InitArg {
                authorized_principal: Some(authorized_principal),
                order_limits: None,
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|e| anyhow!("upgrade to {wasm_path_env_var} failed: {e:?}"))
}

/// Retargets `domain` to `canister_id` as a bypass registration does (which, before certified
/// queries, didn't advance the last change time)
async fn retarget(env: &TestEnv, domain: &str, canister_id: Principal) -> anyhow::Result<()> {
    let task = InputTaskApi {
        kind: TaskKindApi::Update,
        domain: domain.to_string(),
        wildcard: None,
        canister_id: Some(canister_id),
        validated_canister_id: None,
    };
    let result = env
        .pic
        .update_call(env.canister_id, env.sender, "try_add_task", Encode!(&task)?)
        .await
        .map_err(|e| anyhow!("try_add_task failed: {e}"))?;
    Decode!(&result, TryAddTaskResult)?.map_err(|e| anyhow!("{e:?}"))
}

/// Completes every pending task successfully, as workers do: issues for `target()`, updates
/// to `other_target()`
async fn complete_tasks(env: &TestEnv) -> anyhow::Result<()> {
    for _ in 0..20 {
        let Some(task) = env.fetch_next_task().await?.map_err(|e| anyhow!("{e:?}"))? else {
            return Ok(());
        };

        let now = env.pic.get_time().await.as_nanos_since_unix_epoch() / 1_000_000_000;
        let output = match task.kind {
            TaskKindApi::Issue | TaskKindApi::Renew => {
                TaskOutputApi::Issue(IssueCertificateOutput {
                    canister_id: target(),
                    enc_cert: format!("CERT-{}", task.domain).into_bytes(),
                    enc_priv_key: format!("KEY-{}", task.domain).into_bytes(),
                    not_before: now,
                    not_after: now + 20 * 365 * 86_400,
                })
            }
            TaskKindApi::Update => TaskOutputApi::Update(other_target()),
            TaskKindApi::Delete => TaskOutputApi::Delete,
        };

        env.submit_task_result(TaskResultApi {
            domain: task.domain,
            task_id: task.id,
            task_kind: task.kind,
            outcome: TaskOutcomeApi::Success(output),
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        })
        .await?
        .map_err(|e| anyhow!("{e:?}"))?;
    }

    Err(anyhow!("tasks keep coming"))
}

/// Refreshes `client` and checks that it read the domains (with the canisters they point to)
/// with certified queries
async fn assert_certified_domains(
    client: &CanisterClient,
    expected: &[(&str, Principal)],
) -> anyhow::Result<()> {
    client.refresh(true).await?;

    let domains = client
        .get_custom_domains()
        .await?
        .into_iter()
        .map(|d| (d.name.to_string(), d.canister_id))
        .collect::<BTreeMap<_, _>>();
    let expected = expected
        .iter()
        .map(|(d, c)| Ok((FQDN::from_ascii_str(d)?.to_string(), *c)))
        .collect::<anyhow::Result<BTreeMap<_, _>>>()?;
    assert_eq!(domains, expected);
    assert_eq!(client.get_certificates().await?.len(), expected.len());

    Ok(())
}

/// A canister downgraded to a version that doesn't maintain the certified listing, which
/// changes the registry, and upgraded back computes the listing anew from the registry: the
/// listing it stored before is out of date
#[ignore]
#[tokio::test]
async fn test_upgrade_after_a_downgrade() -> anyhow::Result<()> {
    init_logging();

    let identity = test_identity();
    let sender = identity.sender().map_err(|e| anyhow!(e))?;
    let mut env = TestEnv::new(Some(sender), sender).await?;

    let domains = ["a.example.com", "b.example.com", "c.example.com"];
    seed(&env, &domains.map(String::from)).await?;
    let client = live_client(&mut env, identity).await;
    assert_certified_domains(
        &client,
        &[
            ("a.example.com", target()),
            ("b.example.com", target()),
            ("c.example.com", target()),
        ],
    )
    .await?;

    // A retarget, which leaves the last change time and the number of registrations alone
    install_version(&env, "LEGACY_CANISTER_WASM_PATH", sender).await?;
    retarget(&env, "a.example.com", other_target()).await?;
    install_version(&env, "CANISTER_WASM_PATH", sender).await?;
    assert_certified_domains(
        &client,
        &[
            ("a.example.com", other_target()),
            ("b.example.com", target()),
            ("c.example.com", target()),
        ],
    )
    .await?;

    // A registration added and another one deleted
    install_version(&env, "LEGACY_CANISTER_WASM_PATH", sender).await?;
    add_task(&env, "d.example.com", TaskKindApi::Issue).await?;
    add_task(&env, "b.example.com", TaskKindApi::Delete).await?;
    complete_tasks(&env).await?;
    install_version(&env, "CANISTER_WASM_PATH", sender).await?;
    assert_certified_domains(
        &client,
        &[
            ("a.example.com", other_target()),
            ("c.example.com", target()),
            ("d.example.com", target()),
        ],
    )
    .await?;

    // Later upgrades rebuild the certified tree from the stored listing
    install_version(&env, "CANISTER_WASM_PATH", sender).await?;
    assert_certified_domains(
        &client,
        &[
            ("a.example.com", other_target()),
            ("c.example.com", target()),
            ("d.example.com", target()),
        ],
    )
    .await?;

    Ok(())
}

/// See `bench_listing_versions`
async fn listing_versions(env: &TestEnv) -> anyhow::Result<(u64, u64)> {
    let result = env
        .pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_listing_versions",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("bench_listing_versions failed: {e}"))?;
    Ok(Decode!(&result, u64, u64)?)
}

/// After an upgrade, the certified tree is rebuilt from the stored listing: `pre_upgrade`
/// recorded the registry and the canister version, which the upgrade increments once. After a
/// round trip through a version that doesn't maintain the listing, the listing is computed
/// anew from the registry, even if that version changed nothing.
#[ignore]
#[tokio::test]
async fn test_listing_is_rebuilt_only_after_a_direct_upgrade() -> anyhow::Result<()> {
    init_logging();

    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;

    // Two batches of registrations, listed by two changes
    for start_index in [0u64, 10] {
        env.pic
            .update_call(
                env.canister_id,
                sender,
                "bench_seed_listed",
                Encode!(&10u64, &start_index, &100u64, &10u64)?,
            )
            .await
            .map_err(|e| anyhow!("bench_seed_listed failed: {e}"))?;
    }
    let (first, last) = listing_versions(&env).await?;
    assert!(first < last);

    install_version(&env, "BENCH_CANISTER_WASM_PATH", sender).await?;
    assert_eq!(listing_versions(&env).await?, (first, last));

    install_version(&env, "LEGACY_CANISTER_WASM_PATH", sender).await?;
    install_version(&env, "BENCH_CANISTER_WASM_PATH", sender).await?;
    let (min, max) = listing_versions(&env).await?;
    assert_eq!(min, max);
    assert!(min >= last);

    Ok(())
}

async fn build_progress(env: &TestEnv) -> anyhow::Result<(bool, u64)> {
    let reply = env
        .pic
        .update_call(
            env.canister_id,
            env.sender,
            "bench_listing_build_progress",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("bench_listing_build_progress failed: {e}"))?;
    Ok(Decode!(&reply, bool, u64)?)
}

/// Registrations listed in `stopped_listing_build`
const LISTED: u64 = 1_000;

/// A canister with a listing build in progress in a snapshot loaded into it once uninstalled.
/// Loading a snapshot into an uninstalled canister doesn't restore its global timer, and
/// `ic-cdk-timers` doesn't set it again, so the build (as every other timer) doesn't go on:
/// certified queries would answer `NotReady` for good. Only an authorized update call sets the
/// global timer again.
async fn stopped_listing_build() -> anyhow::Result<TestEnv> {
    let sender = Principal::from_text("oqjvn-fqaaa-aaaab-qab5q-cai")?;
    let env = TestEnv::new_with_wasm_env("BENCH_CANISTER_WASM_PATH", Some(sender), sender).await?;
    let controller = Some(env.controller);

    env.pic
        .update_call(
            env.canister_id,
            sender,
            "bench_seed_listed",
            Encode!(&LISTED, &0u64, &100u64, &10u64)?,
        )
        .await
        .map_err(|e| anyhow!("bench_seed_listed failed: {e}"))?;

    // A build of 10 entries per message, in progress in the snapshot
    env.pic
        .update_call(
            env.canister_id,
            sender,
            "bench_start_listing_build",
            Encode!(&10u64)?,
        )
        .await
        .map_err(|e| anyhow!("bench_start_listing_build failed: {e}"))?;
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

    // No timer runs: the build makes no progress
    let (building, built) = build_progress(&env).await?;
    assert!(building && built < LISTED, "{built} of {LISTED} built");
    env.ticks(100).await;
    assert_eq!(build_progress(&env).await?, (true, built));

    Ok(env)
}

/// Waits for the listing build to complete
async fn wait_for_listing_build(env: &TestEnv) -> anyhow::Result<()> {
    for _ in 0..1_000 {
        if !build_progress(env).await?.0 {
            break;
        }
        env.ticks(1).await;
    }
    assert_eq!(build_progress(env).await?, (false, LISTED));
    Ok(())
}

/// An idle canister has `has_next_task` ask for an update call (a worker's `fetch_next_task`)
/// once its timers seem stopped (see `stopped_listing_build`)
#[ignore]
#[tokio::test]
async fn test_listing_build_resumes_after_a_snapshot_is_loaded() -> anyhow::Result<()> {
    init_logging();
    let env = stopped_listing_build().await?;

    // Until a worker's poll: the canister reports a task once the build made no progress for
    // a minute, and the worker's `fetch_next_task` (an update call) sets the timer again
    env.pic.advance_time(Duration::from_secs(61)).await;
    env.ticks(1).await; // for queries to see the time
    let pending = env.has_next_task().await?;
    assert_eq!(pending, Ok(true));
    let fetched = env.fetch_next_task().await?;
    assert!(fetched.is_ok(), "{fetched:?}");
    wait_for_listing_build(&env).await?;

    Ok(())
}

/// Without workers, a client that reads the certified registrations calls `rearm_timers` once
/// they stay `NotReady` (see `CanisterClient::certified_not_ready`), which sets the timers
/// again (see `stopped_listing_build`)
#[ignore]
#[tokio::test]
async fn test_rearm_timers_resumes_a_listing_build() -> anyhow::Result<()> {
    init_logging();
    let env = stopped_listing_build().await?;

    // The certified queries answer `NotReady`, with a data certificate that shows the build
    let reply = env
        .pic
        .query_call(
            env.canister_id,
            env.sender,
            "get_certified_listing_state",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("get_certified_listing_state failed: {e}"))?;
    let Err(CertifiedListingError::NotReady(certificate)) =
        Decode!(&reply, GetCertifiedListingStateResult)?
    else {
        panic!("not `NotReady`");
    };
    let certificate = decode_certificate(&certificate)?;
    let certified_data = crate::ic_agent::lookup_value(
        &certificate,
        [
            b"canister".as_slice(),
            env.canister_id.as_slice(),
            b"certified_data".as_slice(),
        ],
    )?;
    assert_eq!(certified_data, BUILDING_CERTIFIED_DATA);

    let reply = env
        .pic
        .update_call(env.canister_id, env.sender, "rearm_timers", Encode!()?)
        .await
        .map_err(|e| anyhow!("rearm_timers failed: {e}"))?;
    let rearmed = Decode!(&reply, RearmTimersResult)?;
    assert!(rearmed.is_ok(), "{rearmed:?}");
    wait_for_listing_build(&env).await?;

    Ok(())
}

/// The canister's certified data, from a data certificate of a query
fn certified_data_of(env: &TestEnv, certificate: &[u8]) -> anyhow::Result<Vec<u8>> {
    let certificate = decode_certificate(certificate)?;
    Ok(crate::ic_agent::lookup_value(
        &certificate,
        [
            b"canister".as_slice(),
            env.canister_id.as_slice(),
            b"certified_data".as_slice(),
        ],
    )?
    .to_vec())
}

/// The certified `last_change` and log floor of the canister
async fn certified_versions(env: &TestEnv) -> anyhow::Result<(u64, Option<u64>)> {
    let reply = env
        .pic
        .query_call(
            env.canister_id,
            env.sender,
            "get_certified_listing_state",
            Encode!()?,
        )
        .await
        .map_err(|e| anyhow!("get_certified_listing_state failed: {e}"))?;
    let state = Decode!(&reply, GetCertifiedListingStateResult)?.map_err(|e| anyhow!("{e:?}"))?;

    let info = verify_state_info(
        &certified_data_of(env, &state.certificate)?,
        &decode_tree(&state.witness)?,
    )?;
    assert_eq!(info.last_change, state.last_change);
    Ok((info.last_change, info.log_floor))
}

/// The changes since `since`, page by page, each verified against the canister's certified data
async fn certified_changes(env: &TestEnv, since: u64) -> anyhow::Result<Vec<RegistrationChange>> {
    let mut start = ChangeKey::after(since);
    let mut changes = vec![];

    loop {
        let input = ListChangesInput {
            start: start.clone(),
            limit: Some(1),
        };
        let reply = env
            .pic
            .query_call(
                env.canister_id,
                env.sender,
                "list_changes_certified",
                Encode!(&input)?,
            )
            .await
            .map_err(|e| anyhow!("list_changes_certified failed: {e}"))?;
        let page = Decode!(&reply, ListChangesCertifiedResult)?.map_err(|e| anyhow!("{e:?}"))?;

        let info = verify_changes(
            &certified_data_of(env, &page.certificate)?,
            &decode_tree(&page.witness)?,
            (start.version, &start.domain),
            &page.items,
            page.next_key
                .as_ref()
                .map(|k| (k.version, k.domain.as_str())),
            page.last_change,
        )?;
        assert!(info.log_floor.is_some_and(|floor| floor <= since));

        changes.extend(page.items);
        match page.next_key {
            Some(next) => start = next,
            None => return Ok(changes),
        }
    }
}

/// A client that read the registrations at a version catches up with the changes since through
/// the canister's log of changes, which its data certificates certify
#[ignore]
#[tokio::test]
async fn test_the_log_of_changes_is_certified() -> anyhow::Result<()> {
    init_logging();

    let identity = test_identity();
    let sender = identity.sender().map_err(|e| anyhow!(e))?;
    let env = TestEnv::new(Some(sender), sender).await?;

    seed(&env, &["a.example.com", "b.example.com"].map(String::from)).await?;
    let (since, log_floor) = certified_versions(&env).await?;
    assert!(log_floor.is_some_and(|floor| floor <= since));

    // A registration deleted, and another one added
    add_task(&env, "b.example.com", TaskKindApi::Delete).await?;
    add_task(&env, "c.example.com", TaskKindApi::Issue).await?;
    complete_tasks(&env).await?;
    let (last_change, _) = certified_versions(&env).await?;
    assert!(last_change > since);

    let changes = certified_changes(&env, since)
        .await?
        .into_iter()
        .map(|c| (c.domain, c.registration.map(|r| r.canister_id)))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        changes,
        BTreeMap::from([
            ("b.example.com".to_string(), None),
            ("c.example.com".to_string(), Some(target())),
        ])
    );

    // An upgrade keeps the log
    install_version(&env, "CANISTER_WASM_PATH", sender).await?;
    for _ in 0..10 {
        env.ticks(1).await;
    }
    assert_eq!(certified_versions(&env).await?.0, last_change);
    assert_eq!(certified_changes(&env, since).await?.len(), 2);
    assert!(certified_changes(&env, last_change).await?.is_empty());

    Ok(())
}

/// A round trip through a version that certifies the registrations but keeps no log of their
/// changes, which removes a registration meanwhile: back on a version with the log, the log
/// starts anew, as that version kept no tombstones. So a client that read the registrations
/// before doesn't miss the removal: it reads them all again, as the log's floor is past its
/// version.
#[ignore]
#[tokio::test]
async fn test_the_log_starts_anew_after_a_version_without_it() -> anyhow::Result<()> {
    init_logging();

    let identity = test_identity();
    let sender = identity.sender().map_err(|e| anyhow!(e))?;
    let env = TestEnv::new(Some(sender), sender).await?;

    seed(&env, &["a.example.com", "b.example.com"].map(String::from)).await?;
    let (since, log_floor) = certified_versions(&env).await?;
    assert!(log_floor.is_some_and(|floor| floor <= since));

    install_version(&env, "PRE_LOG_CANISTER_WASM_PATH", sender).await?;
    add_task(&env, "b.example.com", TaskKindApi::Delete).await?;
    complete_tasks(&env).await?;
    install_version(&env, "CANISTER_WASM_PATH", sender).await?;
    for _ in 0..10 {
        env.ticks(1).await;
    }

    let (last_change, log_floor) = certified_versions(&env).await?;
    assert!(last_change > since);
    assert_eq!(log_floor, Some(last_change));
    assert!(certified_changes(&env, last_change).await?.is_empty());

    // The log works on from there
    add_task(&env, "c.example.com", TaskKindApi::Issue).await?;
    complete_tasks(&env).await?;
    let changes = certified_changes(&env, last_change).await?;
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].domain, "c.example.com");

    Ok(())
}

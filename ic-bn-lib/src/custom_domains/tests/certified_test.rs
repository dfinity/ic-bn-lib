//! Certified queries of the custom-domains canister, end to end: `CanisterClient` reading the
//! canister through PocketIC's HTTP gateway, verifying the canister's real data certificates.

use std::{sync::Arc, time::Duration};

use anyhow::anyhow;
use candid::{Encode, Principal};
use fqdn::FQDN;
use ic_custom_domains_canister_api::{
    InitArg, IssueCertificateOutput, TaskKind as TaskKindApi, TaskOutcome as TaskOutcomeApi,
    TaskOutput as TaskOutputApi, TaskResult as TaskResultApi,
    certification::CERTIFIED_READS_METADATA,
};
use pocket_ic::PocketIcBuilder;

use super::{
    add_task,
    e2e_test::test_identity,
    fetch_next_task,
    helpers::{TestEnv, init_logging},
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
        client::{CanisterClient, ReadMode},
    },
    ic_agent::{Agent, AgentError, Identity},
    tls::ProvidesCertificates,
};

/// Leaves the data as it is: the canister stores and returns opaque blobs, and the tests seed
/// them directly
#[derive(Debug)]
struct PlainCipher;

impl CiphersCertificates for PlainCipher {
    fn encrypt(&self, data: &[u8], _aad: &[u8]) -> Result<Vec<u8>, CipherError> {
        Ok(data.to_vec())
    }

    fn decrypt(&self, data: &[u8], _aad: &[u8]) -> Result<Vec<u8>, CipherError> {
        Ok(data.to_vec())
    }
}

/// A canister the domains point to
fn target() -> Principal {
    Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap()
}

/// Registers `domains` with a certificate through the canister's methods, as workers do
async fn seed(env: &TestEnv, domains: &[String]) -> anyhow::Result<()> {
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
            authorized_principal: Some(sender)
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

    // A full download with certified queries costs the canister nothing
    let cycles = env.pic.cycle_balance(canister_id).await;
    client.refresh(true).await?;
    let spent = cycles - env.pic.cycle_balance(canister_id).await;

    assert_eq!(client.read_mode(), ReadMode::Certified);
    assert_eq!(client.get_custom_domains().await?.len(), domains.len());
    assert_eq!(client.get_certificates().await?.len(), domains.len());
    // An update call would cost it ~17M cycles, a page as an update hundreds of millions
    assert!(spent < 1_000_000, "spent {spent} cycles");

    // A registration added since is picked up by a poll
    register_through_client(&client, "live.example.com").await?;
    client.refresh(false).await?;
    let custom_domains = client.get_custom_domains().await?;
    assert_eq!(custom_domains.len(), domains.len() + 1);
    assert!(
        custom_domains
            .iter()
            .any(|d| d.name == fqdn::fqdn!("live.example.com"))
    );

    Ok(())
}

/// An anonymous agent of the live PocketIC instance (public metadata needs no identity)
async fn metadata_agent(env: &TestEnv) -> Agent {
    let url = env.pic.url().expect("PocketIC is live");
    let agent = Agent::builder().with_url(url).build().unwrap();
    agent.set_root_key(env.pic.root_key().await.unwrap());
    agent
}

/// A gateway reads a canister that predates certified queries with plain queries, as its
/// certified metadata proves that it serves none, and switches to certified ones once it's
/// upgraded, which builds the certified listing from its existing registrations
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

    client.refresh(false).await?;
    assert_eq!(client.read_mode(), ReadMode::PlainQueries);
    assert_eq!(client.get_custom_domains().await?.len(), domains.len());

    // The upgrade builds the certified listing from the stored registrations
    env.pic
        .upgrade_canister(
            env.canister_id,
            std::fs::read(std::env::var("CANISTER_WASM_PATH")?)?,
            Encode!(&InitArg {
                authorized_principal: Some(sender)
            })?,
            Some(env.controller),
        )
        .await
        .map_err(|e| anyhow!("upgrade failed: {e:?}"))?;

    // Polls keep using plain queries, full refreshes check again and switch
    client.refresh(true).await?;
    assert_eq!(client.read_mode(), ReadMode::Certified);
    assert_eq!(client.get_custom_domains().await?.len(), domains.len());
    assert_eq!(client.get_certificates().await?.len(), domains.len());

    Ok(())
}

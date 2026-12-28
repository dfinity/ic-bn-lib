use std::{fmt::Display, ops::Deref};

use ahash::{AHashMap, AHashSet};
use async_trait::async_trait;
use candid::Principal;
use futures::StreamExt;
use ic_agent::{
    Agent, AgentError, Certificate,
    agent::SubnetType,
    hash_tree::{HashTree, HashTreeNode, LookupResult, SubtreeLookupResult},
};

/// ID of the canister that a request is routed to.
///
/// The service (e.g. `ic-gateway`) puts it into the request extensions, and the WAF matches
/// its `canister_ids` on it, see `http::middleware::waf::RequestMatcher`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct CanisterId(pub Principal);

impl From<CanisterId> for Principal {
    fn from(value: CanisterId) -> Self {
        value.0
    }
}

impl From<Principal> for CanisterId {
    fn from(value: Principal) -> Self {
        Self(value)
    }
}

impl Deref for CanisterId {
    type Target = Principal;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Display for CanisterId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Represents a single canister range of a subnet.
/// start & end are inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanisterRange {
    pub start: Principal,
    pub end: Principal,
}

/// Subnet's canister ranges & its type
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubnetData {
    pub subnet_type: SubnetType,
    pub ranges: Vec<CanisterRange>,
}

/// A collection of useful shortcut functions for Agent
#[async_trait]
pub trait AgentExt {
    /// Returns the list of all subnet IDs as reported by the NNS state tree.
    /// Fails if the certificate doesn't show that the list is complete.
    async fn fetch_subnet_ids(
        &self,
        root_subnet_id: Principal,
    ) -> Result<AHashSet<Principal>, AgentError>;

    /// Returns a [`SubnetData`] struct that contains the subnet type and its canister ranges.
    /// Fails if the certificate doesn't show that the ranges are complete.
    async fn fetch_subnet_data(&self, subnet_id: &Principal) -> Result<SubnetData, AgentError>;

    /// Fetches all subnet IDs & their data concurrently. Shortcut for `fetch_subnet_ids` + `fetch_subnet_data`.
    /// Returns a map from a subnet ID to [`SubnetData`] struct (or an error) that contains the subnet type and its canister ranges.
    /// `concurrency` defaults to 1 if unspecified.
    async fn fetch_all_subnets_data(
        &self,
        root_subnet_id: Principal,
        concurrency: Option<usize>,
    ) -> Result<AHashMap<Principal, Result<SubnetData, AgentError>>, AgentError>;
}

#[async_trait]
impl AgentExt for Agent {
    /// Returns the list of all subnet IDs as reported by the NNS state tree.
    async fn fetch_subnet_ids(
        &self,
        root_subnet_id: Principal,
    ) -> Result<AHashSet<Principal>, AgentError> {
        let cert = self
            .read_subnet_state_raw(vec![vec!["subnet".into()]], root_subnet_id)
            .await
            .map_err(|e| {
                AgentError::MessageError(format!("failed to read /subnet from NNS: {e:#}"))
            })?;

        let SubtreeLookupResult::Found(subnet_tree) =
            cert.tree.lookup_subtree([b"subnet".as_ref()])
        else {
            return Err(AgentError::MessageError(
                "/subnet subtree not found in NNS state tree".into(),
            ));
        };

        // Only the labels at this level matter: each one certifies a subnet. What's below
        // them isn't needed here, and honest replicas prune parts of it anyway
        // (`canister_ranges` of non-NNS subnets), so it's not checked.
        let subnet_ids = labeled_entries(&subnet_tree)
            .map_err(|e| {
                AgentError::MessageError(format!(
                    "Unable to list subnets in the NNS state tree: {e}"
                ))
            })?
            .into_iter()
            .map(|(id, _)| {
                Principal::try_from_slice(id).map_err(|e| {
                    AgentError::MessageError(format!(
                        "Malformed subnet ID in the NNS state tree: {e:#}"
                    ))
                })
            })
            .collect::<Result<_, _>>()?;

        Ok(subnet_ids)
    }

    async fn fetch_subnet_data(&self, subnet_id: &Principal) -> Result<SubnetData, AgentError> {
        // Same request as `Agent::fetch_subnet_by_id()` makes, but parsed here since it lists
        // the canister range shards with `list_paths()`, which skips the pruned ones.
        let cert = self
            .read_subnet_state_raw(
                vec![
                    vec!["canister_ranges".into(), subnet_id.as_slice().into()],
                    vec!["subnet".into(), subnet_id.as_slice().into()],
                ],
                *subnet_id,
            )
            .await
            .map_err(|e| AgentError::MessageError(format!("Failed to fetch subnet info: {e:#}")))?;

        let type_path = [b"subnet".as_ref(), subnet_id.as_slice(), b"type"];
        let subnet_type = match cert.tree.lookup_path(type_path) {
            LookupResult::Found(v) => parse_subnet_type(v)?,
            LookupResult::Absent => {
                return Err(AgentError::MessageError("Missing subnet type".into()));
            }
            LookupResult::Unknown | LookupResult::Error => {
                return Err(AgentError::MessageError(
                    "Subnet type is not readable from the certificate".into(),
                ));
            }
        };

        Ok(SubnetData {
            ranges: canister_ranges(&cert, subnet_id)?,
            subnet_type,
        })
    }

    async fn fetch_all_subnets_data(
        &self,
        root_subnet_id: Principal,
        concurrency: Option<usize>,
    ) -> Result<AHashMap<Principal, Result<SubnetData, AgentError>>, AgentError> {
        let subnet_ids = self
            .fetch_subnet_ids(root_subnet_id)
            .await
            .map_err(|e| AgentError::MessageError(format!("Failed to fetch subnet IDs: {e:#}")))?;

        let futures = subnet_ids
            .into_iter()
            .map(|x| async move { (x, self.fetch_subnet_data(&x).await) });

        let stream = futures::stream::iter(futures).buffer_unordered(concurrency.unwrap_or(1));
        let results = AHashMap::from_iter(stream.collect::<Vec<_>>().await);

        Ok(results)
    }
}

/// Maps a `/subnet/<id>/type` value the same way `Agent::fetch_subnet_by_id()` does
fn parse_subnet_type(v: &[u8]) -> Result<SubnetType, AgentError> {
    Ok(match std::str::from_utf8(v)? {
        "system" => SubnetType::System,
        "application" => SubnetType::Application,
        "verified_application" => SubnetType::VerifiedApplication,
        "cloud_engine" => SubnetType::CloudEngine,
        other => SubnetType::Unknown(other.into()),
    })
}

type Node = HashTreeNode<Vec<u8>>;

/// Returns the labeled entries of a map-like node of a certified tree (e.g. the subnets
/// under `/subnet`), without descending into them.
///
/// Fails if any branch at this level is pruned: a responder can replace branches of a
/// certified tree with their hashes without invalidating the signature, and the entries
/// hidden that way can't be told apart from absent ones. `HashTree::list_paths()` just
/// skips them.
fn labeled_entries(tree: &HashTree<Vec<u8>>) -> Result<Vec<(&[u8], &Node)>, &'static str> {
    let mut entries = vec![];
    // Iterate rather than recurse: the tree's shape is up to whoever produced it
    let mut stack: Vec<&Node> = vec![tree.as_ref()];

    while let Some(node) = stack.pop() {
        match node {
            HashTreeNode::Empty() => {}
            HashTreeNode::Fork(f) => {
                // Right first, so that the entries come out in the tree order
                stack.push(&f.1);
                stack.push(&f.0);
            }
            HashTreeNode::Labeled(label, node) => entries.push((label.as_bytes(), &**node)),
            HashTreeNode::Pruned(_) => return Err("some entries are pruned"),
            HashTreeNode::Leaf(_) => return Err("unexpected leaf among the entries"),
        }
    }

    Ok(entries)
}

/// Returns all canister ranges of the subnet from its certificate
fn canister_ranges(
    cert: &Certificate,
    subnet_id: &Principal,
) -> Result<Vec<CanisterRange>, AgentError> {
    // `InvalidCborData` holds serde_cbor's error type, which `custom` builds without naming it
    let parse = |v: &[u8]| {
        serde_cbor_2::from_slice::<Vec<(Principal, Principal)>>(v)
            .map_err(|e| AgentError::InvalidCborData(serde::de::Error::custom(e)))
    };

    // The flat list is a single leaf, so it's either there in full or not at all.
    // V3 replicas only keep it for the NNS subnet, the others need the sharded one.
    let flat_path = [b"subnet".as_ref(), subnet_id.as_slice(), b"canister_ranges"];
    let shards_path = [b"canister_ranges".as_ref(), subnet_id.as_slice()];

    let flat = cert.tree.lookup_path(flat_path);
    let mut ranges = if let LookupResult::Found(v) = flat {
        parse(v)?
    } else {
        let shards = match cert.tree.lookup_subtree(shards_path) {
            SubtreeLookupResult::Found(v) => v,
            // Only absent if neither list could hold them: a pruned flat list might
            SubtreeLookupResult::Absent if !matches!(flat, LookupResult::Unknown) => {
                return Err(AgentError::MessageError(
                    "Canister ranges are absent from the certificate".into(),
                ));
            }
            _ => {
                return Err(AgentError::MessageError(
                    "Canister ranges are pruned from the certificate".into(),
                ));
            }
        };

        let shards = labeled_entries(&shards).map_err(|e| {
            AgentError::MessageError(format!("Unable to list canister range shards: {e}"))
        })?;

        let mut ranges = vec![];
        for (_, shard) in shards {
            // A shard with pruned contents hides its ranges just as well
            let HashTreeNode::Leaf(v) = shard else {
                return Err(AgentError::MessageError(
                    "Canister range shard is pruned or malformed".into(),
                ));
            };
            ranges.extend(parse(v)?);
        }
        ranges
    };

    // Same order as `Agent::fetch_subnet_by_id()` returns them in
    ranges.sort_unstable();

    Ok(ranges
        .into_iter()
        .map(|(start, end)| CanisterRange { start, end })
        .collect())
}

/// Default value of replica's ingress size
pub const DEFAULT_MAX_INGRESS_MESSAGE_SIZE: usize = 2 * 1024 * 1024; // 2_097_152

/// End-to-end tests that spin up a fake replica HTTP server and feed it hand-signed
/// certificates, so that `AgentExt`'s state-tree parsing is exercised through a real
/// `Agent` rather than by unit-testing internal logic directly.
///
/// Certificates are normally signed by the IC's real (threshold BLS) root key, which
/// obviously can't be reproduced here. Instead each test generates its own throwaway
/// BLS keypair, signs the fake state tree with it, and points the `Agent` at that key
/// via `set_root_key`
#[cfg(test)]
mod test {
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::Router;
    use ic_agent::{
        Certificate,
        export::serde_bytes,
        hash_tree::{HashTree, empty, fork, label, leaf, pruned},
    };
    use ic_verify_bls_signature::PrivateKey;
    use tokio::net::TcpListener;

    use super::*;

    type Tree = HashTree<Vec<u8>>;

    #[test]
    fn test_canister_id() {
        let principal = Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap();
        let id = CanisterId::from(principal);

        assert_eq!(id, CanisterId(principal));
        assert_eq!(Principal::from(id), principal);
        // Derefs to the principal, and is printed like it
        assert_eq!(id.as_slice(), principal.as_slice());
        assert_eq!(id.to_string(), "ryjl3-tyaaa-aaaaa-aaaba-cai");
        assert_eq!(format!("{id}"), format!("{principal}"));

        // Usable as a request extension
        let mut req = http::Request::new(());
        req.extensions_mut().insert(id);
        assert_eq!(req.extensions().get::<CanisterId>(), Some(&id));
    }

    // ic_agent's own DER prefix for BLS12-381 public keys and its state-root domain
    // separator (agent/response_authentication.rs, agent/mod.rs) - not exported by the
    // crate, so reproduced here to build a certificate it will accept.
    const DER_PREFIX: &[u8; 37] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";
    const DOMAIN_SEPARATOR: &[u8; 14] = b"\x0dic-state-root";

    fn leb128(mut v: u64) -> Vec<u8> {
        let mut buf = vec![];
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                buf.push(byte);
                return buf;
            }
            buf.push(byte | 0x80);
        }
    }

    /// Folds `(label, subtree)` pairs into a single tree. Entries are sorted by label
    /// since the hash tree lookup logic assumes a sorted tree and uses that to short-
    /// circuit its search.
    fn tree_of(mut entries: Vec<(Vec<u8>, Tree)>) -> Tree {
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut iter = entries.into_iter().map(|(l, t)| label(l, t));
        let first = iter.next().expect("at least one entry");
        iter.fold(first, fork)
    }

    /// Generates a fake root keypair and signs `tree` with it, returning the
    /// DER-encoded public key (to be passed to `Agent::set_root_key`) alongside the
    /// resulting certificate.
    fn certify(tree: Tree) -> (Vec<u8>, Certificate) {
        // `PrivateKey::random()` takes a rand 0.8 RNG, so draw the key bytes with rand 0.10 and retry
        // until they're below the group order, which is what `PrivateKey::random()` does too.
        let sk = loop {
            if let Ok(sk) = PrivateKey::deserialize(&rand::random::<[u8; PrivateKey::BYTES]>()) {
                break sk;
            }
        };

        let mut root_key = DER_PREFIX.to_vec();
        root_key.extend_from_slice(&sk.public_key().serialize());

        let mut msg = DOMAIN_SEPARATOR.to_vec();
        msg.extend_from_slice(&tree.digest());
        let signature = sk.sign(&msg).serialize().to_vec();

        (
            root_key,
            Certificate {
                tree,
                signature,
                delegation: None,
            },
        )
    }

    /// CBOR-encodes a `Certificate` the same way a real replica's `read_state`
    /// endpoint would.
    fn read_state_response_body(cert: &Certificate) -> Vec<u8> {
        #[derive(serde::Serialize)]
        struct ReadStateResponse {
            #[serde(with = "serde_bytes")]
            certificate: Vec<u8>,
        }

        serde_cbor_2::to_vec(&ReadStateResponse {
            certificate: serde_cbor_2::to_vec(cert).unwrap(),
        })
        .unwrap()
    }

    /// Spins up a fake replica that answers every request with the same canned
    /// `read_state` response, and returns its base URL.
    async fn spawn_fake_replica(body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = Router::new().fallback(move || {
            let body = body.clone();
            async move { body }
        });

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        format!("http://{addr}")
    }

    #[tokio::test]
    async fn fetch_subnet_ids_verifies_against_fake_root_key() {
        let root_subnet_id = Principal::from_slice(&[0xaa; 10]);
        let subnet_a = Principal::from_slice(&[0x01; 10]);
        let subnet_b = Principal::from_slice(&[0x02; 10]);

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;

        let subnet_tree = tree_of(vec![
            (subnet_a.as_slice().to_vec(), leaf(vec![1])),
            (subnet_b.as_slice().to_vec(), leaf(vec![1])),
        ]);
        let tree = tree_of(vec![
            (b"subnet".to_vec(), subnet_tree),
            (b"time".to_vec(), leaf(leb128(now_ns))),
        ]);

        let (root_key, cert) = certify(tree);
        let url = spawn_fake_replica(read_state_response_body(&cert)).await;

        let agent = Agent::builder().with_url(&url).build().unwrap();
        agent.set_root_key(root_key);

        let ids = agent.fetch_subnet_ids(root_subnet_id).await.unwrap();
        assert_eq!(ids, AHashSet::from_iter([subnet_a, subnet_b]));
    }

    #[tokio::test]
    async fn fetch_subnet_data_verifies_against_fake_root_key() {
        let subnet_id = Principal::from_slice(&[0x03; 10]);
        let range_start = Principal::from_slice(&[0x00; 10]);
        let range_end = Principal::from_slice(&[0xff; 10]);

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;

        let subnet_inner = tree_of(vec![
            (b"node".to_vec(), empty()),
            (b"public_key".to_vec(), leaf(vec![9, 9, 9])),
            (b"type".to_vec(), leaf(b"application".to_vec())),
        ]);

        let ranges_cbor = serde_cbor_2::to_vec(&vec![(range_start, range_end)]).unwrap();
        let shard_tree = tree_of(vec![(b"shard".to_vec(), leaf(ranges_cbor))]);

        let tree = tree_of(vec![
            (
                b"canister_ranges".to_vec(),
                tree_of(vec![(subnet_id.as_slice().to_vec(), shard_tree)]),
            ),
            (
                b"subnet".to_vec(),
                tree_of(vec![(subnet_id.as_slice().to_vec(), subnet_inner)]),
            ),
            (b"time".to_vec(), leaf(leb128(now_ns))),
        ]);

        let (root_key, cert) = certify(tree);
        let url = spawn_fake_replica(read_state_response_body(&cert)).await;

        let agent = Agent::builder().with_url(&url).build().unwrap();
        agent.set_root_key(root_key);

        let data = agent.fetch_subnet_data(&subnet_id).await.unwrap();
        assert_eq!(data.subnet_type, SubnetType::Application);
        assert_eq!(
            data.ranges,
            vec![CanisterRange {
                start: range_start,
                end: range_end
            }]
        );
    }

    #[tokio::test]
    async fn fetch_all_subnets_data_verifies_against_fake_root_key() {
        let root_subnet_id = Principal::from_slice(&[0xaa; 10]);
        let subnet_a = Principal::from_slice(&[0x01; 10]);
        let subnet_b = Principal::from_slice(&[0x02; 10]);

        let range_a = (
            Principal::from_slice(&[0x00; 10]),
            Principal::from_slice(&[0x7f; 10]),
        );
        let range_b = (
            Principal::from_slice(&[0x80; 10]),
            Principal::from_slice(&[0xff; 10]),
        );

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;

        let subnet_inner = |subnet_type: &str| {
            tree_of(vec![
                (b"node".to_vec(), empty()),
                (b"public_key".to_vec(), leaf(vec![9, 9, 9])),
                (b"type".to_vec(), leaf(subnet_type.as_bytes().to_vec())),
            ])
        };

        let ranges_tree = |range: (Principal, Principal)| {
            let ranges_cbor = serde_cbor_2::to_vec(&vec![range]).unwrap();
            tree_of(vec![(b"shard".to_vec(), leaf(ranges_cbor))])
        };

        let tree = tree_of(vec![
            (
                b"canister_ranges".to_vec(),
                tree_of(vec![
                    (subnet_a.as_slice().to_vec(), ranges_tree(range_a)),
                    (subnet_b.as_slice().to_vec(), ranges_tree(range_b)),
                ]),
            ),
            (
                b"subnet".to_vec(),
                tree_of(vec![
                    (subnet_a.as_slice().to_vec(), subnet_inner("application")),
                    (subnet_b.as_slice().to_vec(), subnet_inner("system")),
                ]),
            ),
            (b"time".to_vec(), leaf(leb128(now_ns))),
        ]);

        let (root_key, cert) = certify(tree);
        let url = spawn_fake_replica(read_state_response_body(&cert)).await;

        let agent = Agent::builder().with_url(&url).build().unwrap();
        agent.set_root_key(root_key);

        // Non-default concurrency to also exercise the buffer_unordered() path.
        let results = agent
            .fetch_all_subnets_data(root_subnet_id, Some(4))
            .await
            .unwrap();

        assert_eq!(results.len(), 2);
        assert_eq!(
            results.get(&subnet_a).unwrap().as_ref().unwrap(),
            &SubnetData {
                subnet_type: SubnetType::Application,
                ranges: vec![CanisterRange {
                    start: range_a.0,
                    end: range_a.1
                }],
            }
        );
        assert_eq!(
            results.get(&subnet_b).unwrap().as_ref().unwrap(),
            &SubnetData {
                subnet_type: SubnetType::System,
                ranges: vec![CanisterRange {
                    start: range_b.0,
                    end: range_b.1
                }],
            }
        );
    }

    fn now_ns() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }

    /// Returns an `Agent` that gets `served` in response to every request, under a
    /// certificate signed for `full`. That's what a responder can do with a genuine
    /// certificate: prune branches of it, which keeps the root hash and so the signature.
    async fn agent_serving(full: Tree, served: Tree) -> Agent {
        assert_eq!(
            served.digest(),
            full.digest(),
            "the served tree must be a pruned view of the signed one"
        );

        let (root_key, mut cert) = certify(full);
        cert.tree = served;
        let url = spawn_fake_replica(read_state_response_body(&cert)).await;

        let agent = Agent::builder().with_url(&url).build().unwrap();
        agent.set_root_key(root_key);
        agent
    }

    /// `/subnet/<id>` contents, with `canister_ranges` pruned as V3 replicas do for
    /// non-NNS subnets if `prune_ranges` is set.
    fn subnet_inner(subnet_type: &str, prune_ranges: bool) -> Tree {
        let ranges = label(b"canister_ranges".to_vec(), leaf(vec![0x80]));
        let ranges = if prune_ranges {
            pruned(ranges.digest())
        } else {
            ranges
        };

        fork(
            fork(
                fork(ranges, label(b"node".to_vec(), empty())),
                label(b"public_key".to_vec(), leaf(vec![9, 9, 9])),
            ),
            label(b"type".to_vec(), leaf(subnet_type.as_bytes().to_vec())),
        )
    }

    #[tokio::test]
    async fn fetch_subnet_ids_returns_all_subnets() {
        let root_subnet_id = Principal::from_slice(&[0xaa; 10]);
        let ids = [0x01, 0x02, 0x03].map(|x| Principal::from_slice(&[x; 10]));
        let now = now_ns();

        let state = |subnets: [Tree; 3]| {
            let [a, b, c] = subnets;
            tree_of(vec![
                (b"subnet".to_vec(), fork(fork(a, b), c)),
                (b"time".to_vec(), leaf(leb128(now))),
            ])
        };
        let subnet = |i: usize, inner: Tree| label(ids[i].as_slice().to_vec(), inner);

        let full = state([
            subnet(0, subnet_inner("system", false)),
            subnet(1, subnet_inner("application", false)),
            subnet(2, subnet_inner("cloud_engine", false)),
        ]);

        let served = [
            ("unpruned", full.clone()),
            (
                // What an honest V3 replica returns for /subnet
                "canister ranges pruned",
                state([
                    subnet(0, subnet_inner("system", false)),
                    subnet(1, subnet_inner("application", true)),
                    subnet(2, subnet_inner("cloud_engine", true)),
                ]),
            ),
            (
                // The label alone certifies that the subnet exists
                "a subnet's contents pruned",
                state([
                    subnet(0, subnet_inner("system", false)),
                    subnet(1, pruned(subnet_inner("application", false).digest())),
                    subnet(2, subnet_inner("cloud_engine", false)),
                ]),
            ),
        ];

        for (name, served) in served {
            let agent = agent_serving(full.clone(), served).await;
            let res = agent.fetch_subnet_ids(root_subnet_id).await.unwrap();
            assert_eq!(res, AHashSet::from_iter(ids), "{name}");
        }
    }

    #[tokio::test]
    async fn fetch_subnet_ids_rejects_pruned_subnets() {
        let root_subnet_id = Principal::from_slice(&[0xaa; 10]);
        let ids = [0x01, 0x02, 0x03].map(|x| Principal::from_slice(&[x; 10]));
        let now = now_ns();

        let state = |subnets: Tree| {
            tree_of(vec![
                (b"subnet".to_vec(), subnets),
                (b"time".to_vec(), leaf(leb128(now))),
            ])
        };

        let subnet = |i: usize, subnet_type: &str| {
            label(ids[i].as_slice().to_vec(), subnet_inner(subnet_type, i > 0))
        };
        let a = subnet(0, "system");
        let b = subnet(1, "application");
        let c = subnet(2, "cloud_engine");

        let full = state(fork(fork(a.clone(), b.clone()), c.clone()));

        let served = [
            (
                "one subnet pruned",
                state(fork(fork(a.clone(), pruned(b.digest())), c.clone())),
            ),
            (
                "a fork of two subnets pruned",
                state(fork(pruned(fork(a.clone(), b.clone()).digest()), c.clone())),
            ),
            (
                "the whole list pruned",
                state(pruned(fork(fork(a.clone(), b.clone()), c.clone()).digest())),
            ),
        ];

        for (name, served) in served {
            let agent = agent_serving(full.clone(), served).await;

            // Failing for any other reason (e.g. the signature) would prove nothing
            let err = agent.fetch_subnet_ids(root_subnet_id).await.unwrap_err();
            assert!(err.to_string().contains("pruned"), "{name}: {err}");

            let res = agent.fetch_all_subnets_data(root_subnet_id, None).await;
            let err = res.unwrap_err();
            assert!(err.to_string().contains("pruned"), "{name}: {err}");
        }
    }

    #[tokio::test]
    async fn fetch_subnet_data_requires_all_range_shards() {
        let subnet_id = Principal::from_slice(&[0x03; 10]);
        let range = |a: u8, b: u8| {
            (
                Principal::from_slice(&[a; 10]),
                Principal::from_slice(&[b; 10]),
            )
        };
        let ranges = [range(0x00, 0x0f), range(0x20, 0x2f), range(0x40, 0x4f)];
        let now = now_ns();

        // Shards are labeled by the first canister ID they contain
        let shard_leaf =
            |ranges: &[(Principal, Principal)]| leaf(serde_cbor_2::to_vec(&ranges).unwrap());
        let shard = |ranges: &[(Principal, Principal)]| {
            label(ranges[0].0.as_slice().to_vec(), shard_leaf(ranges))
        };
        let shard_1 = shard(&ranges[..2]);
        let shard_2 = shard(&ranges[2..]);

        let state = |shards: Tree, legacy_ranges: Option<&[(Principal, Principal)]>| {
            let mut inner = vec![
                (b"node".to_vec(), empty()),
                (b"public_key".to_vec(), leaf(vec![9, 9, 9])),
                (b"type".to_vec(), leaf(b"system".to_vec())),
            ];
            if let Some(r) = legacy_ranges {
                inner.push((
                    b"canister_ranges".to_vec(),
                    leaf(serde_cbor_2::to_vec(&r).unwrap()),
                ));
            }

            tree_of(vec![
                (
                    b"canister_ranges".to_vec(),
                    tree_of(vec![(subnet_id.as_slice().to_vec(), shards)]),
                ),
                (
                    b"subnet".to_vec(),
                    tree_of(vec![(subnet_id.as_slice().to_vec(), tree_of(inner))]),
                ),
                (b"time".to_vec(), leaf(leb128(now))),
            ])
        };

        let expected = ranges
            .iter()
            .map(|&(start, end)| CanisterRange { start, end })
            .collect::<Vec<_>>();

        // Sharded ranges: all shards are needed
        let full = state(fork(shard_1.clone(), shard_2.clone()), None);
        let agent = agent_serving(full.clone(), full.clone()).await;
        let data = agent.fetch_subnet_data(&subnet_id).await.unwrap();
        assert_eq!(data.subnet_type, SubnetType::System);
        assert_eq!(data.ranges, expected);

        let served = [
            (
                "one shard pruned",
                state(fork(shard_1.clone(), pruned(shard_2.digest())), None),
            ),
            (
                "a shard's contents pruned",
                state(
                    fork(
                        shard_1.clone(),
                        label(
                            ranges[2].0.as_slice().to_vec(),
                            pruned(shard_leaf(&ranges[2..]).digest()),
                        ),
                    ),
                    None,
                ),
            ),
            (
                "all shards pruned",
                state(
                    pruned(fork(shard_1.clone(), shard_2.clone()).digest()),
                    None,
                ),
            ),
        ];

        for (name, served) in served {
            let agent = agent_serving(full.clone(), served).await;
            let err = agent.fetch_subnet_data(&subnet_id).await.unwrap_err();
            assert!(err.to_string().contains("pruned"), "{name}: {err}");
        }

        // The flat list (kept by V3 replicas for the NNS subnet only) can't be partially
        // pruned, so it's used as is when present
        let full = state(fork(shard_1.clone(), shard_2.clone()), Some(&ranges[..]));
        let served = state(
            pruned(fork(shard_1.clone(), shard_2.clone()).digest()),
            Some(&ranges[..]),
        );
        let agent = agent_serving(full, served).await;
        let data = agent.fetch_subnet_data(&subnet_id).await.unwrap();
        assert_eq!(data.ranges, expected);
    }

    #[tokio::test]
    async fn fetch_subnet_data_reports_unreadable_ranges_as_invalid_cbor() {
        let subnet_id = Principal::from_slice(&[0x03; 10]);

        // A CBOR map where a list of ranges is expected, and a byte that starts no CBOR value
        for (ranges, msg) in [
            (vec![0xa0], "invalid type: map, expected a sequence"),
            (vec![0xff], "unexpected code at offset 1"),
        ] {
            let state = tree_of(vec![
                (
                    b"subnet".to_vec(),
                    tree_of(vec![(
                        subnet_id.as_slice().to_vec(),
                        tree_of(vec![
                            (b"canister_ranges".to_vec(), leaf(ranges.clone())),
                            (b"node".to_vec(), empty()),
                            (b"public_key".to_vec(), leaf(vec![9, 9, 9])),
                            (b"type".to_vec(), leaf(b"system".to_vec())),
                        ]),
                    )]),
                ),
                (b"time".to_vec(), leaf(leb128(now_ns()))),
            ]);
            let agent = agent_serving(state.clone(), state).await;
            let err = agent.fetch_subnet_data(&subnet_id).await.unwrap_err();
            assert!(
                matches!(err, AgentError::InvalidCborData(_)),
                "{ranges:?}: {err}"
            );
            assert_eq!(
                err.to_string(),
                format!("Invalid CBOR data, could not deserialize: {msg}"),
                "{ranges:?}"
            );
        }
    }

    #[test]
    fn parse_subnet_type_maps_all_types() {
        for (raw, expected) in [
            ("system", SubnetType::System),
            ("application", SubnetType::Application),
            ("verified_application", SubnetType::VerifiedApplication),
            ("cloud_engine", SubnetType::CloudEngine),
            // Unrecognized values are kept as is, without any normalization
            ("future_type", SubnetType::Unknown("future_type".into())),
            ("System", SubnetType::Unknown("System".into())),
            ("", SubnetType::Unknown("".into())),
        ] {
            assert_eq!(
                parse_subnet_type(raw.as_bytes()).unwrap(),
                expected,
                "{raw}"
            );
        }

        assert!(matches!(
            parse_subnet_type(&[0xff, 0xfe]),
            Err(AgentError::Utf8ReadError(_))
        ));
    }

    #[tokio::test]
    async fn fetch_subnet_data_requires_a_readable_type() {
        let subnet_id = Principal::from_slice(&[0x03; 10]);
        let range = (
            Principal::from_slice(&[0x00; 10]),
            Principal::from_slice(&[0xff; 10]),
        );
        let now = now_ns();

        let state = |subnet: Tree| {
            let shard = leaf(serde_cbor_2::to_vec(&vec![range]).unwrap());
            let shards = tree_of(vec![(range.0.as_slice().to_vec(), shard)]);

            tree_of(vec![
                (
                    b"canister_ranges".to_vec(),
                    tree_of(vec![(subnet_id.as_slice().to_vec(), shards)]),
                ),
                (
                    b"subnet".to_vec(),
                    tree_of(vec![(subnet_id.as_slice().to_vec(), subnet)]),
                ),
                (b"time".to_vec(), leaf(leb128(now))),
            ])
        };

        let public_key = label(b"public_key".to_vec(), leaf(vec![9, 9, 9]));
        let type_leaf = leaf(b"cloud_engine".to_vec());
        let type_entry = label(b"type".to_vec(), type_leaf.clone());

        let full = state(fork(public_key.clone(), type_entry.clone()));
        let agent = agent_serving(full.clone(), full.clone()).await;
        let data = agent.fetch_subnet_data(&subnet_id).await.unwrap();
        assert_eq!(data.subnet_type, SubnetType::CloudEngine);

        let not_a_leaf = state(fork(
            public_key.clone(),
            label(b"type".to_vec(), label(b"x".to_vec(), type_leaf.clone())),
        ));
        let absent = state(public_key.clone());

        // (name, signed tree, served tree, expected error)
        let cases = [
            (
                "type value pruned",
                full.clone(),
                state(fork(
                    public_key.clone(),
                    label(b"type".to_vec(), pruned(type_leaf.digest())),
                )),
                "Subnet type is not readable",
            ),
            (
                "type entry pruned",
                full.clone(),
                state(fork(public_key.clone(), pruned(type_entry.digest()))),
                "Subnet type is not readable",
            ),
            (
                "type is not a leaf",
                not_a_leaf.clone(),
                not_a_leaf,
                "Subnet type is not readable",
            ),
            ("type absent", absent.clone(), absent, "Missing subnet type"),
        ];

        for (name, full, served, expected) in cases {
            let agent = agent_serving(full, served).await;
            let err = agent.fetch_subnet_data(&subnet_id).await.unwrap_err();
            assert!(err.to_string().contains(expected), "{name}: {err}");
        }
    }

    #[tokio::test]
    async fn fetch_subnet_data_tells_pruned_ranges_from_absent() {
        let subnet_id = Principal::from_slice(&[0x03; 10]);
        let other_id = Principal::from_slice(&[0x04; 10]);
        let range = (
            Principal::from_slice(&[0x00; 10]),
            Principal::from_slice(&[0xff; 10]),
        );
        let now = now_ns();

        let ranges_leaf = leaf(serde_cbor_2::to_vec(&vec![range]).unwrap());
        let shards_of = |id: &Principal| {
            let shards = label(range.0.as_slice().to_vec(), ranges_leaf.clone());
            label(id.as_slice().to_vec(), shards)
        };
        let own = shards_of(&subnet_id);
        let other = shards_of(&other_id);

        // `canister_ranges` is the whole /canister_ranges subtree, `flat` the value of
        // /subnet/<id>/canister_ranges
        let state = |canister_ranges: Option<Tree>, flat: Option<Tree>| {
            let mut subnet = vec![(b"type".to_vec(), leaf(b"system".to_vec()))];
            if let Some(v) = flat {
                subnet.push((b"canister_ranges".to_vec(), v));
            }

            let mut entries = vec![
                (
                    b"subnet".to_vec(),
                    tree_of(vec![(subnet_id.as_slice().to_vec(), tree_of(subnet))]),
                ),
                (b"time".to_vec(), leaf(leb128(now))),
            ];
            if let Some(v) = canister_ranges {
                entries.push((b"canister_ranges".to_vec(), v));
            }

            tree_of(entries)
        };

        let full = state(Some(fork(own.clone(), other.clone())), None);
        let flat_only = state(Some(other.clone()), Some(ranges_leaf.clone()));
        let absent = state(Some(other.clone()), None);
        let absent_all = state(None, None);

        // (name, signed tree, served tree, expected error)
        let cases = [
            (
                "the subnet's shards pruned",
                full.clone(),
                state(Some(fork(pruned(own.digest()), other.clone())), None),
                "Canister ranges are pruned",
            ),
            (
                "the whole /canister_ranges pruned",
                full.clone(),
                state(
                    Some(pruned(fork(own.clone(), other.clone()).digest())),
                    None,
                ),
                "Canister ranges are pruned",
            ),
            (
                "the flat list pruned, no shards",
                flat_only,
                state(Some(other.clone()), Some(pruned(ranges_leaf.digest()))),
                "Canister ranges are pruned",
            ),
            (
                "the subnet's shards absent",
                absent.clone(),
                absent,
                "Canister ranges are absent",
            ),
            (
                "/canister_ranges absent",
                absent_all.clone(),
                absent_all,
                "Canister ranges are absent",
            ),
        ];

        for (name, full, served, expected) in cases {
            let agent = agent_serving(full, served).await;
            let err = agent.fetch_subnet_data(&subnet_id).await.unwrap_err();
            assert!(err.to_string().contains(expected), "{name}: {err}");
        }
    }
}

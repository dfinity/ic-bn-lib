//! Certification of the listed registrations: those with a certificate and a canister, except
//! any whose name is longer than [`MAX_DOMAIN_LEN`](crate::MAX_DOMAIN_LEN) or whose record is
//! too large for a query reply on its own (over 2.875 MiB in a certified page). Only
//! registrations stored before these limits were enforced can exceed them: they stay
//! registered, unlisted.
//!
//! The canister keeps the listed registrations (domain => leaf hash of the record) in a Merkle
//! tree and certifies its root together with `last_change` (`ic0.certified_data_set`).
//! Its certified query methods reply with the IC data certificate and a witness: a pruned view
//! of the certified state that is enough to check the reply. A client can then trust a reply
//! that a single replica produced, without making the subnet run update calls, which the
//! canister pays for.
//!
//! This module holds what both sides need: the leaf hash, the layout of the certified state,
//! building witnesses and verifying them. The certified state is:
//!
//! ```text
//! fork(
//!     fork(
//!         labeled("changes", <tree of be64(version) ++ domain => leaf or tombstone hash>),
//!         labeled("domains", <tree of domain => leaf hash>),
//!     ),
//!     fork(
//!         labeled("last_change", leaf(<u64, big-endian>)),
//!         labeled("log_floor", leaf(<u64, big-endian>)),
//!     ),
//! )
//! ```
//!
//! Canister versions before the log of changes certify only `domains` and `last_change`:
//! `fork(labeled("domains", …), labeled("last_change", …))`.
//!
//! The log of changes (`changes`) holds an entry per listed registration, keyed by the version
//! (`last_change`) of its last change, with its leaf hash, and one per registration removed
//! from the listing since `log_floor`, with its [`tombstone_hash`]. So the changes since a
//! version `v` at or after `log_floor` are the entries from `be64(v + 1)` on, which a range
//! witness proves complete like a page of registrations.
//!
//! Verification looks the top-level labels up by path and allows other ones, so that more
//! certified data can be added next to them without breaking clients.

use candid::Principal;
use ic_certification::{
    AsHashTree, Certificate, HashTree, HashTreeNode, RbTree,
    hash_tree::{
        Hash, LookupResult, SubtreeLookupResult, fork, fork_hash, label, labeled_hash, leaf,
        leaf_hash as tree_leaf_hash, pruned,
    },
};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{RegisteredDomain, RegistrationChange};

/// Label of the log of changes of the listed registrations in the certified state
pub const LABEL_CHANGES: &[u8] = b"changes";
/// Label of the tree of listed registrations in the certified state
pub const LABEL_DOMAINS: &[u8] = b"domains";
/// Label of the `last_change` timestamp in the certified state
pub const LABEL_LAST_CHANGE: &[u8] = b"last_change";
/// Label of the version from which on the log of changes is complete, in the certified state
pub const LABEL_LOG_FLOOR: &[u8] = b"log_floor";

/// The canister's certified data while it builds its certified tree (after an install or an
/// upgrade): a value that no hash tree's digest (a SHA-256 hash) takes. A data certificate of it
/// shows that the certified queries answer `NotReady`.
pub const BUILDING_CERTIFIED_DATA: [u8; 32] = [0; 32];

/// Name of the public metadata section (`icp:public <name>`) of canister versions that serve
/// certified queries. A client reads it with a `read_state` request, which the subnet certifies,
/// to find out whether it can expect certified replies.
pub const CERTIFIED_READS_METADATA: &str = "custom_domains:certified_reads";

/// Domain separator of the leaf hash, versioned so that the hashed record can change
const LEAF_SEPARATOR: &[u8] = b"ic-custom-domains/leaf/v1";

/// Domain separator of the tombstone hash
const TOMBSTONE_SEPARATOR: &[u8] = b"ic-custom-domains/tombstone/v1";

/// SHA-256 over every part, each prefixed with its length, so that no two different sequences
/// of parts hash the same
fn hash_parts(parts: &[&[u8]]) -> Hash {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// Hash of a listed registration: the value stored in the certified tree under its domain.
///
/// Every field is prefixed with its length, so that no two different records hash the same.
pub fn leaf_hash(
    domain: &str,
    canister_id: &Principal,
    enc_cert: &[u8],
    enc_priv_key: &[u8],
) -> Hash {
    hash_parts(&[
        LEAF_SEPARATOR,
        domain.as_bytes(),
        canister_id.as_slice(),
        enc_cert,
        enc_priv_key,
    ])
}

/// Hash of the removal of a registration from the listing: the value of its entry in the log of
/// changes. Its separator differs from the leaf hash's, so that no registration hashes the same.
pub fn tombstone_hash(domain: &str) -> Hash {
    hash_parts(&[TOMBSTONE_SEPARATOR, domain.as_bytes()])
}

/// Label of a change in the log of changes: the version of the change (big-endian, so that
/// labels sort by version) followed by the domain
pub fn change_label(version: u64, domain: &str) -> Vec<u8> {
    [version.to_be_bytes().as_slice(), domain.as_bytes()].concat()
}

/// The version and the domain of a label of the log of changes (see [`change_label`])
pub fn parse_change_label(label: &[u8]) -> Option<(u64, &str)> {
    let (version, domain) = label.split_first_chunk::<8>()?;
    Some((
        u64::from_be_bytes(*version),
        std::str::from_utf8(domain).ok()?,
    ))
}

/// Value of a change in the log of changes: the [`leaf_hash`] of the registration as listed
/// since, or the [`tombstone_hash`] of its domain if it was removed from the listing
pub fn change_hash(change: &RegistrationChange) -> Hash {
    match &change.registration {
        Some(r) => leaf_hash(&change.domain, &r.canister_id, &r.enc_cert, &r.enc_priv_key),
        None => tombstone_hash(&change.domain),
    }
}

/// [`leaf_hash`] of a registration as `list_certificates_page_certified` returns it
pub fn registration_hash(r: &RegisteredDomain) -> Hash {
    leaf_hash(&r.domain, &r.canister_id, &r.enc_cert, &r.enc_priv_key)
}

/// Serializes a hash tree (a witness) into CBOR as the IC specification defines it
pub fn encode_tree(tree: &HashTree) -> Vec<u8> {
    serde_cbor_2::to_vec(tree).expect("a hash tree always serializes")
}

/// Deserializes a hash tree from CBOR
pub fn decode_tree(cbor: &[u8]) -> Result<HashTree, VerificationError> {
    serde_cbor_2::from_slice(cbor).map_err(|e| VerificationError::Decode(e.to_string()))
}

/// Deserializes an IC certificate (e.g. the canister's data certificate) from CBOR. It still
/// has to be verified, e.g. with `ic_agent::Agent::verify`.
pub fn decode_certificate(cbor: &[u8]) -> Result<Certificate, VerificationError> {
    serde_cbor_2::from_slice(cbor).map_err(|e| VerificationError::Decode(e.to_string()))
}

/// The certified tree of listed registrations, and the log of their changes, kept by the
/// canister
#[derive(Default)]
pub struct CertifiedListing {
    tree: RbTree<String, Hash>,
    changes: RbTree<Vec<u8>, Hash>,
    /// See [`Self::with_log_floor`]
    log_floor: Option<u64>,
}

impl CertifiedListing {
    /// A listing without a log of changes, certified as canister versions before it were
    pub const fn new() -> Self {
        Self {
            tree: RbTree::new(),
            changes: RbTree::new(),
            log_floor: None,
        }
    }

    /// A listing with a log of changes that is complete from `log_floor` on: it holds every
    /// change of the listing at a later version
    pub const fn with_log_floor(log_floor: u64) -> Self {
        Self {
            tree: RbTree::new(),
            changes: RbTree::new(),
            log_floor: Some(log_floor),
        }
    }

    pub const fn log_floor(&self) -> Option<u64> {
        self.log_floor
    }

    /// Raises the log floor, e.g. as entries of removed registrations are dropped from the log.
    /// Does nothing without a log of changes.
    pub fn raise_log_floor(&mut self, log_floor: u64) {
        if let Some(floor) = &mut self.log_floor {
            *floor = (*floor).max(log_floor);
        }
    }

    /// Adds a change to the log of changes, at `version`, with its value (see [`change_hash`])
    pub fn insert_change(&mut self, version: u64, domain: &str, value: Hash) {
        self.changes.insert(change_label(version, domain), value);
    }

    /// Removes a change from the log of changes, if it is present
    pub fn remove_change(&mut self, version: u64, domain: &str) {
        self.changes.delete(&change_label(version, domain));
    }

    /// All changes in the log, in label order (see [`change_label`])
    pub fn changes(&self) -> impl Iterator<Item = (&[u8], &Hash)> {
        self.changes.iter().map(|(k, v)| (k.as_slice(), v))
    }

    /// Root hash of the log of changes (see the note of [`Self::root`])
    pub fn changes_root(&self) -> Hash {
        self.changes.root_hash()
    }

    /// Adds a registration or replaces its leaf hash
    pub fn upsert(&mut self, domain: &str, leaf: Hash) {
        self.tree.insert(domain.to_string(), leaf);
    }

    /// Removes a registration, if it is present
    pub fn remove(&mut self, domain: &str) {
        self.tree.delete(domain.as_bytes());
    }

    pub fn get(&self, domain: &str) -> Option<&Hash> {
        self.tree.get(domain.as_bytes())
    }

    pub const fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// All registrations in key order
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Hash)> {
        self.tree.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Root hash of the tree of registrations.
    ///
    /// Note that it depends on the order in which the registrations were added and removed,
    /// not only on the registrations themselves: compare contents with [`Self::iter`].
    pub fn root(&self) -> Hash {
        self.tree.root_hash()
    }

    /// The certified data: the root hash of the certified state
    pub fn certified_data(&self, last_change: u64) -> Hash {
        let domains = labeled_hash(LABEL_DOMAINS, &self.root());
        let last_change = labeled_hash(
            LABEL_LAST_CHANGE,
            &tree_leaf_hash(&last_change.to_be_bytes()),
        );

        match self.log_floor {
            None => fork_hash(&domains, &last_change),
            Some(log_floor) => fork_hash(
                &fork_hash(&labeled_hash(LABEL_CHANGES, &self.changes_root()), &domains),
                &fork_hash(
                    &last_change,
                    &labeled_hash(LABEL_LOG_FLOOR, &tree_leaf_hash(&log_floor.to_be_bytes())),
                ),
            ),
        }
    }

    /// Witness of `last_change` (and of the log floor) and of the root of the registrations
    pub fn state_witness(&self, last_change: u64) -> HashTree {
        self.state_tree(pruned(self.root()), last_change)
    }

    /// Witness of a page of registrations, as `list_certificates_page_certified` returns it: the page
    /// starts at `start_key` (or at the first registration), `last_item` is the last
    /// registration in it (if any) and `next_key` the one after it (if any).
    ///
    /// It reveals every registration from `start_key` up to `next_key` (or up to the last
    /// registration if there's none) with its leaf hash, and the closest one before
    /// `start_key` with its hash pruned, which proves that the page leaves none out.
    pub fn page_witness(
        &self,
        start_key: Option<&str>,
        last_item: Option<&str>,
        next_key: Option<&str>,
        last_change: u64,
    ) -> HashTree {
        let first = start_key.unwrap_or("");
        let last = next_key.or(last_item).unwrap_or(first).max(first);

        self.state_tree(
            self.tree.value_range(first.as_bytes(), last.as_bytes()),
            last_change,
        )
    }

    /// Witness of a page of the log of changes, as `list_changes_certified` returns it, like
    /// [`Self::page_witness`]: the page starts at the change `start`, `last_item` is the label
    /// of the last change in it (if any) and `next` the one after it (if any).
    pub fn changes_witness(
        &self,
        start: &[u8],
        last_item: Option<&[u8]>,
        next: Option<&[u8]>,
        last_change: u64,
    ) -> HashTree {
        let last = next.or(last_item).unwrap_or(start).max(start);
        let changes = self.changes.value_range(start, last);

        match self.log_floor {
            None => self.state_tree(pruned(self.root()), last_change),
            Some(log_floor) => {
                full_state_tree(changes, pruned(self.root()), last_change, log_floor)
            }
        }
    }

    fn state_tree(&self, domains: HashTree, last_change: u64) -> HashTree {
        match self.log_floor {
            None => fork(
                label(LABEL_DOMAINS, domains),
                label(LABEL_LAST_CHANGE, leaf(last_change.to_be_bytes().to_vec())),
            ),
            Some(log_floor) => {
                full_state_tree(pruned(self.changes_root()), domains, last_change, log_floor)
            }
        }
    }
}

/// The certified state with a log of changes
fn full_state_tree(
    changes: HashTree,
    domains: HashTree,
    last_change: u64,
    log_floor: u64,
) -> HashTree {
    fork(
        fork(label(LABEL_CHANGES, changes), label(LABEL_DOMAINS, domains)),
        fork(
            label(LABEL_LAST_CHANGE, leaf(last_change.to_be_bytes().to_vec())),
            label(LABEL_LOG_FLOOR, leaf(log_floor.to_be_bytes().to_vec())),
        ),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VerificationError {
    #[error("invalid CBOR: {0}")]
    Decode(String),
    #[error("witness doesn't match the certified data")]
    DigestMismatch,
    #[error("certified state has no valid last change time")]
    LastChange,
    #[error("certified last change time is {certified}, the reply has {replied}")]
    LastChangeMismatch { certified: u64, replied: u64 },
    #[error("certified state has no tree of registrations")]
    Domains,
    #[error("certified state has no valid log floor")]
    LogFloor,
    #[error("certified state has no log of changes")]
    Changes,
    #[error("malformed tree of registrations: {0}")]
    Malformed(&'static str),
    #[error("reply doesn't match the certified registrations: {0}")]
    Listing(String),
}

/// Verifies a witness of the certified state against the certified data, which the caller
/// took from a verified certificate. Returns the certified `last_change` and the root hash of
/// the registrations.
pub fn verify_state(
    certified_data: &[u8],
    witness: &HashTree,
) -> Result<(u64, Hash), VerificationError> {
    if witness.digest().as_slice() != certified_data {
        return Err(VerificationError::DigestMismatch);
    }

    let last_change = match witness.lookup_path([LABEL_LAST_CHANGE]) {
        LookupResult::Found(v) => {
            u64::from_be_bytes(v.try_into().map_err(|_| VerificationError::LastChange)?)
        }
        _ => return Err(VerificationError::LastChange),
    };

    Ok((last_change, domains(witness)?.digest()))
}

/// Verifies a page of registrations that a query returned for `start_key`, together with its
/// `next_key` and `last_change`, against the certified data (see [`verify_state`]).
///
/// Passes only if the page holds exactly the certified registrations from `start_key` up to
/// `next_key` (or up to the end, if there's none) and these are unchanged. Returns the root
/// hash of the registrations, so that the caller can check that all pages it fetched come
/// from the same state.
pub fn verify_page(
    certified_data: &[u8],
    witness: &HashTree,
    start_key: Option<&str>,
    items: &[RegisteredDomain],
    next_key: Option<&str>,
    last_change: u64,
) -> Result<Hash, VerificationError> {
    let (certified, root) = verify_state(certified_data, witness)?;
    if certified != last_change {
        return Err(VerificationError::LastChangeMismatch {
            certified,
            replied: last_change,
        });
    }

    let expected = items
        .iter()
        .map(|r| (r.domain.as_bytes(), registration_hash(r)))
        .collect::<Vec<_>>();

    verify_range(
        &domains(witness)?,
        start_key.unwrap_or("").as_bytes(),
        next_key.map(str::as_bytes),
        &expected,
    )?;

    Ok(root)
}

fn domains(witness: &HashTree) -> Result<HashTree, VerificationError> {
    match witness.lookup_subtree([LABEL_DOMAINS]) {
        SubtreeLookupResult::Found(v) => Ok(v),
        _ => Err(VerificationError::Domains),
    }
}

/// What a verified witness of the certified state tells
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertifiedStateInfo {
    pub last_change: u64,
    /// Root hash of the registrations
    pub root: Hash,
    /// The log floor, or `None` if the canister keeps no log of changes (a version before it),
    /// which the witness proves
    pub log_floor: Option<u64>,
}

/// Like [`verify_state`], also returning the log floor, if the certified state has one
pub fn verify_state_info(
    certified_data: &[u8],
    witness: &HashTree,
) -> Result<CertifiedStateInfo, VerificationError> {
    let (last_change, root) = verify_state(certified_data, witness)?;

    // A witness can only prove the label absent if it reveals the labels around it
    let log_floor = match witness.lookup_path([LABEL_LOG_FLOOR]) {
        LookupResult::Found(v) => Some(u64::from_be_bytes(
            v.try_into().map_err(|_| VerificationError::LogFloor)?,
        )),
        LookupResult::Absent => None,
        _ => return Err(VerificationError::LogFloor),
    };

    Ok(CertifiedStateInfo {
        last_change,
        root,
        log_floor,
    })
}

/// Verifies a page of the log of changes that a query returned for `start`, together with its
/// `next` and `last_change`, against the certified data (see [`verify_state`]), like
/// [`verify_page`] does for a page of registrations.
///
/// Passes only if the page holds exactly the changes in the certified log from `start` up to
/// `next` (or up to the end, if there's none), each with its value (see [`change_hash`]), and
/// the certified state has a log floor. Returns what the certified state tells, so that the
/// caller can check the log floor and that pages come from the same or newer states.
pub fn verify_changes(
    certified_data: &[u8],
    witness: &HashTree,
    start: (u64, &str),
    items: &[RegistrationChange],
    next: Option<(u64, &str)>,
    last_change: u64,
) -> Result<CertifiedStateInfo, VerificationError> {
    let info = verify_state_info(certified_data, witness)?;
    if info.last_change != last_change {
        return Err(VerificationError::LastChangeMismatch {
            certified: info.last_change,
            replied: last_change,
        });
    }
    if info.log_floor.is_none() {
        return Err(VerificationError::LogFloor);
    }

    let changes = match witness.lookup_subtree([LABEL_CHANGES]) {
        SubtreeLookupResult::Found(v) => v,
        _ => return Err(VerificationError::Changes),
    };

    let labels = items
        .iter()
        .map(|c| change_label(c.version, &c.domain))
        .collect::<Vec<_>>();
    let expected = labels
        .iter()
        .zip(items)
        .map(|(label, change)| (label.as_slice(), change_hash(change)))
        .collect::<Vec<_>>();

    verify_range_with(
        &changes,
        &change_label(start.0, start.1),
        next.map(|(version, domain)| change_label(version, domain))
            .as_deref(),
        &expected,
        change_name,
    )?;

    Ok(info)
}

/// A label of the log of changes as `version/domain` (see [`change_label`]), for error messages
fn change_name(label: &[u8]) -> String {
    parse_change_label(label).map_or_else(
        || lossy(label),
        |(version, domain)| format!("{version}/{domain}"),
    )
}

/// An element of a tree of labeled values, in key order
enum Entry<'a> {
    Labeled(&'a [u8], &'a HashTreeNode),
    /// A pruned subtree, which may hide any number of labeled values
    Pruned,
}

/// Flattens a (pruned) tree of labeled values, like the tree of registrations, in key order
fn entries(tree: &HashTree) -> Result<Vec<Entry<'_>>, VerificationError> {
    let mut entries = vec![];
    let mut stack: Vec<&HashTreeNode> = vec![tree.as_ref()];

    while let Some(node) = stack.pop() {
        match node {
            HashTreeNode::Empty() => {}
            HashTreeNode::Fork(v) => {
                stack.push(&v.1);
                stack.push(&v.0);
            }
            HashTreeNode::Labeled(l, v) => entries.push(Entry::Labeled(l.as_bytes(), v)),
            HashTreeNode::Pruned(_) => entries.push(Entry::Pruned),
            HashTreeNode::Leaf(_) => return Err(VerificationError::Malformed("unlabeled leaf")),
        }
    }

    Ok(entries)
}

fn lossy(v: &[u8]) -> String {
    String::from_utf8_lossy(v).into_owned()
}

/// Verifies that a (pruned) tree of labeled leaves holds exactly the `expected` labels and
/// values from `start` (inclusive) up to `end` (exclusive, or up to the end if `None`).
///
/// The tree comes from a verified witness, so its digest is the one of the original tree and
/// it can only differ from it by pruned subtrees. Such a subtree can hide labels, so every
/// pruned subtree must lie entirely before `start` (a label `<= start` follows it) or entirely
/// at or after `end` (a label `>= end` precedes it). `end` itself must be revealed, which
/// proves that it's the next label after the expected ones.
///
/// It works on any labels, so it can verify other ranges than pages of registrations.
pub fn verify_range(
    tree: &HashTree,
    start: &[u8],
    end: Option<&[u8]>,
    expected: &[(&[u8], Hash)],
) -> Result<(), VerificationError> {
    verify_range_with(tree, start, end, expected, lossy)
}

/// [`verify_range`], with `name` telling the labels in error messages
fn verify_range_with(
    tree: &HashTree,
    start: &[u8],
    end: Option<&[u8]>,
    expected: &[(&[u8], Hash)],
    name: impl Fn(&[u8]) -> String,
) -> Result<(), VerificationError> {
    let entries = entries(tree)?;

    if end.is_some_and(|e| e <= start) {
        return Err(VerificationError::Listing(
            "next key is not after the start key".into(),
        ));
    }

    // Closest label following each entry
    let mut next_label = vec![None; entries.len()];
    let mut following: Option<&[u8]> = None;
    for (i, entry) in entries.iter().enumerate().rev() {
        next_label[i] = following;
        if let Entry::Labeled(l, _) = entry {
            following = Some(l);
        }
    }

    let mut previous: Option<&[u8]> = None;
    let mut expected = expected.iter();
    let mut end_seen = false;

    for (entry, next) in entries.iter().zip(next_label) {
        match entry {
            Entry::Pruned => {
                let before_start = next.is_some_and(|n| n <= start);
                let after_end = matches!((previous, end), (Some(p), Some(e)) if p >= e);

                if !before_start && !after_end {
                    return Err(VerificationError::Listing(
                        "part of the requested range is pruned".into(),
                    ));
                }
            }

            Entry::Labeled(l, value) => {
                if previous.is_some_and(|p| p >= *l) {
                    return Err(VerificationError::Malformed("labels are not sorted"));
                }
                previous = Some(l);

                if end == Some(*l) {
                    end_seen = true;
                }

                if *l < start || end.is_some_and(|e| *l >= e) {
                    continue;
                }

                let Some((key, hash)) = expected.next() else {
                    return Err(VerificationError::Listing(format!(
                        "{} is missing",
                        name(l)
                    )));
                };

                if key != l {
                    return Err(VerificationError::Listing(format!(
                        "{} is listed instead of {}",
                        name(key),
                        name(l)
                    )));
                }

                match value {
                    HashTreeNode::Leaf(v) if v.as_slice() == hash.as_slice() => {}
                    _ => {
                        return Err(VerificationError::Listing(format!(
                            "{} doesn't match its certified hash",
                            name(l)
                        )));
                    }
                }
            }
        }
    }

    if let Some((key, _)) = expected.next() {
        return Err(VerificationError::Listing(format!(
            "{} is not certified",
            name(key)
        )));
    }

    if end.is_some() && !end_seen {
        return Err(VerificationError::Listing(
            "next key is not certified".into(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use ic_certification::hash_tree::{empty, pruned};

    use super::*;

    fn principal(n: u8) -> Principal {
        Principal::from_slice(&[n; 10])
    }

    fn reg(domain: &str, n: u8) -> RegisteredDomain {
        RegisteredDomain {
            domain: domain.into(),
            canister_id: principal(n),
            enc_cert: vec![n; 16],
            enc_priv_key: vec![n.wrapping_add(1); 8],
        }
    }

    /// A canister-side listing: the records, and the certified tree over them
    struct Listing {
        records: Vec<RegisteredDomain>,
        tree: CertifiedListing,
    }

    impl Listing {
        fn new(domains: &[&str]) -> Self {
            let mut records = domains
                .iter()
                .enumerate()
                .map(|(i, d)| reg(d, i as u8))
                .collect::<Vec<_>>();
            records.sort_by(|a, b| a.domain.cmp(&b.domain));

            let mut tree = CertifiedListing::new();
            for r in &records {
                tree.upsert(&r.domain, registration_hash(r));
            }

            Self { records, tree }
        }

        /// A page as the canister builds it: up to `limit` records from `start`
        fn page(
            &self,
            start: Option<&str>,
            limit: usize,
        ) -> (Vec<RegisteredDomain>, Option<String>, HashTree) {
            let mut from = self
                .records
                .iter()
                .filter(|r| start.is_none_or(|s| r.domain.as_str() >= s));
            let items = from.by_ref().take(limit).cloned().collect::<Vec<_>>();
            let next = from.next().map(|r| r.domain.clone());
            let witness = self.tree.page_witness(
                start,
                items.last().map(|r| r.domain.as_str()),
                next.as_deref(),
                LAST_CHANGE,
            );
            (items, next, witness)
        }

        fn certified_data(&self) -> Hash {
            self.tree.certified_data(LAST_CHANGE)
        }

        /// Pages through the whole listing from `start`, verifying every page
        fn walk(&self, start: Option<&str>, limit: usize) -> Vec<String> {
            let cd = self.certified_data();
            let mut start = start.map(str::to_string);
            let mut out = vec![];

            loop {
                let (items, next, witness) = self.page(start.as_deref(), limit);
                let witness = decode_tree(&encode_tree(&witness)).unwrap();

                let root = verify_page(
                    &cd,
                    &witness,
                    start.as_deref(),
                    &items,
                    next.as_deref(),
                    LAST_CHANGE,
                )
                .unwrap_or_else(|e| panic!("page from {start:?} (limit {limit}): {e}"));
                assert_eq!(root, self.tree.root());

                out.extend(items.into_iter().map(|r| r.domain));
                match next {
                    Some(n) => start = Some(n),
                    None => return out,
                }
            }
        }
    }

    const LAST_CHANGE: u64 = 1_700_000_000;

    const DOMAINS: &[&str] = &[
        "a.com",
        "a.com.evil",
        "ab.com",
        "B.org",
        "b.org",
        "c.net",
        "xn--bcher-kva.example",
        "z.io",
        "zz",
    ];

    #[test]
    fn leaf_hash_is_stable() {
        // Golden value: changing the leaf hash invalidates every certified tree in clients' eyes
        assert_eq!(
            hex(&leaf_hash("example.com", &principal(1), b"cert", b"key")),
            // sha256 over (u64 BE length ++ bytes) of the separator & every field
            "bafd983bd5cf43534b41fedbab756f0d4bf6e47e60cecfd0ebee3d542f46dc24"
        );
    }

    fn hex(v: &[u8]) -> String {
        v.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn leaf_hash_separates_fields() {
        let p = principal(1);
        assert_ne!(
            leaf_hash("a", &p, b"bc", b"d"),
            leaf_hash("a", &p, b"b", b"cd")
        );
        assert_ne!(leaf_hash("ab", &p, b"", b""), leaf_hash("a", &p, b"b", b""));
    }

    #[test]
    fn certified_data_is_the_digest_of_the_witnesses() {
        for domains in [&[][..], &["a.com"][..], DOMAINS] {
            let l = Listing::new(domains);
            let cd = l.certified_data();

            assert_eq!(l.tree.state_witness(LAST_CHANGE).digest(), cd);
            let (_, _, witness) = l.page(None, 3);
            assert_eq!(witness.digest(), cd);

            assert_eq!(
                verify_state(&cd, &l.tree.state_witness(LAST_CHANGE)).unwrap(),
                (LAST_CHANGE, l.tree.root())
            );
        }
    }

    #[test]
    fn every_way_of_paging_verifies() {
        for n in 0..=DOMAINS.len() {
            let l = Listing::new(&DOMAINS[..n]);
            let all = l
                .records
                .iter()
                .map(|r| r.domain.clone())
                .collect::<Vec<_>>();

            for limit in 1..=n.max(1) + 1 {
                assert_eq!(l.walk(None, limit), all, "{n} domains, limit {limit}");

                // Starting anywhere, including at keys that aren't registered
                for start in all.iter().map(String::as_str).chain([
                    "",
                    "0",
                    "a",
                    "a.co",
                    "a.com\0",
                    "b",
                    "zzz",
                    "\u{10ffff}",
                ]) {
                    let expected = all
                        .iter()
                        .filter(|d| d.as_str() >= start)
                        .cloned()
                        .collect::<Vec<_>>();
                    assert_eq!(l.walk(Some(start), limit), expected, "start {start:?}");
                }
            }
        }
    }

    /// Verifies a page with altered contents
    fn verify_altered(
        l: &Listing,
        start: Option<&str>,
        limit: usize,
        alter: impl FnOnce(&mut Vec<RegisteredDomain>, &mut Option<String>),
    ) -> Result<Hash, VerificationError> {
        let (mut items, mut next, witness) = l.page(start, limit);
        alter(&mut items, &mut next);
        verify_page(
            &l.certified_data(),
            &witness,
            start,
            &items,
            next.as_deref(),
            LAST_CHANGE,
        )
    }

    #[test]
    fn altered_pages_are_rejected() {
        let l = Listing::new(DOMAINS);

        // Dropping, adding, swapping or changing a registration
        assert!(
            verify_altered(&l, None, 4, |i, _| {
                i.remove(1);
            })
            .is_err()
        );
        assert!(verify_altered(&l, None, 4, |i, _| i.push(reg("zzz", 1))).is_err());
        assert!(verify_altered(&l, None, 4, |i, _| i.insert(0, reg("0.com", 1))).is_err());
        assert!(verify_altered(&l, None, 4, |i, _| i.swap(0, 1)).is_err());
        assert!(verify_altered(&l, None, 4, |i, _| i[2].canister_id = principal(99)).is_err());
        assert!(verify_altered(&l, None, 4, |i, _| i[2].enc_cert.push(0)).is_err());
        assert!(verify_altered(&l, None, 4, |i, _| i[3].enc_priv_key.clear()).is_err());

        // Dropping the last ones and claiming that the listing ends there
        assert!(
            verify_altered(&l, None, 4, |i, n| {
                i.truncate(2);
                *n = None;
            })
            .is_err()
        );
        assert!(
            verify_altered(&l, None, 100, |i, _| {
                i.pop();
            })
            .is_err()
        );

        // Skipping registrations with the next key
        assert!(verify_altered(&l, None, 4, |_, n| *n = Some("z.io".into())).is_err());
        assert!(
            verify_altered(&l, None, 4, |i, n| {
                i.truncate(2);
                *n = Some(DOMAINS[5].into());
            })
            .is_err()
        );
        // A next key that isn't registered, or that goes backwards
        assert!(verify_altered(&l, None, 4, |_, n| *n = Some("b.orh".into())).is_err());
        assert!(verify_altered(&l, Some("c.net"), 2, |_, n| *n = Some("a.com".into())).is_err());

        // Unchanged pages pass
        assert!(verify_altered(&l, None, 4, |_, _| {}).is_ok());
        assert!(verify_altered(&l, Some("b"), 2, |_, _| {}).is_ok());
    }

    #[test]
    fn page_of_another_start_key_is_rejected() {
        let l = Listing::new(DOMAINS);
        let (items, next, witness) = l.page(Some("b.org"), 2);

        // Returned for a request from "a": hides everything before "b.org"
        assert!(
            verify_page(
                &l.certified_data(),
                &witness,
                Some("a"),
                &items,
                next.as_deref(),
                LAST_CHANGE
            )
            .is_err()
        );
    }

    #[test]
    fn pruned_ranges_are_rejected() {
        let l = Listing::new(DOMAINS);

        // A witness of the whole state that prunes the registrations: the digest matches,
        // but nothing can be told about them
        let witness = l.tree.state_witness(LAST_CHANGE);
        assert!(verify_page(&l.certified_data(), &witness, None, &[], None, LAST_CHANGE).is_err());

        // A wider witness that reveals the whole range is fine
        let (_, _, witness) = l.page(None, 100);
        let (items, next, _) = l.page(Some("c"), 2);
        assert!(
            verify_page(
                &l.certified_data(),
                &witness,
                Some("c"),
                &items,
                next.as_deref(),
                LAST_CHANGE
            )
            .is_ok()
        );

        // The witness of an earlier page, which prunes this one's range
        let (_, _, witness) = l.page(None, 2);
        assert!(
            verify_page(
                &l.certified_data(),
                &witness,
                Some("c"),
                &items,
                next.as_deref(),
                LAST_CHANGE
            )
            .is_err()
        );
    }

    #[test]
    fn pruned_tail_is_rejected() {
        // A tree whose last registrations are pruned can't prove the end of the listing
        let tree = fork(
            label(
                b"a.com".as_slice(),
                leaf(registration_hash(&reg("a.com", 0)).to_vec()),
            ),
            pruned(registration_hash(&reg("b.com", 1))),
        );
        let expected = [(b"a.com".as_slice(), registration_hash(&reg("a.com", 0)))];
        assert!(verify_range(&tree, b"", None, &expected).is_err());

        // Without the pruned subtree it's a complete listing
        let tree = fork(
            label(
                b"a.com".as_slice(),
                leaf(registration_hash(&reg("a.com", 0)).to_vec()),
            ),
            empty(),
        );
        assert!(verify_range(&tree, b"", None, &expected).is_ok());

        // A pruned subtree between two revealed registrations
        let tree = fork(
            label(b"a.com".as_slice(), leaf(expected[0].1.to_vec())),
            fork(
                pruned([7; 32]),
                label(b"c.com".as_slice(), leaf([1; 32].to_vec())),
            ),
        );
        let both = [expected[0], (b"c.com".as_slice(), [1; 32])];
        assert!(verify_range(&tree, b"", None, &both).is_err());
        // ... but it may precede the start
        assert!(verify_range(&tree, b"c.com", None, &both[1..]).is_ok());
    }

    #[test]
    fn malformed_trees_are_rejected() {
        let h = [1u8; 32];
        // Unsorted labels
        let tree = fork(
            label(b"b".as_slice(), leaf(h.to_vec())),
            label(b"a".as_slice(), leaf(h.to_vec())),
        );
        assert_eq!(
            verify_range(
                &tree,
                b"",
                None,
                &[(b"b".as_slice(), h), (b"a".as_slice(), h)]
            ),
            Err(VerificationError::Malformed("labels are not sorted"))
        );
        // A leaf without a label
        let tree = fork(label(b"a".as_slice(), leaf(h.to_vec())), leaf(h.to_vec()));
        assert!(verify_range(&tree, b"", None, &[(b"a".as_slice(), h)]).is_err());
        // A registration whose value isn't a leaf
        let tree = label(b"a".as_slice(), pruned(tree_leaf_hash(&h)));
        assert!(verify_range(&tree, b"", None, &[(b"a".as_slice(), h)]).is_err());
    }

    #[test]
    fn wrong_certified_data_or_last_change_is_rejected() {
        let l = Listing::new(DOMAINS);
        let (items, next, witness) = l.page(None, 3);

        let mut cd = l.certified_data();
        cd[0] ^= 1;
        assert_eq!(
            verify_page(&cd, &witness, None, &items, next.as_deref(), LAST_CHANGE),
            Err(VerificationError::DigestMismatch)
        );

        assert_eq!(
            verify_page(
                &l.certified_data(),
                &witness,
                None,
                &items,
                next.as_deref(),
                LAST_CHANGE + 1
            ),
            Err(VerificationError::LastChangeMismatch {
                certified: LAST_CHANGE,
                replied: LAST_CHANGE + 1
            })
        );

        // A certified state without the last change time
        let witness = label(LABEL_DOMAINS, pruned(l.tree.root()));
        assert_eq!(
            verify_state(&witness.digest(), &witness),
            Err(VerificationError::LastChange)
        );
    }

    #[test]
    fn more_top_level_labels_are_allowed() {
        // Certified data added later next to the current one, e.g. a log of changes:
        // the labels sort as "changes" < "domains" < "last_change" < "log_floor"
        let l = Listing::new(DOMAINS);
        let (items, next, page) = l.page(Some("b"), 3);
        let domains = super::domains(&page).unwrap();

        for changes in [pruned([3; 32]), label(b"x".as_slice(), leaf(b"y".to_vec()))] {
            let witness = fork(
                fork(
                    label(b"changes".as_slice(), changes),
                    label(LABEL_DOMAINS, domains.clone()),
                ),
                fork(
                    label(LABEL_LAST_CHANGE, leaf(LAST_CHANGE.to_be_bytes().to_vec())),
                    label(b"log_floor".as_slice(), leaf(5u64.to_be_bytes().to_vec())),
                ),
            );
            let cd = witness.digest();

            assert_eq!(
                verify_state(&cd, &witness).unwrap(),
                (LAST_CHANGE, l.tree.root())
            );
            assert!(
                verify_page(
                    &cd,
                    &witness,
                    Some("b"),
                    &items,
                    next.as_deref(),
                    LAST_CHANGE
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn ranges_of_other_labels_verify() {
        // E.g. a log keyed by be64(version) ++ domain
        let key = |v: u64, d: &str| [v.to_be_bytes().as_slice(), d.as_bytes()].concat();
        let mut tree = RbTree::<Vec<u8>, Hash>::new();
        for (v, d) in [(1, "a.com"), (3, "b.com"), (3, "c.com"), (7, "a.org")] {
            tree.insert(key(v, d), [v as u8; 32]);
        }

        let start = 2u64.to_be_bytes();
        let witness = tree.value_range(&start, &key(u64::MAX, ""));
        let (k3b, k3c, k7) = (key(3, "b.com"), key(3, "c.com"), key(7, "a.org"));
        let expected = [
            (k3b.as_slice(), [3; 32]),
            (k3c.as_slice(), [3; 32]),
            (k7.as_slice(), [7; 32]),
        ];
        assert!(verify_range(&witness, &start, None, &expected).is_ok());
        assert!(verify_range(&witness, &start, None, &expected[1..]).is_err());
    }

    // The log of changes

    use crate::ListedRegistration;

    fn change(version: u64, domain: &str, listed: bool) -> RegistrationChange {
        RegistrationChange {
            version,
            domain: domain.into(),
            registration: listed.then(|| {
                let r = reg(domain, version as u8);
                ListedRegistration {
                    canister_id: r.canister_id,
                    enc_cert: r.enc_cert,
                    enc_priv_key: r.enc_priv_key,
                }
            }),
        }
    }

    /// A canister-side listing with a log of changes: the listed registrations, the changes in
    /// label order, and the certified state over them
    struct Log {
        changes: Vec<RegistrationChange>,
        tree: CertifiedListing,
    }

    const LOG_FLOOR: u64 = 3;

    impl Log {
        /// The log of `changes` (version, domain, whether it's listed since)
        fn new(changes: &[(u64, &str, bool)]) -> Self {
            let mut changes = changes
                .iter()
                .map(|&(v, d, listed)| change(v, d, listed))
                .collect::<Vec<_>>();
            changes.sort_by_key(|c| change_label(c.version, &c.domain));

            let mut tree = CertifiedListing::with_log_floor(LOG_FLOOR);
            for c in &changes {
                tree.insert_change(c.version, &c.domain, change_hash(c));
                if let Some(r) = c.registered_domain() {
                    tree.upsert(&r.domain, registration_hash(&r));
                }
            }

            Self { changes, tree }
        }

        /// A page as the canister builds it: up to `limit` changes from `start`
        fn page(
            &self,
            start: (u64, &str),
            limit: usize,
        ) -> (Vec<RegistrationChange>, Option<(u64, String)>, HashTree) {
            let start_label = change_label(start.0, start.1);
            let mut from = self
                .changes
                .iter()
                .filter(|c| change_label(c.version, &c.domain) >= start_label);
            let items = from.by_ref().take(limit).cloned().collect::<Vec<_>>();
            let next = from.next().map(|c| (c.version, c.domain.clone()));

            let last_item = items.last().map(|c| change_label(c.version, &c.domain));
            let next_label = next.as_ref().map(|(v, d)| change_label(*v, d));
            let witness = self.tree.changes_witness(
                &start_label,
                last_item.as_deref(),
                next_label.as_deref(),
                LAST_CHANGE,
            );
            (items, next, witness)
        }

        /// Pages through the log from `start`, verifying every page
        fn walk(&self, start: (u64, &str), limit: usize) -> Vec<RegistrationChange> {
            let cd = self.tree.certified_data(LAST_CHANGE);
            let mut start = (start.0, start.1.to_string());
            let mut out = vec![];

            loop {
                let (items, next, witness) = self.page((start.0, &start.1), limit);
                let witness = decode_tree(&encode_tree(&witness)).unwrap();

                let info = verify_changes(
                    &cd,
                    &witness,
                    (start.0, &start.1),
                    &items,
                    next.as_ref().map(|(v, d)| (*v, d.as_str())),
                    LAST_CHANGE,
                )
                .unwrap_or_else(|e| panic!("page from {start:?} (limit {limit}): {e}"));
                assert_eq!(
                    info,
                    CertifiedStateInfo {
                        last_change: LAST_CHANGE,
                        root: self.tree.root(),
                        log_floor: Some(LOG_FLOOR),
                    }
                );

                out.extend(items);
                match next {
                    Some(n) => start = n,
                    None => return out,
                }
            }
        }
    }

    const CHANGES: &[(u64, &str, bool)] = &[
        (4, "a.com", true),
        (4, "b.org", false),
        (5, "a.com.evil", true),
        (7, "zz", true),
        (7, "xn--bcher-kva.example", false),
        (9, "B.org", true),
        (12, "c.net", false),
    ];

    #[test]
    fn tombstone_hash_is_stable_and_differs_from_leaves() {
        // Golden value: changing it invalidates every certified log in clients' eyes
        assert_eq!(
            hex(&tombstone_hash("example.com")),
            // sha256 over (u64 BE length ++ bytes) of the separator & the domain
            "7e96d6866a1c6c1ea2ffed86e13df554cf4bef7f1c03136c42bde04889ae96c2"
        );
        assert_ne!(tombstone_hash("a.com"), tombstone_hash("b.com"));
        assert_ne!(
            tombstone_hash("a.com"),
            leaf_hash("a.com", &principal(1), b"", b"")
        );
    }

    #[test]
    fn change_labels_sort_by_version_and_round_trip() {
        assert!(change_label(1, "zzz") < change_label(2, ""));
        assert!(change_label(2, "a") < change_label(2, "b"));
        assert!(change_label(255, "a") < change_label(256, ""));
        assert_eq!(
            parse_change_label(&change_label(77, "a.com")),
            Some((77, "a.com"))
        );
        assert_eq!(parse_change_label(&change_label(0, "")), Some((0, "")));
        assert_eq!(parse_change_label(b"short"), None);
        assert_eq!(parse_change_label(&[0, 0, 0, 0, 0, 0, 0, 1, 0xff]), None);
    }

    #[test]
    fn the_log_and_its_floor_are_certified() {
        let log = Log::new(CHANGES);
        let cd = log.tree.certified_data(LAST_CHANGE);

        // Every witness has the digest of the certified state
        assert_eq!(log.tree.state_witness(LAST_CHANGE).digest(), cd);
        assert_eq!(log.page((0, ""), 2).2.digest(), cd);
        assert_eq!(
            log.tree
                .page_witness(None, Some("a.com"), Some("a.com.evil"), LAST_CHANGE)
                .digest(),
            cd
        );

        let info = verify_state_info(&cd, &log.tree.state_witness(LAST_CHANGE)).unwrap();
        assert_eq!(info.log_floor, Some(LOG_FLOOR));
        assert_eq!(info.root, log.tree.root());

        // Clients that only know the registrations verify the state and pages as before
        assert_eq!(
            verify_state(&cd, &log.tree.state_witness(LAST_CHANGE)).unwrap(),
            (LAST_CHANGE, log.tree.root())
        );
        let mut listed = log
            .changes
            .iter()
            .filter_map(RegistrationChange::registered_domain)
            .collect::<Vec<_>>();
        listed.sort_by(|a, b| a.domain.cmp(&b.domain));
        let last = listed.last().map(|r| r.domain.as_str());
        let witness = log.tree.page_witness(None, last, None, LAST_CHANGE);
        assert_eq!(
            verify_page(&cd, &witness, None, &listed, None, LAST_CHANGE).unwrap(),
            log.tree.root()
        );

        // A raised floor changes the certified data
        let mut raised = Log::new(CHANGES);
        raised.tree.raise_log_floor(LOG_FLOOR + 1);
        assert_ne!(raised.tree.certified_data(LAST_CHANGE), cd);
        raised.tree.raise_log_floor(LOG_FLOOR);
        assert_eq!(raised.tree.log_floor(), Some(LOG_FLOOR + 1));
    }

    #[test]
    fn a_state_without_a_log_proves_its_absence() {
        let l = Listing::new(DOMAINS);
        let info =
            verify_state_info(&l.certified_data(), &l.tree.state_witness(LAST_CHANGE)).unwrap();
        assert_eq!(info.log_floor, None);

        // Its pages of changes never verify
        assert_eq!(
            verify_changes(
                &l.certified_data(),
                &l.tree.state_witness(LAST_CHANGE),
                (0, ""),
                &[],
                None,
                LAST_CHANGE
            ),
            Err(VerificationError::LogFloor)
        );

        // A floor hidden in a pruned subtree is neither present nor absent
        let log = Log::new(CHANGES);
        let witness = fork(
            fork(
                label(LABEL_CHANGES, pruned(log.tree.changes_root())),
                label(LABEL_DOMAINS, pruned(log.tree.root())),
            ),
            fork(
                label(LABEL_LAST_CHANGE, leaf(LAST_CHANGE.to_be_bytes().to_vec())),
                pruned(labeled_hash(
                    LABEL_LOG_FLOOR,
                    &tree_leaf_hash(&LOG_FLOOR.to_be_bytes()),
                )),
            ),
        );
        let cd = log.tree.certified_data(LAST_CHANGE);
        assert_eq!(witness.digest(), cd);
        assert_eq!(
            verify_state_info(&cd, &witness),
            Err(VerificationError::LogFloor)
        );
    }

    #[test]
    fn every_way_of_paging_the_log_verifies() {
        for n in 0..=CHANGES.len() {
            let log = Log::new(&CHANGES[..n]);
            for limit in 1..=n.max(1) + 1 {
                assert_eq!(
                    log.walk((0, ""), limit),
                    log.changes,
                    "{n} changes, limit {limit}"
                );

                // From after every version, and from every change
                for version in 0..=13 {
                    let expected = log
                        .changes
                        .iter()
                        .filter(|c| c.version > version)
                        .cloned()
                        .collect::<Vec<_>>();
                    assert_eq!(
                        log.walk((version + 1, ""), limit),
                        expected,
                        "after {version}"
                    );
                }
                for c in &log.changes {
                    let label = change_label(c.version, &c.domain);
                    let expected = log
                        .changes
                        .iter()
                        .filter(|x| change_label(x.version, &x.domain) >= label)
                        .cloned()
                        .collect::<Vec<_>>();
                    assert_eq!(log.walk((c.version, &c.domain), limit), expected);
                }
            }
        }
    }

    /// Verifies a page of the log with altered contents
    fn verify_altered_changes(
        log: &Log,
        start: (u64, &str),
        limit: usize,
        alter: impl FnOnce(&mut Vec<RegistrationChange>, &mut Option<(u64, String)>),
    ) -> Result<CertifiedStateInfo, VerificationError> {
        let (mut items, mut next, witness) = log.page(start, limit);
        alter(&mut items, &mut next);
        verify_changes(
            &log.tree.certified_data(LAST_CHANGE),
            &witness,
            start,
            &items,
            next.as_ref().map(|(v, d)| (*v, d.as_str())),
            LAST_CHANGE,
        )
    }

    #[test]
    fn altered_pages_of_the_log_are_rejected() {
        let log = Log::new(CHANGES);
        let start = (5, "");

        // Unchanged pages pass
        assert!(verify_altered_changes(&log, start, 3, |_, _| {}).is_ok());

        // Dropping, adding or reordering changes
        assert!(
            verify_altered_changes(&log, start, 3, |i, _| {
                i.remove(1);
            })
            .is_err()
        );
        assert!(
            verify_altered_changes(&log, start, 3, |i, _| i.push(change(8, "q.com", true)))
                .is_err()
        );
        assert!(verify_altered_changes(&log, start, 3, |i, _| i.swap(0, 1)).is_err());

        // A registration passed off as removed, or a removal as a registration
        assert!(verify_altered_changes(&log, start, 3, |i, _| i[0].registration = None).is_err());
        assert!(
            verify_altered_changes(&log, (12, ""), 3, |i, _| {
                i[0] = change(12, "c.net", true);
            })
            .is_err()
        );

        // Another registration, version or domain
        assert!(
            verify_altered_changes(&log, start, 3, |i, _| {
                if let Some(r) = &mut i[0].registration {
                    r.enc_cert.push(0);
                }
            })
            .is_err()
        );
        assert!(verify_altered_changes(&log, start, 3, |i, _| i[0].version += 1).is_err());
        assert!(verify_altered_changes(&log, start, 3, |i, _| i[0].domain.push('x')).is_err());

        // Skipping changes with the next key, or claiming the log ends early
        assert!(
            verify_altered_changes(&log, start, 1, |_, n| *n = Some((12, "c.net".into()))).is_err()
        );
        assert!(verify_altered_changes(&log, start, 1, |_, n| *n = None).is_err());
        assert!(
            verify_altered_changes(&log, start, 3, |i, n| {
                i.truncate(1);
                *n = None;
            })
            .is_err()
        );

        // A page that starts later than asked for
        let (items, next, witness) = log.page((7, ""), 2);
        assert!(
            verify_changes(
                &log.tree.certified_data(LAST_CHANGE),
                &witness,
                (5, ""),
                &items,
                next.as_ref().map(|(v, d)| (*v, d.as_str())),
                LAST_CHANGE,
            )
            .is_err()
        );

        // Another last change time
        let (items, next, witness) = log.page(start, 3);
        assert_eq!(
            verify_changes(
                &log.tree.certified_data(LAST_CHANGE),
                &witness,
                start,
                &items,
                next.as_ref().map(|(v, d)| (*v, d.as_str())),
                LAST_CHANGE + 1,
            ),
            Err(VerificationError::LastChangeMismatch {
                certified: LAST_CHANGE,
                replied: LAST_CHANGE + 1
            })
        );
    }

    #[test]
    fn errors_name_changes_by_version_and_domain() {
        let log = Log::new(CHANGES);
        let start = (5, "");
        let err = verify_altered_changes(&log, start, 3, |i, _| {
            i.remove(0);
        })
        .unwrap_err();
        assert_eq!(
            err,
            VerificationError::Listing(
                "7/xn--bcher-kva.example is listed instead of 5/a.com.evil".into()
            )
        );
    }

    #[test]
    fn a_witness_of_the_registrations_proves_no_changes() {
        // The witness of a page of registrations prunes the log: it can't pass for a page of it
        let log = Log::new(CHANGES);
        let witness = log.tree.page_witness(None, Some("zz"), None, LAST_CHANGE);
        assert!(
            verify_changes(
                &log.tree.certified_data(LAST_CHANGE),
                &witness,
                (0, ""),
                &[],
                None,
                LAST_CHANGE
            )
            .is_err()
        );
    }
}

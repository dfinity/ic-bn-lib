//! Certification of the registrations that `list_certificates_page` lists.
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
//!     labeled("domains", <tree of domain => leaf hash>),
//!     labeled("last_change", leaf(<u64, big-endian>)),
//! )
//! ```
//!
//! Verification looks the top-level labels up by path and allows other ones, so that more
//! certified data (e.g. a log of changes) can be added next to them without breaking clients.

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

use crate::RegisteredDomain;

/// Label of the tree of listed registrations in the certified state
pub const LABEL_DOMAINS: &[u8] = b"domains";
/// Label of the `last_change` timestamp in the certified state
pub const LABEL_LAST_CHANGE: &[u8] = b"last_change";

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

/// Hash of a listed registration: the value stored in the certified tree under its domain.
///
/// Every field is prefixed with its length, so that no two different records hash the same.
pub fn leaf_hash(
    domain: &str,
    canister_id: &Principal,
    enc_cert: &[u8],
    enc_priv_key: &[u8],
) -> Hash {
    let mut hash = Sha256::new();
    for part in [
        LEAF_SEPARATOR,
        domain.as_bytes(),
        canister_id.as_slice(),
        enc_cert,
        enc_priv_key,
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// [`leaf_hash`] of a registration as `list_certificates_page` returns it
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

/// The certified tree of listed registrations, kept by the canister
#[derive(Default)]
pub struct CertifiedListing {
    tree: RbTree<String, Hash>,
}

impl CertifiedListing {
    pub const fn new() -> Self {
        Self {
            tree: RbTree::new(),
        }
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
        fork_hash(
            &labeled_hash(LABEL_DOMAINS, &self.root()),
            &labeled_hash(
                LABEL_LAST_CHANGE,
                &tree_leaf_hash(&last_change.to_be_bytes()),
            ),
        )
    }

    /// Witness of `last_change` and of the root of the registrations
    pub fn state_witness(&self, last_change: u64) -> HashTree {
        state_tree(pruned(self.root()), last_change)
    }

    /// Witness of a page of registrations, as `list_certificates_page` returns it: the page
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

        state_tree(
            self.tree.value_range(first.as_bytes(), last.as_bytes()),
            last_change,
        )
    }
}

fn state_tree(domains: HashTree, last_change: u64) -> HashTree {
    fork(
        label(LABEL_DOMAINS, domains),
        label(LABEL_LAST_CHANGE, leaf(last_change.to_be_bytes().to_vec())),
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
                        lossy(l)
                    )));
                };

                if key != l {
                    return Err(VerificationError::Listing(format!(
                        "{} is listed instead of {}",
                        lossy(key),
                        lossy(l)
                    )));
                }

                match value {
                    HashTreeNode::Leaf(v) if v.as_slice() == hash.as_slice() => {}
                    _ => {
                        return Err(VerificationError::Listing(format!(
                            "{} doesn't match its certified hash",
                            lossy(l)
                        )));
                    }
                }
            }
        }
    }

    if let Some((key, _)) = expected.next() {
        return Err(VerificationError::Listing(format!(
            "{} is not certified",
            lossy(key)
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
}

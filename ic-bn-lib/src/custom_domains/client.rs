//! # Canister Client
//!
//! This module provides a client for interacting with the custom domains canister.
//! It handles all communication, serialization, encryption, and error handling.

use std::{
    str::FromStr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, anyhow};
use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use candid::{CandidType, Deserialize, Encode, Principal, de::DecoderConfig};
use derive_new::new;
use fqdn::FQDN;
use ic_custom_domains_canister_api::{
    CertificatesPage, CertifiedCertificatesPage, CertifiedListingError, CertifiedListingState,
    DomainStatus as DomainStatusApi, FetchTaskError, GetDomainStatusError, GetLastChangeTimeError,
    HasNextTaskError, InputTask as InputTaskApi, ListCertificatesPageError,
    ListCertificatesPageInput, MAX_PAGE_LIMIT, RearmTimersError,
    RegisteredDomain as RegisteredDomainApi, ScheduledTask as ScheduledTaskApi, SubmitTaskError,
    TaskResult as TaskResultApi, TryAddTaskError,
    certification::{
        BUILDING_CERTIFIED_DATA, CERTIFIED_READS_METADATA, decode_certificate, decode_tree,
        verify_page, verify_state,
    },
};
use tokio::{
    select,
    time::{interval, sleep},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, instrument, warn};

use crate::{
    DurationDisplay,
    custom_domains::{
        CustomDomain, ProvidesCustomDomains,
        base::{
            traits::{
                cipher::CiphersCertificates,
                repository::{Repository, RepositoryError},
                time::UtcTimestamp,
            },
            types::{
                domain::{DomainStatus, RegisteredDomain},
                task::{InputTask, ScheduledTask, TaskOutcome, TaskOutput, TaskResult},
            },
        },
        flags::DomainFlags,
    },
    ic_agent::{Agent, AgentError, Certificate, hash_tree::Label, lookup_value},
    tasks::Run,
    tls::{Pem, ProvidesCertificates},
};

/// Attempts to fetch a certified reply that verifies. A failed one may come from a faulty or
/// malicious replica, and the next query likely goes to another one.
const CERTIFIED_QUERY_ATTEMPTS: usize = 3;

/// Attempts to download all registrations from one certified state, which a change during the
/// download (between its pages) defeats. The last one takes pages of different states rather
/// than fail, see `CertifiedDownload::root`.
const CERTIFIED_DOWNLOAD_ATTEMPTS: usize = 3;

/// How long a certified proof that the canister serves no certified queries allows plain ones,
/// from the time of its certificate. A replica may replay a proof from before the canister was
/// upgraded to serve them (as long as the agent takes its certificate), so plain queries are
/// only used while the proof is this recent, which bounds how long they follow an upgrade.
const PLAIN_QUERIES_PROOF_VALIDITY: Duration = Duration::from_secs(60);

/// How often the periodic refresh downloads the registrations with certified queries although
/// their certified state didn't change. Every change of the registrations changes their
/// certified root hash, which every poll and refresh compares with the cached one, so this is
/// only a safety net.
const CERTIFIED_RESYNC_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Time for which the certified registrations may answer `NotReady` before the client asks the
/// canister to set its timers again (see `certified_not_ready`), and at most how often it does:
/// a build of the listing, which the timers do after an upgrade, ends well before
const NOT_READY_REARM_AFTER: Duration = Duration::from_secs(5 * 60);

/// Default minimum time between the full downloads that changes of the registrations trigger,
/// see `change_download_due` (and `--custom-domains-canister-min-download-interval`)
const MIN_DOWNLOAD_INTERVAL: Duration = Duration::from_secs(30);

/// How the registrations are read from the canister
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ReadMode {
    /// Not found out yet, or not anymore: the last check of the canister's metadata failed, or
    /// a refresh with certified queries did (see `check_read_mode`). Nothing is read then until
    /// a check of the metadata succeeds, and the caches are kept.
    Unknown = 0,
    /// Certified queries, verified against the canister's certified data
    Certified = 1,
    /// Plain queries, for a canister that serves no certified ones (as its certified metadata
    /// proves): a single replica answers them, and could forge them
    PlainQueries = 2,
}

impl From<u8> for ReadMode {
    fn from(v: u8) -> Self {
        match v {
            1 => Self::Certified,
            2 => Self::PlainQueries,
            _ => Self::Unknown,
        }
    }
}

/// Upper bound on the number of pages fetched by `all_registrations()`: a page per stored
/// registration (see `MAX_REGISTRATIONS`) and a last one. Each page reads at least one of them,
/// but may hold few: pages are cut by size (the canister's `MAX_PAGE_BYTES`) and by the entries
/// that a call may read, not only by count.
#[cfg(not(test))]
const MAX_PAGES: usize = MAX_REGISTRATIONS + 1;
#[cfg(test)]
const MAX_PAGES: usize = 5;

/// Upper bound on the number of registrations `all_registrations()` accepts, the canister's
/// `MAX_STORED_DOMAINS`. Plain queries are answered by a single replica, which could otherwise
/// make the client accumulate any amount of data.
#[cfg(not(test))]
const MAX_REGISTRATIONS: usize = 1_000_000;
#[cfg(test)]
const MAX_REGISTRATIONS: usize = 1_000;

/// Upper bound on the registrations of a certified download whose pages came from different
/// states (see `all_registrations_certified`): together, they can hold more than any single
/// state, by the changes made during the download (e.g. a registration removed from a page
/// already downloaded, and another added to a page to come). Each page is still verified, so
/// only genuine changes add up to it.
const MAX_MIXED_STATE_REGISTRATIONS: usize = 2 * MAX_REGISTRATIONS;

/// Associated data names binding an encrypted blob to its role in a record
const FIELD_CERT: &str = "cert";
const FIELD_PRIV_KEY: &str = "priv_key";

/// Associated data that binds an encrypted blob to the field & the domain it belongs to
fn aad(field: &str, domain: &str) -> Vec<u8> {
    format!(
        "{field}\0{}",
        domain.trim_end_matches('.').to_ascii_lowercase()
    )
    .into_bytes()
}

/// Checks that a page of the plain (uncertified) listing moves forward through the canister's
/// ordered keys, as its `list_certificates_page` does: the items are in key order, at or after
/// `start_key` (inclusive) and before `next_key`, which is after `start_key`. So a forged reply
/// can't make the listing repeat entries or go back, and it ends after one pass over the keys.
/// The data certificate of an answer that the certified registrations aren't ready yet
fn not_ready_certificate(err: &anyhow::Error) -> Option<&[u8]> {
    let RepositoryError::InternalError(err) = err.downcast_ref::<RepositoryError>()? else {
        return None;
    };
    match err.downcast_ref::<CertifiedListingError>()? {
        CertifiedListingError::NotReady(certificate) => Some(certificate),
        _ => None,
    }
}

fn check_page_order(
    start_key: Option<&str>,
    items: &[RegisteredDomainApi],
    next_key: Option<&str>,
) -> Result<(), anyhow::Error> {
    if let (Some(start), Some(next)) = (start_key, next_key)
        && next <= start
    {
        return Err(anyhow!(
            "Page from {start:?} continues from {next:?}, which is not after it"
        ));
    }

    let mut previous: Option<&str> = None;
    for domain in items.iter().map(|x| x.domain.as_str()) {
        let in_order =
            previous.map_or_else(|| start_key.is_none_or(|s| s <= domain), |p| p < domain);

        if !in_order || next_key.is_some_and(|n| domain >= n) {
            return Err(anyhow!(
                "Page from {start_key:?} to {next_key:?} lists {domain:?} out of order"
            ));
        }

        previous = Some(domain);
    }

    Ok(())
}

/// The current time, in nanoseconds since the epoch
fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Registrations downloaded with certified queries
struct CertifiedDownload {
    registrations: Vec<RegisteredDomain>,
    /// `last_change` of the newest certified state that a page came from
    last_change: u64,
    /// Root hash of the certified registrations, if all pages came from the same state: then
    /// the registrations are exactly those at `last_change`. Otherwise each page holds those
    /// of its own state, at or after the previous page's.
    root: Option<[u8; 32]>,
}

/// The time of a certificate, in nanoseconds since the epoch
fn certificate_time(certificate: &Certificate) -> Result<u64, anyhow::Error> {
    let time =
        lookup_value(certificate, [b"time".as_slice()]).context("no time in the certificate")?;
    decode_leb128(time).ok_or_else(|| anyhow!("malformed time in the certificate"))
}

/// Decodes an unsigned LEB128 value that takes up all of `bytes`
fn decode_leb128(bytes: &[u8]) -> Option<u64> {
    let mut value = 0u64;

    for (i, byte) in bytes.iter().enumerate() {
        let part = u64::from(byte & 0x7f);
        let shift = u32::try_from(7 * i).ok().filter(|&s| s < 64)?;
        if shift > 0 && part >> (64 - shift) != 0 {
            return None;
        }

        value |= part << shift;
        if byte & 0x80 == 0 {
            return (i + 1 == bytes.len()).then_some(value);
        }
    }

    None
}

#[derive(new)]
pub struct CanisterClient {
    agent: Agent,
    canister_id: Principal,
    certificate_cipher: Arc<dyn CiphersCertificates>,
    poll_interval: Duration,
    refresh_interval: Duration,
    priority: u8,
    custom_domain_flags: Option<DomainFlags>,
    /// Minimum time from a full download of the registrations that filled the caches until a
    /// change of them triggers the next one, see `change_download_due`
    #[new(value = "MIN_DOWNLOAD_INTERVAL")]
    min_download_interval: Duration,
    #[new(default)]
    last_change_time: AtomicU64,
    /// Root hash of the certified registrations that the caches hold, if they were read with
    /// certified queries
    #[new(default)]
    certified_root: ArcSwapOption<[u8; 32]>,
    /// See `ReadMode`
    #[new(default)]
    read_mode: AtomicU8,
    /// Number of changes of `read_mode`. A plain download is taken only if there was none since
    /// it started: a mode that changed and then changed back (e.g. to certified queries and back
    /// to plain ones) may have let a replica forge its pages meanwhile, when a better source
    /// existed, though the mode is the same again at the end.
    #[new(default)]
    read_mode_changes: AtomicU64,
    /// Number of successful checks of the canister's metadata (see `check_read_mode`),
    /// including those that kept the mode: a check that fails leaves the mode to a newer one
    #[new(default)]
    metadata_decisions: AtomicU64,
    /// Serializes the transitions of the read mode, so that concurrent callers apply them in
    /// order: a metadata check's replay checks, the timestamps they update and the mode it
    /// selects; a data certificate's replay check and record; the final check and publication
    /// of a plain download. Never held across an `.await`.
    #[new(default)]
    transitions: Mutex<()>,
    /// Time (ns since the epoch) of the newest verified certificate that showed the canister
    /// serving certified queries: an older certified absence of its metadata is a replay
    #[new(default)]
    certified_reads_seen_at: AtomicU64,
    /// Time (ns since the epoch) of the newest accepted proof that the canister serves no
    /// certified queries: an older certificate that shows it serving them is a replay
    #[new(default)]
    certified_reads_absent_at: AtomicU64,
    /// Time (ns since the epoch) of the first proof this client got that the canister serves
    /// certified queries, and of the first one after a proof that it served none (e.g. it was
    /// upgraded again after a downgrade). Data certificates must be at least as new: while a
    /// canister serves none, it keeps its certified data (certified data outlives upgrades), so
    /// replicas could certify that old data at times newer than any absence this client saw,
    /// or before it started.
    ///
    /// Later proofs don't raise it. So a running client that missed a whole downgrade and
    /// re-upgrade (it saw no absence in between) can still take a replayed certificate of the
    /// data kept during the downgrade: that is, for at most the agent's `ingress_expiry`
    /// (3 min) after the re-upgrade, the bound of any replay of an older state. It is never
    /// taken once a newer state was verified (`certified_floor`). Raising it with every proof
    /// (one per full refresh) would make the data certificates of replicas that lag behind
    /// the proof fail as replays, and so refreshes fail routinely.
    #[new(default)]
    certified_reads_enabled_at: AtomicU64,
    /// Time (ns since the epoch) until which plain queries may be used, see
    /// `PLAIN_QUERIES_PROOF_VALIDITY`
    #[new(default)]
    plain_queries_until: AtomicU64,
    /// Highest `last_change` of a verified certified state (of the probe or of a page), cached
    /// or not: a replica may replay an older one (while the agent takes its certificate), which
    /// is never accepted
    #[new(default)]
    certified_floor: AtomicU64,
    /// See `CERTIFIED_RESYNC_INTERVAL`
    #[new(value = "CERTIFIED_RESYNC_INTERVAL")]
    certified_resync_interval: Duration,
    /// When the registrations were last downloaded with certified queries
    #[new(default)]
    last_certified_download: ArcSwapOption<Instant>,
    /// Since when the certified registrations answer `NotReady`, see `certified_not_ready`
    #[new(default)]
    certified_not_ready_since: ArcSwapOption<Instant>,
    /// When the client last asked the canister to set its timers again
    #[new(default)]
    timers_rearmed_at: ArcSwapOption<Instant>,
    #[new(value = "NOT_READY_REARM_AFTER")]
    not_ready_rearm_after: Duration,
    /// When a full download last filled the caches, see `change_download_due`
    #[new(default)]
    last_download: ArcSwapOption<Instant>,
    /// Whether the caches hold registrations read with plain queries, which a single replica
    /// could have forged (unlike those of a certified download, also one of several states, see
    /// `CertifiedDownload::root`): a download with certified queries replaces them right away
    /// (see `certified_download_due`)
    #[new(default)]
    caches_from_plain_queries: AtomicBool,
    /// Whether a poll found a certified state that differs from the cached one and held back
    /// its download (see `change_download_due`), with no download since. The first poll that may
    /// download then does so, whatever state it finds: from the newest verified one on (see
    /// `certified_floor`), as replicas may lag behind or replay older states for a while. Also
    /// the cached state, as a loaded snapshot or a reinstall can set `last_change` back (see
    /// `CertifiedListingState::last_change`), so that two states have the same one.
    #[new(default)]
    certified_download_held_back: AtomicBool,
    /// Whether a poll with plain queries found a timestamp of the last change that differs from
    /// the cached one and held back its download (see `change_download_due`), with no plain
    /// download since. The first poll that may download then does so, also if it gets the
    /// cached timestamp again (e.g. from a replica that lags behind). That download is cached
    /// with the timestamp this poll got: a poll that finds the newer one again downloads once
    /// more, rather than the change being missed if the pages came from the older state.
    #[new(default)]
    plain_download_held_back: AtomicBool,
    /// The current time for `last_download`: `Instant::now`, but for tests
    #[new(value = "Arc::new(Instant::now)")]
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    #[new(default)]
    certificates: ArcSwap<Vec<Pem>>,
    #[new(default)]
    custom_domains: ArcSwap<Vec<CustomDomain>>,
}

impl std::fmt::Debug for CanisterClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CanisterClient({})", self.canister_id)
    }
}

impl CanisterClient {
    /// Sets the minimum time between the full downloads that changes of the registrations
    /// trigger, `MIN_DOWNLOAD_INTERVAL` by default (see `change_download_due`)
    pub const fn with_min_download_interval(mut self, interval: Duration) -> Self {
        self.min_download_interval = interval;
        self
    }

    /// Fetches and caches the registrations if they changed. With `force` (the periodic
    /// refresh), it also downloads them if they didn't, which for certified queries only
    /// happens once per `CERTIFIED_RESYNC_INTERVAL`.
    ///
    /// They are read with certified queries, whose replies the client verifies against the
    /// canister's certified data, so that a single replica can't alter them. Update calls would
    /// achieve the same, but the canister pays for each of them, which every gateway polling
    /// it every few seconds and downloading the registry on every change would make costly.
    ///
    /// A canister that serves no certified queries (as its certified metadata proves, see
    /// `check_read_mode`) is read with plain queries instead. Their replies can't be trusted
    /// to tell every change, so `force` downloads the registrations in any case then.
    ///
    /// A change downloads them only once `min_download_interval` passed since the last download,
    /// see `change_download_due`.
    pub(crate) async fn refresh(&self, force: bool) -> Result<(), anyhow::Error> {
        // The metadata is checked again on every full refresh: the canister may have been
        // upgraded to serve certified queries, or downgraded to a version that doesn't, whose
        // certified data (kept across upgrades) still certifies the registrations of before
        let (mode, changes) = self.read_mode_and_changes();
        let (mode, changes) = match mode {
            ReadMode::Certified if !force => (ReadMode::Certified, changes),
            // Plain queries only while the proof that allowed them is recent
            ReadMode::PlainQueries if !force && !self.plain_queries_expired() => {
                (ReadMode::PlainQueries, changes)
            }
            _ => self.check_read_mode_counted().await?,
        };

        match mode {
            ReadMode::Certified => {
                // The certified root hash tells every change of the registrations, so a full
                // download that finds no change is only forced rarely
                let force = force && self.certified_resync_due();
                let result = self.refresh_certified(force).await;
                if result.is_err() {
                    // E.g. a canister downgraded to a version without certified queries: check
                    // its metadata again (only its certified absence allows plain queries).
                    // Unless another caller changed the mode meanwhile, on a newer answer (e.g.
                    // such an absence), as one transition.
                    let transition = self.transition();
                    if self.read_mode_changes() == changes {
                        self.set_read_mode(&transition, ReadMode::Unknown);
                    }
                }
                result
            }
            _ if force => self.update_cache(None).await,
            _ => self.update_cache_conditional().await,
        }
    }

    /// Whether the registrations should be downloaded with certified queries although their
    /// certified state didn't change, see `CERTIFIED_RESYNC_INTERVAL`
    fn certified_resync_due(&self) -> bool {
        self.last_certified_download
            .load()
            .as_deref()
            .is_none_or(|t| t.elapsed() >= self.certified_resync_interval)
    }

    /// Whether a change of the registrations, which a poll just found (with all the checks of
    /// the read mode and of replays that it takes), may be downloaded now. A full download reads
    /// and decrypts all registrations, and changes may come every few seconds (the canister
    /// bounds them per domain only), so one is downloaded only once `min_download_interval`
    /// passed since the caches were last filled. A change found sooner isn't lost: the caches
    /// keep the older state, which every poll compares with the canister's again, so the first
    /// poll after that time downloads it, also if it gets an older or the cached state (see
    /// `certified_download_held_back`) or the cached timestamp again (see
    /// `plain_download_held_back`). Forced downloads (see `refresh`) aren't held back, nor are
    /// the first certified ones of plain registrations (see `certified_download_due`).
    fn change_download_due(&self) -> bool {
        let Some(last) = self.last_download.load_full() else {
            return true;
        };

        let elapsed = (self.clock)().saturating_duration_since(*last);
        if elapsed >= self.min_download_interval {
            return true;
        }

        debug!(
            "{self:?}: the registrations changed, downloading them once {} passed since the \
             last download ({} ago)",
            self.min_download_interval.display(),
            elapsed.display()
        );
        false
    }

    /// Records that a full download just filled the caches, see `change_download_due`
    fn record_download(&self) {
        self.last_download.store(Some(Arc::new((self.clock)())));
    }

    /// Whether a download with certified queries may run now, which a change that a poll found
    /// calls for, or `force`: changes are paced (see `change_download_due`), but registrations
    /// read with plain queries, which a replica could have forged, are replaced right away
    fn certified_download_due(&self, force: bool) -> bool {
        force || self.caches_from_plain_queries.load(Ordering::SeqCst) || self.change_download_due()
    }

    /// For a download that started with plain queries: checks that they are still allowed,
    /// renewing the proof that allowed them if it isn't recent anymore (see
    /// `PLAIN_QUERIES_PROOF_VALIDITY`), with a fresh one that must still allow them. Otherwise
    /// (e.g. another caller found that the canister serves certified queries now) the download
    /// must be discarded, as a replica could have forged its pages since the canister was
    /// upgraded to serve certified queries.
    async fn ensure_plain_queries(&self) -> Result<(), anyhow::Error> {
        let mode = self.read_mode();
        if mode != ReadMode::PlainQueries {
            return Err(anyhow!(
                "plain queries aren't used anymore ({mode:?}), discarding the download"
            ));
        }

        if !self.plain_queries_expired() {
            return Ok(());
        }

        let context = "the proof that allowed plain queries expired during the download";
        match self.check_read_mode().await.context(context)? {
            ReadMode::PlainQueries => Ok(()),
            mode => Err(
                anyhow!("the canister serves certified queries now ({mode:?})").context(context),
            ),
        }
    }

    /// Whether plain queries are used, but the proof that allowed them isn't recent anymore
    /// (see `PLAIN_QUERIES_PROOF_VALIDITY`): their replies can't be used then
    fn plain_queries_expired(&self) -> bool {
        self.read_mode() == ReadMode::PlainQueries
            && now_ns() >= self.plain_queries_until.load(Ordering::SeqCst)
    }

    /// Checks that plain queries are still allowed, for the replies of a download that started
    /// with `read_mode_changes` at `since` to be taken (cached or returned): they must have been
    /// allowed all along. The caller holds `transitions`, so that a concurrent change of the read
    /// mode comes entirely before the check or after it.
    fn check_plain_queries_still_allowed(&self, since: u64) -> Result<(), anyhow::Error> {
        if self.read_mode() != ReadMode::PlainQueries || self.plain_queries_expired() {
            return Err(anyhow!(
                "plain queries aren't allowed anymore, discarding the download"
            ));
        }
        if self.read_mode_changes() != since {
            return Err(anyhow!(
                "the read mode changed during the download, discarding it"
            ));
        }
        Ok(())
    }

    pub(crate) fn read_mode(&self) -> ReadMode {
        self.read_mode.load(Ordering::SeqCst).into()
    }

    /// See `read_mode_changes`. Read outside of a transition (see `transitions`), it may
    /// already count a change whose mode isn't set yet: a plain download, which takes it before
    /// its first query, then only rejects more (any change that didn't end in plain queries
    /// shows in the mode its checks find). A caller that pairs it with the mode to allow
    /// something takes both with `read_mode_and_changes`.
    fn read_mode_changes(&self) -> u64 {
        self.read_mode_changes.load(Ordering::SeqCst)
    }

    /// The read mode and the `read_mode_changes` that go with it, read as one transition (see
    /// `transitions`)
    fn read_mode_and_changes(&self) -> (ReadMode, u64) {
        let _transition = self.transition();
        (self.read_mode(), self.read_mode_changes())
    }

    /// Changes the read mode, only as part of a transition (see `transitions`)
    fn set_read_mode(&self, _transition: &MutexGuard<'_, ()>, mode: ReadMode) {
        if self.read_mode() != mode {
            self.read_mode_changes.fetch_add(1, Ordering::SeqCst);
        }
        self.read_mode.store(mode as u8, Ordering::SeqCst);
    }

    /// Finds out whether the canister serves certified queries from its public metadata, which
    /// a `read_state` request returns certified by the subnet, so a single replica can't fake
    /// it. Only a certified proof that the metadata is absent makes the client fall back to
    /// plain queries. On any other error, the mode becomes `ReadMode::Unknown` until a check
    /// succeeds: plain queries need a fresh certified absence, and a canister that served
    /// certified queries may have been downgraded since, with certified data that still
    /// certifies its registrations of before. The caches are kept meanwhile.
    async fn check_read_mode(&self) -> Result<ReadMode, anyhow::Error> {
        Ok(self.check_read_mode_counted().await?.0)
    }

    /// Like `check_read_mode`, with `read_mode_changes` once it set the mode
    async fn check_read_mode_counted(&self) -> Result<(ReadMode, u64), anyhow::Error> {
        let decisions = self.metadata_decisions.load(Ordering::SeqCst);
        let certificate = self.read_metadata().await;

        // The replay checks, the timestamps they update and the mode they select are one
        // transition: concurrent checks can't apply out of order
        let transition = self.transition();
        let result = certificate.and_then(|c| self.metadata_serves_certified_queries(&c));
        let current = self.read_mode();

        let mode = match result {
            Ok(true) => {
                if current != ReadMode::Certified {
                    info!("{self:?}: the canister serves certified queries, using them");
                }
                ReadMode::Certified
            }

            Ok(false) => {
                if current != ReadMode::PlainQueries {
                    warn!(
                        "{self:?}: the canister serves no certified queries, using plain ones, \
                         which a single replica could forge"
                    );
                }
                ReadMode::PlainQueries
            }

            // Plain queries are only used while a fresh certified answer allows them: a
            // replica may have replayed an older one, until its certificate expired. So they
            // aren't used without one either, and the caches are kept until there is one.
            //
            // Unless a newer check succeeded meanwhile: its answer stands (e.g. this one came
            // late, as a replay of an answer older than that)
            Err(err) => {
                let newer = self.metadata_decisions.load(Ordering::SeqCst) != decisions;
                if current != ReadMode::Unknown && !newer {
                    warn!("{self:?}: unable to check the metadata of the canister: {err:#}");
                    self.set_read_mode(&transition, ReadMode::Unknown);
                }

                return Err(
                    err.context("unable to find out whether the canister serves certified queries")
                );
            }
        };

        self.metadata_decisions.fetch_add(1, Ordering::SeqCst);
        self.set_read_mode(&transition, mode);
        Ok((mode, self.read_mode_changes()))
    }

    fn transition(&self) -> MutexGuard<'_, ()> {
        self.transitions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Paths of the canister's certified-reads metadata and of its module hash in the state tree
    const fn metadata_paths(&self) -> ([&[u8]; 4], [&[u8]; 3]) {
        (
            [
                b"canister".as_slice(),
                self.canister_id.as_slice(),
                b"metadata".as_slice(),
                CERTIFIED_READS_METADATA.as_bytes(),
            ],
            [
                b"canister".as_slice(),
                self.canister_id.as_slice(),
                b"module_hash".as_slice(),
            ],
        )
    }

    /// The certificate of the canister's certified-reads metadata (and its module hash), from a
    /// `read_state` request, which the subnet certifies
    async fn read_metadata(&self) -> Result<Certificate, anyhow::Error> {
        let (path, module_hash_path) = self.metadata_paths();
        let labels = |path: &[&[u8]]| path.iter().map(|x| Label::from_bytes(x)).collect();

        self.agent
            .read_state_raw(
                vec![labels(&path), labels(&module_hash_path)],
                self.canister_id,
            )
            .await
            .context("unable to read the canister's metadata")
    }

    /// Whether the canister's certified metadata says that it serves certified queries.
    ///
    /// Only the certificate's own proof counts: errors of its verification never do, although
    /// some are "absent path" errors too (e.g. a delegation naming a subnet that its genuine
    /// certificate lacks, which is looked up before the signature is checked). And a proof of
    /// absence must be newer than any certificate that showed certified queries: a replica may
    /// replay one from before the canister was upgraded, while it's within `ingress_expiry`.
    fn metadata_serves_certified_queries(
        &self,
        certificate: &Certificate,
    ) -> Result<bool, anyhow::Error> {
        let (path, module_hash_path) = self.metadata_paths();
        let time = certificate_time(certificate)?;

        // The certificate must be one of the canister's subnet. The agent also accepts one of
        // the root subnet (it has no delegation, so no canister ranges are checked), which
        // proves the absence of the canister, and so of its metadata.
        lookup_value(certificate, module_hash_path)
            .context("the certificate doesn't cover the canister")?;

        match lookup_value(certificate, path) {
            Ok(_) => {
                self.check_newer_than_absence(time)?;

                // The first proof, or the first since an absence (see
                // `certified_reads_enabled_at`). Checked under `transitions`, by `check_read_mode`.
                let absent = self.certified_reads_absent_at.load(Ordering::SeqCst);
                let enabled = self.certified_reads_enabled_at.load(Ordering::SeqCst);
                if enabled == 0 || enabled < absent {
                    self.certified_reads_enabled_at
                        .store(time, Ordering::SeqCst);
                }

                self.certified_reads_seen(time);
                Ok(true)
            }

            Err(AgentError::LookupPathAbsent(_)) => {
                let seen = self.certified_reads_seen_at.load(Ordering::SeqCst);
                if time <= seen {
                    return Err(anyhow!(
                        "the metadata's absence is certified at {time} ns, but certified \
                         queries were already seen at {seen} ns: a replay"
                    ));
                }

                // Not only a newer proof than any of certified queries: also a recent one, as
                // the canister may have been upgraded since an older one (which the agent takes
                // for longer)
                let validity = u64::try_from(PLAIN_QUERIES_PROOF_VALIDITY.as_nanos())?;
                let until = time.saturating_add(validity);
                if now_ns() >= until {
                    return Err(anyhow!(
                        "the metadata's absence is certified at {time} ns, more than \
                         {PLAIN_QUERIES_PROOF_VALIDITY:?} ago"
                    ));
                }

                self.plain_queries_until.store(until, Ordering::SeqCst);
                self.certified_reads_absent_at
                    .fetch_max(time, Ordering::SeqCst);
                Ok(false)
            }

            Err(err) => Err(anyhow!(err).context("unable to look up the canister's metadata")),
        }
    }

    /// Checks that a certificate of `time` that shows the canister serving certified queries
    /// (its metadata, or its certified data) is newer than any accepted proof that it serves
    /// none. A replica may replay one from before the canister was downgraded (while the agent
    /// takes its certificate), and certified data outlives the downgrade.
    fn check_newer_than_absence(&self, time: u64) -> Result<(), anyhow::Error> {
        let absent = self.certified_reads_absent_at.load(Ordering::SeqCst);
        if time <= absent {
            return Err(anyhow!(
                "a certificate of {time} ns shows certified queries, but their absence was \
                 already certified at {absent} ns: a replay"
            ));
        }

        Ok(())
    }

    /// Records that a verified certificate of `time` showed certified queries
    fn certified_reads_seen(&self, time: u64) {
        self.certified_reads_seen_at
            .fetch_max(time, Ordering::SeqCst);
    }

    /// Fetches and caches the registrations with certified queries if their certified state
    /// differs from the cached one, or with `force` in any case
    async fn refresh_certified(&self, force: bool) -> Result<(), anyhow::Error> {
        // A downgrade found by another caller meanwhile invalidates the download (see below)
        let absent = self.certified_reads_absent_at.load(Ordering::SeqCst);
        let (last_change, root) = self.get_certified_state().await?;

        // A replica can replay a certified state up to `ingress_expiry` old (see
        // `verify_certificate`), but never one older than the cached
        let floor = self.certified_floor.load(Ordering::SeqCst);
        let min_last_change = if last_change < floor {
            warn!(
                "{self:?}: ignoring a certified state of {last_change}, \
                 older than one already verified, of {floor}"
            );

            // A newer state that a poll found, but held back the download of, is downloaded
            // once it may be, as if this poll found it, rather than left to a poll that finds
            // it again (see `certified_download_held_back`)
            if !self.certified_download_held_back.load(Ordering::SeqCst)
                || !self.certified_download_due(force)
            {
                return Ok(());
            }
            floor
        } else {
            // Even if the download fails: any later state must be at least as new
            self.certified_floor
                .fetch_max(last_change, Ordering::SeqCst);

            // A state that a poll found, but held back the download of, is downloaded once it may
            // be, also if this poll finds the cached state again: a loaded snapshot or a reinstall
            // can give another state the cached `last_change` (see `certified_download_held_back`)
            let cached_root = self.certified_root.load_full();
            if !force
                && cached_root.as_deref() == Some(&root)
                && last_change == self.last_change_time.load(Ordering::SeqCst)
                && !self.certified_download_held_back.load(Ordering::SeqCst)
            {
                return Ok(());
            }

            // Left for a later poll (the caches keep the older state, see
            // `certified_download_held_back`): as for an unchanged state, after the same checks
            if !self.certified_download_due(force) {
                self.certified_download_held_back
                    .store(true, Ordering::SeqCst);
                return Ok(());
            }
            last_change
        };

        // Not held back anymore: if this download fails, a later one waits for a poll that
        // finds a change, as without pacing
        self.certified_download_held_back
            .store(false, Ordering::SeqCst);

        // No page may come from a state older than the one just verified (or one verified
        // before), which a replica could otherwise replay pages of
        let download = self
            .all_registrations_certified(min_last_change)
            .await
            .context("unable to fetch certified registrations")?;
        let count = download.registrations.len();

        let (certificates, custom_domains) = self.cache_entries(download.registrations);

        // Published only if no other caller found the canister serving no certified queries
        // meanwhile (its old certified data stays, so pages may still verify against it), as
        // one transition (see `transitions`)
        {
            let _transition = self.transition();
            if self.read_mode() != ReadMode::Certified
                || self.certified_reads_absent_at.load(Ordering::SeqCst) != absent
            {
                return Err(anyhow!(
                    "the read mode changed during the download, discarding the download"
                ));
            }

            self.certificates.store(Arc::new(certificates));
            self.custom_domains.store(Arc::new(custom_domains));
            self.last_change_time
                .store(download.last_change, Ordering::SeqCst);
            self.certified_floor
                .fetch_max(download.last_change, Ordering::SeqCst);
            // Registrations of different states aren't those of any: without a root, the first
            // poll that may (see `change_download_due`) downloads them again
            self.certified_root.store(download.root.map(Arc::new));
            self.caches_from_plain_queries
                .store(false, Ordering::SeqCst);
            self.last_certified_download
                .store(Some(Arc::new(Instant::now())));
        }
        self.record_download();

        if download.root.is_some() {
            info!(
                "Cache updated from certified state of {}: {count} certs",
                download.last_change
            );
        } else {
            warn!(
                "{self:?}: cache updated from certified states up to {} (the registrations \
                 changed during the download): {count} certs",
                download.last_change
            );
        }

        Ok(())
    }

    /// Checks a certificate from a query reply (the canister's data certificate) and returns the
    /// canister's certified data from it. `Agent::verify` checks that the subnet that signed it
    /// hosts the canister, and that it's no older than the agent's `ingress_expiry`.
    fn verify_certificate(&self, certificate: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        let certificate = decode_certificate(certificate).context("undecodable certificate")?;
        self.agent
            .verify(&certificate, self.canister_id)
            .context("invalid certificate")?;

        let certified_data = lookup_value(
            &certificate,
            [
                b"canister".as_slice(),
                self.canister_id.as_slice(),
                b"certified_data".as_slice(),
            ],
        )
        .context("no certified data in the certificate")?;

        // Only a certificate of the canister's data counts. Checked and recorded as one
        // transition, as concurrent metadata checks record absences.
        let time = certificate_time(&certificate)?;
        {
            let _transition = self.transition();
            self.check_newer_than_absence(time)?;

            let enabled = self.certified_reads_enabled_at.load(Ordering::SeqCst);
            if time < enabled {
                return Err(anyhow!(
                    "a certificate of {time} ns, older than the proof of {enabled} ns that \
                     the canister serves certified queries: a replay"
                ));
            }

            self.certified_reads_seen(time);
        }

        Ok(certified_data.to_vec())
    }

    /// The certified `last_change` and root hash of the registrations
    async fn get_certified_state(&self) -> Result<(u64, [u8; 32]), anyhow::Error> {
        let mut error = None;
        let mut not_ready = false;

        // A failed query (or an undecodable reply) may come from a single replica too
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            let verified = async {
                let state = self
                    .query::<(), CertifiedListingState, CertifiedListingError>(
                        "get_certified_listing_state",
                        &(),
                    )
                    .await?;

                let certified_data = self.verify_certificate(&state.certificate)?;
                let witness = decode_tree(&state.witness)?;
                let (last_change, root) = verify_state(&certified_data, &witness)?;
                if last_change != state.last_change {
                    return Err(anyhow!(
                        "certified last change time is {last_change}, the reply has {}",
                        state.last_change
                    ));
                }

                Ok((last_change, root))
            }
            .await;

            match verified {
                Ok(v) => {
                    self.certified_not_ready_since.store(None);
                    return Ok(v);
                }
                Err(err) => {
                    warn!("{self:?}: no verified certified state: {err:#}");
                    not_ready |= self.verified_not_ready(&err);
                    error = Some(err);
                }
            }
        }

        if not_ready {
            self.certified_not_ready().await;
        }

        Err(error
            .unwrap_or_else(|| anyhow!("no attempt"))
            .context("no verified certified state"))
    }

    /// Whether `err` is an answer that the certified registrations aren't ready yet, with a valid
    /// and fresh data certificate (see `verify_certificate`) that shows it: the canister's
    /// certified data is `BUILDING_CERTIFIED_DATA` while it builds them. A replica could forge
    /// the answer itself.
    fn verified_not_ready(&self, err: &anyhow::Error) -> bool {
        let Some(certificate) = not_ready_certificate(err) else {
            return false;
        };
        match self.verify_certificate(certificate) {
            Ok(certified_data) if certified_data == BUILDING_CERTIFIED_DATA => true,
            Ok(_) => {
                warn!("{self:?}: a `NotReady` answer certifies no build of the registrations");
                false
            }
            Err(err) => {
                warn!("{self:?}: a `NotReady` answer without a valid certificate: {err:#}");
                false
            }
        }
    }

    /// The certified registrations answer `NotReady` until the canister's timers finish building
    /// the listing. If its timers stopped (e.g. a snapshot was loaded into an uninstalled
    /// canister), only an update call sets them again, and none may come if no worker makes
    /// one. So once they answered it for `not_ready_rearm_after`, with certificates that show
    /// it (see `verified_not_ready`), the client asks the canister to set them again
    /// (`rearm_timers`, which does nothing else), at most that often.
    async fn certified_not_ready(&self) {
        let now = Instant::now();
        let since = self.certified_not_ready_since.load_full().map_or_else(
            || {
                self.certified_not_ready_since.store(Some(Arc::new(now)));
                now
            },
            |since| *since,
        );

        let due = |t: Instant| now.duration_since(t) >= self.not_ready_rearm_after;
        if !due(since)
            || self
                .timers_rearmed_at
                .load()
                .as_deref()
                .is_some_and(|&t| !due(t))
        {
            return;
        }
        self.timers_rearmed_at.store(Some(Arc::new(now)));

        warn!(
            "{self:?}: the certified registrations were not ready for {}, asking the canister to \
             set its timers again",
            now.duration_since(since).display()
        );
        if let Err(err) = self
            .update::<(), (), RearmTimersError>("rearm_timers", &())
            .await
        {
            warn!("{self:?}: unable to ask the canister to set its timers again: {err:#}");
        }
    }

    /// A verified page of registrations from `start_key`, of a certified state at or after
    /// `min_last_change`, and the root hash of its registrations
    async fn get_certified_page(
        &self,
        start_key: Option<String>,
        min_last_change: u64,
    ) -> Result<(CertifiedCertificatesPage, [u8; 32]), anyhow::Error> {
        let input = ListCertificatesPageInput {
            start_key: start_key.clone(),
            limit: Some(MAX_PAGE_LIMIT),
        };
        let mut error = None;

        // A failed query (or an undecodable reply) may come from a single replica too
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            let verified = async {
                let page = self
                    .query::<_, CertifiedCertificatesPage, CertifiedListingError>(
                        "list_certificates_page_certified",
                        &input,
                    )
                    .await?;

                let certified_data = self.verify_certificate(&page.certificate)?;
                let witness = decode_tree(&page.witness)?;
                let root = verify_page(
                    &certified_data,
                    &witness,
                    start_key.as_deref(),
                    &page.items,
                    page.next_key.as_deref(),
                    page.last_change,
                )?;

                // A replica may replay a page of an older state (and another one likely has
                // a fresh one)
                if page.last_change < min_last_change {
                    return Err(anyhow!(
                        "page of a certified state of {}, older than {min_last_change}",
                        page.last_change
                    ));
                }
                self.certified_floor
                    .fetch_max(page.last_change, Ordering::SeqCst);

                Ok::<_, anyhow::Error>((page, root))
            }
            .await;

            match verified {
                Ok(v) => return Ok(v),
                Err(err) => {
                    warn!("{self:?}: no verified page from {start_key:?}: {err:#}");
                    error = Some(err);
                }
            }
        }

        Err(error
            .unwrap_or_else(|| anyhow!("no attempt"))
            .context(format!("no verified page from {start_key:?}")))
    }

    /// All registrations, from verified pages of certified states at or after `min_last_change`.
    /// They all come from the same state, so that the result is exactly the registrations of
    /// that state, unless the registrations kept changing during `CERTIFIED_DOWNLOAD_ATTEMPTS`
    /// downloads (as they may in a big registry), see `CertifiedDownload::root`.
    async fn all_registrations_certified(
        &self,
        min_last_change: u64,
    ) -> Result<CertifiedDownload, anyhow::Error> {
        // No page may come from a state older than any page before it, in any attempt
        let mut min = min_last_change;

        'download: for attempt in 1..=CERTIFIED_DOWNLOAD_ATTEMPTS {
            let last_attempt = attempt == CERTIFIED_DOWNLOAD_ATTEMPTS;
            let mut registrations = vec![];
            let mut start_key = None;
            let mut state = None;
            let mut consistent = true;
            let mut legacy = 0;

            // Each verified page holds exactly the certified registrations from its start key up
            // to its next key, which is after the start key: so the download moves forward
            // through them, with at most a page per registration and a last one.
            for _ in 0..=MAX_MIXED_STATE_REGISTRATIONS {
                let (page, root) = self.get_certified_page(start_key.clone(), min).await?;
                min = min.max(page.last_change);

                // The registrations changed during the download: start it again, or on the last
                // attempt, go on with the pages of the newer state
                let page_state = (page.last_change, root);
                if state.is_some_and(|s| s != page_state) {
                    if !last_attempt {
                        continue 'download;
                    }
                    consistent = false;
                }
                state = Some(page_state);

                let max = if consistent {
                    MAX_REGISTRATIONS
                } else {
                    MAX_MIXED_STATE_REGISTRATIONS
                };
                if registrations.len() + page.items.len() > max {
                    return Err(anyhow!("Too many registrations (more than {max})"));
                }

                for reg in page.items {
                    registrations.push(self.decrypt_registration(reg, &mut legacy)?);
                }

                start_key = page.next_key;
                if start_key.is_none() {
                    if legacy > 0 {
                        warn!(
                            "{legacy} of {} registrations are stored in the legacy encryption format",
                            registrations.len()
                        );
                    }

                    let (last_change, root) = page_state;
                    return Ok(CertifiedDownload {
                        registrations,
                        last_change,
                        root: consistent.then_some(root),
                    });
                }
            }

            return Err(anyhow!(
                "Too many pages of registrations (more than {})",
                MAX_MIXED_STATE_REGISTRATIONS + 1
            ));
        }

        Err(anyhow!("no download attempt"))
    }

    /// Fetch and cache registrations with plain queries if changes happened, for a canister
    /// that serves no certified queries (see `refresh`)
    async fn update_cache_conditional(&self) -> Result<(), anyhow::Error> {
        // Plain queries are used only while a recent proof allows them (see `refresh`), from the
        // time read to its publication
        let since = self.read_mode_changes();
        self.ensure_plain_queries().await?;
        let last_change = self.get_last_change_time().await?;
        let cached_timestamp = self.last_change_time.load(Ordering::SeqCst);

        // A change that a poll found, but held back the download of, is downloaded once it may
        // be, as if this poll found it (see `plain_download_held_back`)
        if last_change == cached_timestamp && !self.plain_download_held_back.load(Ordering::SeqCst)
        {
            return Ok(());
        }

        // Left for a later poll (the cached timestamp stays, see `plain_download_held_back`): as
        // for an unchanged one, after the same checks
        if !self.change_download_due() {
            self.plain_download_held_back.store(true, Ordering::SeqCst);
            return Ok(());
        }

        self.update_cache_since(Some(last_change), since).await
    }

    /// Fetch and cache registrations with plain queries, see `update_cache_conditional()`
    async fn update_cache(&self, last_change: Option<u64>) -> Result<(), anyhow::Error> {
        self.update_cache_since(last_change, self.read_mode_changes())
            .await
    }

    /// Like `update_cache`, for a download that started (e.g. read `last_change`) with
    /// `read_mode_changes` at `since`
    async fn update_cache_since(
        &self,
        last_change: Option<u64>,
        since: u64,
    ) -> Result<(), anyhow::Error> {
        // Plain queries are used only while a recent proof allows them (see `refresh`): from the
        // start of the download to its publication
        self.ensure_plain_queries().await?;

        // Not held back anymore: if this download fails, a later one waits for a poll that
        // finds a change, as without pacing
        self.plain_download_held_back.store(false, Ordering::SeqCst);

        // TODO update canister to send last change together with domains?
        let last_change = if let Some(v) = last_change {
            v
        } else {
            self.get_last_change_time().await?
        };

        let (certificates, custom_domains) = self
            .fetch_data(false)
            .await
            .context("unable to fetch registrations data")?;

        self.ensure_plain_queries().await?;

        // Published only while plain queries are still allowed, and were all along, as one
        // transition (see `transitions`), so that a concurrent mode change can't slip in between
        {
            let _transition = self.transition();
            self.check_plain_queries_still_allowed(since)?;

            self.certificates.store(Arc::new(certificates));
            self.custom_domains.store(Arc::new(custom_domains));
            self.last_change_time.store(last_change, Ordering::SeqCst);
            self.certified_root.store(None);
            self.caches_from_plain_queries.store(true, Ordering::SeqCst);
        }
        self.record_download();

        info!("Cache updated: {} certs", self.certificates.load().len());
        Ok(())
    }

    /// Fetch & convert registrations
    async fn fetch_data(
        &self,
        use_update: bool,
    ) -> Result<(Vec<Pem>, Vec<CustomDomain>), anyhow::Error> {
        let domains = self.all_registrations(use_update).await?;
        Ok(self.cache_entries(domains))
    }

    /// The entries of the certificate & custom domain caches for the registrations
    fn cache_entries(&self, domains: Vec<RegisteredDomain>) -> (Vec<Pem>, Vec<CustomDomain>) {
        let mut certificates = Vec::with_capacity(domains.len());
        let mut custom_domains = Vec::with_capacity(domains.len());

        for d in domains {
            certificates.push(Pem([d.cert, d.priv_key].concat()));
            custom_domains.push(CustomDomain {
                name: d.domain,
                canister_id: d.canister_id,
                timestamp: 0,
                priority: self.priority,
                flags: self.custom_domain_flags,
            });
        }

        (certificates, custom_domains)
    }

    /// Decrypts and converts a registration from the canister, counting those still stored in
    /// the legacy encryption format into `legacy`
    fn decrypt_registration(
        &self,
        mut reg: RegisteredDomainApi,
        legacy: &mut usize,
    ) -> Result<RegisteredDomain, RepositoryError> {
        if self.certificate_cipher.is_legacy(&reg.enc_cert)
            || self.certificate_cipher.is_legacy(&reg.enc_priv_key)
        {
            *legacy += 1;
        }

        reg.enc_cert = self.decrypt_field(FIELD_CERT, &reg.domain, &reg.enc_cert)?;
        reg.enc_priv_key = self.decrypt_field(FIELD_PRIV_KEY, &reg.domain, &reg.enc_priv_key)?;

        RegisteredDomain::try_from(reg).map_err(|err| {
            RepositoryError::InternalError(anyhow!("Failed to convert RegisteredDomain: {err}"))
        })
    }

    /// Encrypts sensitive data before sending it to canister
    fn encrypt_field(
        &self,
        field: &str,
        domain: &str,
        data: &[u8],
    ) -> Result<Vec<u8>, RepositoryError> {
        self.certificate_cipher
            .encrypt(data, &aad(field, domain))
            .map_err(|err| {
                RepositoryError::InternalError(anyhow!("Failed to encrypt {field}: {err}"))
            })
    }

    /// Decrypts sensitive data received from canister
    fn decrypt_field(
        &self,
        field: &str,
        domain: &str,
        data: &[u8],
    ) -> Result<Vec<u8>, RepositoryError> {
        self.certificate_cipher
            .decrypt(data, &aad(field, domain))
            .map_err(|err| {
                RepositoryError::InternalError(anyhow!(
                    "Failed to decrypt data ({field} of {domain}): {err}"
                ))
            })
    }

    /// Makes a query call to the canister, decodes the response, and handles canister API errors
    async fn query<T, R, E>(&self, method: &str, args: &T) -> Result<R, RepositoryError>
    where
        T: CandidType + Sync,
        R: for<'de> Deserialize<'de> + CandidType,
        E: for<'de> Deserialize<'de> + CandidType + std::fmt::Debug,
        RepositoryError: TryFrom<E>,
    {
        let arg = Encode!(args).map_err(|err| {
            RepositoryError::InternalError(anyhow!(
                "Failed to encode arguments for {method}: {err}"
            ))
        })?;

        let result = self
            .agent
            .query(&self.canister_id, method)
            .with_arg(arg)
            .call()
            .await
            .map_err(|err| {
                RepositoryError::InternalError(anyhow!("Canister query {method} failed: {err}"))
            })?;

        let response = decode_reply::<Result<R, E>>(&result).map_err(|err| {
            RepositoryError::InternalError(anyhow!("Failed to decode {method} response: {err}"))
        })?;

        response.map_err(|err| {
            let err_debug = format!("{err:?}");
            RepositoryError::try_from(err).unwrap_or_else(|_| {
                RepositoryError::InternalError(anyhow!(
                    "Failed to convert canister error: {err_debug}"
                ))
            })
        })
    }

    /// Makes an update call to the canister, decodes the response, and handles canister API errors
    async fn update<T, R, E>(&self, method: &str, args: &T) -> Result<R, RepositoryError>
    where
        T: CandidType + Sync,
        R: for<'de> Deserialize<'de> + CandidType + std::fmt::Debug,
        E: for<'de> Deserialize<'de> + CandidType + std::fmt::Debug,
        RepositoryError: TryFrom<E>,
    {
        let arg = Encode!(args).map_err(|err| {
            RepositoryError::InternalError(anyhow!(
                "Failed to encode arguments for {method}: {err}"
            ))
        })?;

        let result = self
            .agent
            .update(&self.canister_id, method)
            .with_arg(arg)
            .call_and_wait()
            .await
            .map_err(|err| {
                RepositoryError::InternalError(anyhow!("Canister update {method} failed: {err}"))
            })?;

        let response = decode_reply::<Result<R, E>>(&result).map_err(|err| {
            RepositoryError::InternalError(anyhow!("Failed to decode {method} response: {err}"))
        })?;

        response.map_err(|err| {
            let err_debug = format!("{err:?}");
            RepositoryError::try_from(err).unwrap_or_else(|_| {
                RepositoryError::InternalError(anyhow!(
                    "Failed to convert canister error: {err_debug}"
                ))
            })
        })
    }
}

/// The largest reply a canister can send: a query reply is at most 3 MiB, an update reply less
const MAX_REPLY_BYTES: usize = 3 * 1024 * 1024;
/// Limit on the work spent skipping data that the client doesn't decode (e.g. extra fields).
/// Fields that a newer canister adds to a reply must cost less than this in total, or clients
/// without them reject the reply: e.g. a 32-byte hash on each of `MAX_PAGE_LIMIT` registrations
/// fits (see `newer_replies_with_small_extra_fields_decode`).
const REPLY_SKIPPING_QUOTA: usize = 100_000;
/// Limit on the Candid decoding work for one reply. A legit reply costs at most about 4 times
/// its byte length, as each byte of a blob costs 4 (see `legit_replies_fit_the_decoding_quota`):
/// this leaves twice that, plus the cost of skipped data, which counts 50 times here.
const REPLY_DECODING_QUOTA: usize = 8 * MAX_REPLY_BYTES + 50 * REPLY_SKIPPING_QUOTA;

/// Decodes a canister reply with bounded decoding work.
///
/// A query reply comes from a single replica and is decoded before its certificate (if any)
/// can be checked. Plain `Decode!` applies no quota, so a few bytes could then demand
/// an unbounded amount of work (e.g. a huge `vec null` in an extra field) and block the client.
fn decode_reply<R>(bytes: &[u8]) -> Result<R, candid::Error>
where
    R: CandidType + for<'de> Deserialize<'de>,
{
    let mut config = DecoderConfig::new();
    config
        .set_decoding_quota(REPLY_DECODING_QUOTA)
        .set_skipping_quota(REPLY_SKIPPING_QUOTA)
        // Don't hex-dump the whole reply into the error
        .set_full_error_message(false);

    candid::decode_one_with_config(bytes, &config)
}

#[async_trait]
impl Repository for CanisterClient {
    async fn get_domain_status(
        &self,
        domain: &FQDN,
    ) -> Result<Option<DomainStatus>, RepositoryError> {
        let response = self
            .query::<String, Option<DomainStatusApi>, GetDomainStatusError>(
                "get_domain_status",
                &domain.to_string(),
            )
            .await?;

        match response {
            None => Ok(None),
            Some(api_status) => {
                let status = DomainStatus::try_from(api_status).map_err(|err| {
                    RepositoryError::InternalError(anyhow!(
                        "Failed to convert domain status: {err}"
                    ))
                })?;
                Ok(Some(status))
            }
        }
    }

    async fn has_next_task(&self) -> Result<bool, RepositoryError> {
        let response = self
            .query::<(), bool, HasNextTaskError>("has_next_task", &())
            .await?;

        Ok(response)
    }

    async fn fetch_next_task(&self) -> Result<Option<ScheduledTask>, RepositoryError> {
        let has_next_task = self
            .query::<(), bool, HasNextTaskError>("has_next_task", &())
            .await?;

        if !has_next_task {
            return Ok(None);
        }

        let response = self
            .update::<(), Option<ScheduledTaskApi>, FetchTaskError>("fetch_next_task", &())
            .await?;

        match response {
            None => Ok(None),
            Some(api_task) => {
                // Decrypt certificate if present
                let certificate = api_task
                    .enc_cert
                    .map(|encrypted_cert| {
                        self.decrypt_field(FIELD_CERT, &api_task.domain, &encrypted_cert)
                    })
                    .transpose()?;

                let domain = FQDN::from_str(&api_task.domain).map_err(|err| {
                    RepositoryError::InternalError(anyhow!("Invalid domain from canister: {err}"))
                })?;

                let task = ScheduledTask::new(
                    api_task.kind.into(),
                    domain,
                    api_task.id,
                    certificate,
                    api_task.wildcard.unwrap_or(false),
                    api_task.canister_id,
                );
                Ok(Some(task))
            }
        }
    }

    async fn submit_task_result(&self, mut task_result: TaskResult) -> Result<(), RepositoryError> {
        // We encrypt certificate and private_key and pass the result further to the canister.
        if let TaskOutcome::Success(TaskOutput::Issue(issued_certificate)) =
            &mut task_result.outcome
        {
            let domain = task_result.domain.to_string();

            issued_certificate.cert =
                self.encrypt_field(FIELD_CERT, &domain, &issued_certificate.cert)?;

            issued_certificate.priv_key =
                self.encrypt_field(FIELD_PRIV_KEY, &domain, &issued_certificate.priv_key)?;
        }

        self.update::<TaskResultApi, (), SubmitTaskError>(
            "submit_task_result",
            &TaskResultApi::from(task_result),
        )
        .await
    }

    async fn try_add_task(&self, input_task: InputTask) -> Result<(), RepositoryError> {
        let response = self
            .update::<InputTaskApi, (), TryAddTaskError>(
                "try_add_task",
                &InputTaskApi::from(input_task),
            )
            .await;

        response?;

        Ok(())
    }

    async fn get_last_change_time(&self) -> Result<UtcTimestamp, RepositoryError> {
        // A query: it is polled every few seconds by every gateway, see `update_cache_conditional()`
        let response = self
            .query::<(), UtcTimestamp, GetLastChangeTimeError>("get_last_change_time", &())
            .await?;

        Ok(response)
    }

    /// With `use_update`, reads the registrations with update calls, whose pages leave out the
    /// ones too large for their reply: only legacy ones, stored by a canister on the same
    /// subnet (see the canister's `MAX_UPDATE_PAGE_RECORD_BYTES`), which queries return.
    /// Otherwise with plain queries, which a single replica could forge: only while a recent
    /// certified proof that the canister serves no certified queries allows them (see
    /// `refresh`), and with an error in any other read mode (certified queries are read into the
    /// cache, see `refresh`).
    async fn all_registrations(
        &self,
        use_update: bool,
    ) -> Result<Vec<RegisteredDomain>, RepositoryError> {
        let mut registered_domains = vec![];
        let mut start_key = None;
        let mut legacy = 0;

        // Taken before the first query, see `read_mode_changes`
        let since = self.read_mode_changes();
        if !use_update {
            let mode = self.read_mode();
            if mode != ReadMode::PlainQueries {
                return Err(RepositoryError::InternalError(anyhow!(
                    "plain queries aren't allowed ({mode:?}): only a recent certified proof \
                     that the canister serves no certified queries allows them"
                )));
            }

            // Renews the proof if it isn't recent anymore
            self.ensure_plain_queries()
                .await
                .map_err(RepositoryError::InternalError)?;
        }

        for _ in 0..MAX_PAGES {
            let input = ListCertificatesPageInput {
                start_key: start_key.clone(),
                limit: None,
            };

            let response = if use_update {
                self.update::<ListCertificatesPageInput, CertificatesPage, ListCertificatesPageError>(
                    "list_certificates_page",
                    &input,
                )
                .await?
            } else {
                self.query::<ListCertificatesPageInput, CertificatesPage, ListCertificatesPageError>(
                    "list_certificates_page",
                    &input,
                )
                .await?
            };

            check_page_order(
                start_key.as_deref(),
                &response.items,
                response.next_key.as_deref(),
            )
            .map_err(RepositoryError::InternalError)?;

            if registered_domains.len() + response.items.len() > MAX_REGISTRATIONS {
                return Err(RepositoryError::InternalError(anyhow!(
                    "Too many registrations (more than {MAX_REGISTRATIONS})"
                )));
            }

            let registrations = response
                .items
                .into_iter()
                .map(|reg| self.decrypt_registration(reg, &mut legacy))
                .collect::<Result<Vec<_>, _>>()?;

            // A long download outlives the proof that allowed plain queries, and another caller
            // may find meanwhile that the canister serves certified queries (see `refresh`):
            // checked once a page is ready, and the page taken (the last one, returned) as one
            // transition (see `transitions`). `refresh` checks again while publishing the cache.
            let _transition = if use_update {
                None
            } else {
                self.ensure_plain_queries()
                    .await
                    .map_err(RepositoryError::InternalError)?;

                let transition = self.transition();
                self.check_plain_queries_still_allowed(since)
                    .map_err(RepositoryError::InternalError)?;
                Some(transition)
            };

            registered_domains.extend(registrations);
            start_key = response.next_key;

            if start_key.is_none() {
                if legacy > 0 {
                    warn!(
                        "{legacy} of {} registrations are stored in the legacy encryption format",
                        registered_domains.len()
                    );
                }

                return Ok(registered_domains);
            }
        }

        Err(RepositoryError::InternalError(anyhow!(
            "Too many pages of registrations (more than {MAX_PAGES})"
        )))
    }
}

#[async_trait]
impl ProvidesCertificates for CanisterClient {
    async fn get_certificates(&self) -> Result<Vec<Pem>, crate::tls::Error> {
        Ok(self.certificates.load().as_ref().clone())
    }
}

#[async_trait]
impl ProvidesCustomDomains for CanisterClient {
    async fn get_custom_domains(&self) -> Result<Vec<CustomDomain>, anyhow::Error> {
        Ok(self.custom_domains.load().as_ref().clone())
    }
}

#[async_trait]
impl Run for CanisterClient {
    #[instrument(skip_all, name = "canister_client")]
    async fn run(&self, token: CancellationToken) -> Result<(), anyhow::Error> {
        // Wait a bit until the rest is initialized
        // TODO get rid of
        sleep(Duration::from_secs(15)).await;

        let mut interval_poll = interval(self.poll_interval);
        interval_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut interval_refresh = interval(self.refresh_interval);
        interval_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        warn!(
            "Started polling every {}, full refresh every {}, downloading changes at most once \
             per {}",
            self.poll_interval.display(),
            self.refresh_interval.display(),
            self.min_download_interval.display()
        );

        loop {
            select! {
                biased;

                () = token.cancelled() => {
                    warn!("{self:?}: stopping");
                    return Ok(())
                },

                _ = interval_refresh.tick() => {
                    if let Err(e) = self.refresh(true).await {
                        warn!("Unable to refresh data: {e:#}");
                    }
                }

                _ = interval_poll.tick() => {
                    if let Err(e) = self.refresh(false).await {
                        warn!("Unable to poll for changes: {e:#}");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::{
        collections::{HashMap, VecDeque},
        net::SocketAddr,
        sync::{Mutex, atomic::AtomicBool},
        time::{SystemTime, UNIX_EPOCH},
    };

    use axum::{
        Router,
        body::Bytes,
        extract::State,
        http::{StatusCode, Uri, header::CONTENT_TYPE},
        response::{IntoResponse, Response},
    };
    use axum_server::tls_rustls::RustlsConfig;
    use candid::{Decode, de::IDLDeserialize};
    use fqdn::fqdn;
    use ic_custom_domains_canister_api::{
        MAX_DOMAIN_LEN, RegisteredDomain as RegisteredDomainApi,
        RegistrationStatus as RegistrationStatusApi, TaskKind as TaskKindApi,
        TaskOutcome as TaskOutcomeApi, TaskOutput as TaskOutputApi,
    };
    use ic_transport_types::{
        Envelope, EnvelopeContent, QueryResponse, RejectCode, RejectResponse, ReplyResponse,
        TransportCallResponse,
    };
    use ic_verify_bls_signature::PrivateKey;

    use super::*;
    use crate::{
        custom_domains::{
            base::{
                traits::cipher::CipherError,
                types::{
                    domain::RegistrationStatus,
                    task::{IssueCertificateOutput, TaskFailReason, TaskKind},
                },
            },
            flags::FLAG_TEST,
        },
        ic_agent::{
            Certificate,
            hash_tree::{HashTree, fork, label, leaf},
        },
        principal,
        tests::{TEST_CERT_1, TEST_KEY_1},
    };

    const CANISTER_ID: &str = "qoctq-giaaa-aaaaa-aaaea-cai";
    /// Prefix that [`PrefixCipher`] adds on encryption and strips on decryption.
    const ENC: &[u8] = b"ENC:";
    /// A syntactically invalid domain name (the space is not allowed in a label).
    const BAD_DOMAIN: &str = "exa mple.com";

    // ---------------------------------------------------------------------------------------
    // Cipher test doubles
    // ---------------------------------------------------------------------------------------

    /// Reversible, observable stand-in for the real cipher: encryption prepends a marker and
    /// the associated data, decryption removes them, so tests can tell whether data went
    /// through the cipher at all, in which direction and in which context.
    #[derive(Debug)]
    struct PrefixCipher;

    /// What [`PrefixCipher`] produces for `data` in the context of `field` of `domain`.
    fn enc(field: &str, domain: &str, data: &[u8]) -> Vec<u8> {
        [ENC, &aad(field, domain), b"|", data].concat()
    }

    impl CiphersCertificates for PrefixCipher {
        fn encrypt(&self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
            Ok([ENC, aad, b"|", data].concat())
        }

        fn decrypt(&self, encrypted_data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
            encrypted_data
                .strip_prefix([ENC, aad, b"|"].concat().as_slice())
                .map(<[u8]>::to_vec)
                .ok_or_else(|| CipherError::DecryptionFailed("missing marker".into()))
        }
    }

    /// Cipher that always fails, to exercise the error-mapping paths.
    #[derive(Debug)]
    struct FailingCipher;

    impl CiphersCertificates for FailingCipher {
        fn encrypt(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, CipherError> {
            Err(CipherError::EncryptionFailed("no key".into()))
        }

        fn decrypt(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, CipherError> {
            Err(CipherError::DecryptionFailed("no key".into()))
        }
    }

    /// Like `PrefixCipher`, but each decryption takes 300 ms
    #[derive(Debug)]
    struct SlowCipher;

    impl CiphersCertificates for SlowCipher {
        fn encrypt(&self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
            PrefixCipher.encrypt(data, aad)
        }

        fn decrypt(&self, encrypted_data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
            std::thread::sleep(Duration::from_millis(300));
            PrefixCipher.decrypt(encrypted_data, aad)
        }
    }

    /// Like `PrefixCipher`, recording that it decrypted something
    #[derive(Debug, Default)]
    struct SignalingCipher(Arc<AtomicBool>);

    impl CiphersCertificates for SignalingCipher {
        fn encrypt(&self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
            PrefixCipher.encrypt(data, aad)
        }

        fn decrypt(&self, encrypted_data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError> {
            self.0.store(true, Ordering::SeqCst);
            PrefixCipher.decrypt(encrypted_data, aad)
        }
    }

    // ---------------------------------------------------------------------------------------
    // Mock replica
    // ---------------------------------------------------------------------------------------

    /// What the mock replica answers for the next call of a given method.
    enum Reply {
        /// A successful reply carrying a Candid-encoded `Result<R, E>`
        Candid(Vec<u8>),
        /// Like `Candid`, sent after a delay
        Slow(Vec<u8>, Duration),
        /// A replica-level rejection of the call
        Reject(String),
        /// HTTP 200 with a body that is not valid CBOR
        NotCbor,
        /// An HTTP-level failure
        Status(StatusCode),
    }

    /// A single request that reached the mock replica.
    #[derive(Clone)]
    struct RecordedCall {
        /// Canister ID as taken from the request path (verifies URL construction)
        canister: String,
        method: String,
        /// Raw Candid-encoded argument blob
        arg: Vec<u8>,
        /// `true` for the update (`/call`) endpoint, `false` for `/query`
        update: bool,
    }

    #[derive(Default)]
    struct MockState {
        replies: HashMap<String, VecDeque<Reply>>,
        calls: Vec<RecordedCall>,
        /// What `read_state` answers for the canister's `CERTIFIED_READS_METADATA`: not mocked
        /// (an HTTP error) if `None`, a certified absence if `Some(None)`
        metadata: Option<Option<Vec<u8>>>,
        /// Time of the `read_state` certificate (ns), the current time if `None`
        metadata_time: Option<u64>,
        /// A raw `read_state` certificate (CBOR) to answer with instead of `metadata`
        read_state_certificate: Option<Vec<u8>>,
        /// Delays of the next `read_state` answers, in order
        read_state_delays: VecDeque<Duration>,
    }

    /// Owned snapshot of the calls the mock recorded. [`Mock::state`] returns one of these
    /// rather than the `MutexGuard` itself, so assertions never keep the lock alive across a
    /// later `.await` (clippy::await_holding_lock / clippy::significant_drop_tightening).
    struct Calls {
        calls: Vec<RecordedCall>,
    }

    impl Calls {
        /// Names of the called canister methods, in call order.
        fn methods(&self) -> Vec<&str> {
            self.calls.iter().map(|x| x.method.as_str()).collect()
        }

        /// Candid-decodes the argument of the n-th recorded call.
        fn arg<T: CandidType + for<'de> Deserialize<'de>>(&self, idx: usize) -> T {
            Decode!(&self.calls[idx].arg, T).expect("argument does not decode")
        }
    }

    type Shared = Arc<Mutex<MockState>>;

    struct Mock {
        state: Shared,
        url: String,
    }

    impl Mock {
        /// Spawns an HTTPS mock replica on a random loopback port.
        async fn start() -> Self {
            // rustls 0.23+ needs a process-wide provider; idempotent.
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

            let state: Shared = Arc::new(Mutex::new(MockState::default()));
            let router = Router::new().fallback(handler).with_state(state.clone());

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr: SocketAddr = listener.local_addr().unwrap();

            let config = RustlsConfig::from_pem(
                TEST_CERT_1.as_bytes().to_vec(),
                TEST_KEY_1.as_bytes().to_vec(),
            )
            .await
            .unwrap();

            tokio::spawn(async move {
                axum_server::from_tcp_rustls(listener, config)
                    .unwrap()
                    .serve(router.into_make_service())
                    .await
                    .unwrap();
            });

            Self {
                state,
                url: format!("https://{addr}/"),
            }
        }

        fn push(&self, method: &str, reply: Reply) {
            self.state
                .lock()
                .unwrap()
                .replies
                .entry(method.to_string())
                .or_default()
                .push_back(reply);
        }

        /// Programs the Candid-encoded `Result` that `method` will return next.
        fn reply<R: CandidType, E: CandidType>(&self, method: &str, res: Result<R, E>) {
            self.push(method, Reply::Candid(Encode!(&res).unwrap()));
        }

        /// Like `reply`, sent after `delay`
        fn reply_slow<R: CandidType, E: CandidType>(
            &self,
            method: &str,
            res: Result<R, E>,
            delay: Duration,
        ) {
            self.push(method, Reply::Slow(Encode!(&res).unwrap(), delay));
        }

        fn state(&self) -> Calls {
            Calls {
                calls: self.state.lock().unwrap().calls.clone(),
            }
        }

        fn methods(&self) -> Vec<String> {
            self.state()
                .methods()
                .into_iter()
                .map(ToString::to_string)
                .collect()
        }

        fn client(&self, cipher: Arc<dyn CiphersCertificates>) -> CanisterClient {
            let client = client_at(&self.url, cipher);
            client.agent.set_root_key(root_key());
            client
        }

        /// Programs what `read_state` returns for the canister's certified-reads metadata
        fn metadata(&self, value: Option<Option<&[u8]>>) {
            self.state.lock().unwrap().metadata = value.map(|v| v.map(<[u8]>::to_vec));
        }

        /// Programs the time of the `read_state` certificates (ns)
        fn metadata_time(&self, time: Option<u64>) {
            self.state.lock().unwrap().metadata_time = time;
        }

        /// Programs a raw `read_state` certificate (CBOR) to answer with
        fn read_state_certificate(&self, certificate: Vec<u8>) {
            self.state.lock().unwrap().read_state_certificate = Some(certificate);
        }

        /// Delays the next `read_state` answer (as of the request) by `delay`
        fn read_state_delay(&self, delay: Duration) {
            self.state
                .lock()
                .unwrap()
                .read_state_delays
                .push_back(delay);
        }
    }

    /// Age of the `read_state` certificates that show the metadata, served by default. The data
    /// certificates of a `FakeCanister` are made when its replies are programmed, before the
    /// client reads the metadata: in reality they are made after, and must not be older than it
    /// (see `certified_reads_enabled_at`). Proofs of absence don't lag: they must be newer than
    /// any data certificate seen before.
    const METADATA_LAG: Duration = Duration::from_secs(10);

    // ic_agent's DER prefix for BLS12-381 public keys and its state-root domain separator
    // (not exported by the crate), needed to build certificates it accepts for update calls.
    const DER_PREFIX: &[u8; 37] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";
    const DOMAIN_SEPARATOR: &[u8; 14] = b"\x0dic-state-root";

    /// Fake root key of the mock "subnet" that certifies update call replies.
    fn root_sk() -> PrivateKey {
        PrivateKey::deserialize(&[1; 32]).unwrap()
    }

    fn root_key() -> Vec<u8> {
        [DER_PREFIX.as_slice(), &root_sk().public_key().serialize()].concat()
    }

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

    /// Certified reply to an update call, like the replica's sync `call` endpoint returns.
    fn certified_reply(request_id: &[u8], arg: Vec<u8>) -> Response {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;

        // Labels must be sorted for the lookups to work
        let request: HashTree<Vec<u8>> = fork(
            label("reply", leaf(arg)),
            label("status", leaf(b"replied".to_vec())),
        );
        let tree = fork(
            label("request_status", label(request_id.to_vec(), request)),
            label("time", leaf(leb128(now_ns))),
        );

        let msg = [DOMAIN_SEPARATOR.as_slice(), &tree.digest()].concat();
        let cert = Certificate {
            tree,
            signature: root_sk().sign(&msg).serialize().to_vec(),
            delegation: None,
        };

        (
            [(CONTENT_TYPE, "application/cbor")],
            serde_cbor_2::to_vec(&TransportCallResponse::Replied {
                certificate: serde_cbor_2::to_vec(&cert).unwrap(),
            })
            .unwrap(),
        )
            .into_response()
    }

    fn now_ns() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }

    /// A certificate of `tree` (which must have a `time`) signed by the mock "subnet"
    fn sign(tree: HashTree<Vec<u8>>) -> Certificate {
        let msg = [DOMAIN_SEPARATOR.as_slice(), &tree.digest()].concat();
        Certificate {
            tree,
            signature: root_sk().sign(&msg).serialize().to_vec(),
            delegation: None,
        }
    }

    /// Reply to a `read_state` request with a certificate (CBOR)
    fn read_state_body(certificate: Vec<u8>) -> Response {
        #[derive(serde::Serialize)]
        struct ReadStateResponse {
            #[serde(with = "crate::ic_agent::export::serde_bytes")]
            certificate: Vec<u8>,
        }

        let body = serde_cbor_2::to_vec(&ReadStateResponse { certificate }).unwrap();
        ([(CONTENT_TYPE, "application/cbor")], body).into_response()
    }

    /// Reply to a `read_state` request for the canister's certified-reads metadata: certifies
    /// the value, or that there's none, at `time` (ns)
    fn read_state_reply(canister: Principal, metadata: Option<Vec<u8>>, time: u64) -> Response {
        // A canister without the metadata: its tree has other labels only, which proves that
        let canister_tree = metadata.map_or_else(
            || label("module_hash", leaf(vec![0; 32])),
            |v| {
                fork(
                    label(
                        "metadata",
                        label(CERTIFIED_READS_METADATA.as_bytes().to_vec(), leaf(v)),
                    ),
                    label("module_hash", leaf(vec![0; 32])),
                )
            },
        );
        let tree = fork(
            label(
                "canister",
                label(canister.as_slice().to_vec(), canister_tree),
            ),
            label("time", leaf(leb128(time))),
        );

        read_state_body(serde_cbor_2::to_vec(&sign(tree)).unwrap())
    }

    fn cbor(response: &QueryResponse) -> Response {
        (
            [(CONTENT_TYPE, "application/cbor")],
            serde_cbor_2::to_vec(response).unwrap(),
        )
            .into_response()
    }

    /// Single handler for every replica endpoint: the path shape (`.../canister/<id>/query`
    /// vs `.../call`) is derived from the URI so the mock doesn't hardcode the API version.
    async fn handler(State(state): State<Shared>, uri: Uri, body: Bytes) -> Response {
        let path = uri.path();
        let update = path.ends_with("/call");
        let canister = path.rsplit('/').nth(1).unwrap_or_default().to_string();

        let Ok(envelope) = serde_cbor_2::from_slice::<Envelope>(&body) else {
            return (StatusCode::BAD_REQUEST, "not a CBOR envelope").into_response();
        };

        let (method, arg) = match &*envelope.content {
            EnvelopeContent::Query {
                method_name, arg, ..
            }
            | EnvelopeContent::Call {
                method_name, arg, ..
            } => (method_name.clone(), arg.clone()),
            EnvelopeContent::ReadState { .. } => {
                let (metadata, time, certificate, delay) = {
                    let mut state = state.lock().unwrap();
                    state.calls.push(RecordedCall {
                        canister: canister.clone(),
                        method: "read_state".into(),
                        arg: vec![],
                        update: false,
                    });
                    (
                        state.metadata.clone(),
                        state.metadata_time,
                        state.read_state_certificate.clone(),
                        state.read_state_delays.pop_front(),
                    )
                };
                // Answers as of the request, later
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }

                if let Some(v) = certificate {
                    return read_state_body(v);
                }

                return metadata.map_or_else(
                    || (StatusCode::BAD_REQUEST, "read_state is not mocked").into_response(),
                    |metadata| {
                        // Proofs of presence lag (see `METADATA_LAG`)
                        let lag = if metadata.is_some() {
                            METADATA_LAG
                        } else {
                            Duration::ZERO
                        };
                        read_state_reply(
                            Principal::from_text(&canister).unwrap(),
                            metadata,
                            time.unwrap_or_else(|| now_ns() - lag.as_nanos() as u64),
                        )
                    },
                );
            }
        };

        let reply = {
            let mut state = state.lock().unwrap();
            state.calls.push(RecordedCall {
                canister,
                method: method.clone(),
                arg,
                update,
            });
            state.replies.get_mut(&method).and_then(VecDeque::pop_front)
        };

        match reply {
            Some(Reply::Candid(arg)) if update => {
                certified_reply(&envelope.content.to_request_id().to_vec(), arg)
            }
            Some(Reply::Candid(arg)) => cbor(&QueryResponse::Replied {
                reply: ReplyResponse { arg },
                signatures: vec![],
            }),
            Some(Reply::Slow(arg, delay)) => {
                tokio::time::sleep(delay).await;
                cbor(&QueryResponse::Replied {
                    reply: ReplyResponse { arg },
                    signatures: vec![],
                })
            }
            Some(Reply::Reject(msg)) => cbor(&QueryResponse::Rejected {
                reject: RejectResponse {
                    reject_code: RejectCode::CanisterReject,
                    reject_message: msg,
                    error_code: None,
                },
                signatures: vec![],
            }),
            Some(Reply::NotCbor) => (StatusCode::OK, "definitely not cbor").into_response(),
            Some(Reply::Status(code)) => (code, "mock failure").into_response(),
            // Nothing programmed: fail fast at the HTTP layer so the client errors out
            // instead of hanging (this is also how update calls are made to fail).
            None => (
                StatusCode::BAD_REQUEST,
                format!("no reply programmed for {method}"),
            )
                .into_response(),
        }
    }

    /// `reqwest` client that trusts the self-signed test certificate.
    fn insecure_client() -> reqwest::Client {
        reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            // Avoid reusing connections that the mock may have torn down.
            .pool_max_idle_per_host(0)
            .build()
            .unwrap()
    }

    fn client_at(url: &str, cipher: Arc<dyn CiphersCertificates>) -> CanisterClient {
        let agent = Agent::builder()
            .with_url(url)
            .with_http_client(insecure_client())
            // Our mock cannot produce node signatures.
            .with_verify_query_signatures(false)
            .build()
            .unwrap();

        CanisterClient::new(
            agent,
            principal!(CANISTER_ID),
            cipher,
            Duration::from_secs(60),
            Duration::from_secs(600),
            7,
            Some(DomainFlags::new([FLAG_TEST])),
        )
        // Every change is downloaded at once, see `plain_downloads_of_changes_are_paced`
        .with_min_download_interval(Duration::ZERO)
    }

    fn api_status(domain: &str, status: RegistrationStatusApi) -> DomainStatusApi {
        DomainStatusApi {
            domain: domain.to_string(),
            canister_id: Some(principal!("aaaaa-aa")),
            status,
        }
    }

    fn api_domain(domain: &str, suffix: &str) -> RegisteredDomainApi {
        RegisteredDomainApi {
            domain: domain.to_string(),
            canister_id: principal!("aaaaa-aa"),
            enc_cert: enc(FIELD_CERT, domain, &[b"CERT-", suffix.as_bytes()].concat()),
            enc_priv_key: enc(
                FIELD_PRIV_KEY,
                domain,
                &[b"KEY-", suffix.as_bytes()].concat(),
            ),
        }
    }

    // ---------------------------------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------------------------------

    #[test]
    fn debug_shows_only_the_canister_id() {
        let client = client_at("https://127.0.0.1:1/", Arc::new(PrefixCipher));
        assert_eq!(
            format!("{client:?}"),
            format!("CanisterClient({CANISTER_ID})")
        );
    }

    // ---------------------------------------------------------------------------------------
    // Reply decoding
    // ---------------------------------------------------------------------------------------

    /// What decoding the reply costs (see `DecoderConfig::set_decoding_quota`)
    fn decoding_cost<R: CandidType + for<'de> Deserialize<'de>>(bytes: &[u8]) -> (usize, usize) {
        let mut config = DecoderConfig::new();
        config
            .set_decoding_quota(usize::MAX)
            .set_skipping_quota(usize::MAX);
        let mut de = IDLDeserialize::new_with_config(bytes, &config).unwrap();
        de.get_value::<R>().unwrap();
        de.done().unwrap();
        let cost = de.get_config().compute_cost(&config);
        (cost.decoding_quota.unwrap(), cost.skipping_quota.unwrap())
    }

    /// `count` registrations with the longest domains, with `blob_bytes` of blobs in total
    fn largest_items(count: usize, blob_bytes: usize) -> Vec<RegisteredDomainApi> {
        let blob = blob_bytes / count / 2;
        (0..count)
            .map(|i| RegisteredDomainApi {
                domain: format!("{i:04}{}", "a".repeat(MAX_DOMAIN_LEN - 4)),
                canister_id: principal!(CANISTER_ID),
                enc_cert: vec![1; blob],
                enc_priv_key: vec![2; blob],
            })
            .collect()
    }

    #[test]
    fn legit_replies_fit_the_decoding_quota() {
        // The certificate and witness of a certified page: real ones are smaller
        const PROOF_BYTES: usize = 128 * 1024;

        let mut costs = vec![];
        for count in [1, MAX_PAGE_LIMIT as usize] {
            let blob_bytes =
                MAX_REPLY_BYTES - 2 * PROOF_BYTES - (count + 1) * (MAX_DOMAIN_LEN + 128);

            let plain = Encode!(&Ok::<_, ListCertificatesPageError>(CertificatesPage {
                items: largest_items(count, blob_bytes + 2 * PROOF_BYTES),
                next_key: Some("a".repeat(MAX_DOMAIN_LEN)),
            }))
            .unwrap();
            assert!(plain.len() <= MAX_REPLY_BYTES, "{}", plain.len());
            costs.push((
                plain.len(),
                decoding_cost::<Result<CertificatesPage, ListCertificatesPageError>>(&plain),
            ));

            let certified = Encode!(&Ok::<_, CertifiedListingError>(CertifiedCertificatesPage {
                items: largest_items(count, blob_bytes),
                next_key: Some("a".repeat(MAX_DOMAIN_LEN)),
                last_change: u64::MAX,
                certificate: vec![3; PROOF_BYTES],
                witness: vec![4; PROOF_BYTES],
            }))
            .unwrap();
            assert!(certified.len() <= MAX_REPLY_BYTES, "{}", certified.len());
            costs.push((
                certified.len(),
                decoding_cost::<Result<CertifiedCertificatesPage, CertifiedListingError>>(
                    &certified,
                ),
            ));
        }

        for (len, (decoding, skipping)) in costs {
            assert_eq!(skipping, 0);
            assert!(
                decoding <= 4 * MAX_REPLY_BYTES,
                "a reply of {len} bytes costs {decoding}"
            );
            // With room for skipped fields, and headroom
            assert!(2 * decoding + 50 * REPLY_SKIPPING_QUOTA <= REPLY_DECODING_QUOTA);
        }
    }

    #[test]
    fn newer_replies_with_small_extra_fields_decode() {
        #[derive(CandidType, Deserialize)]
        struct NewerRegisteredDomain {
            domain: String,
            canister_id: Principal,
            enc_cert: Vec<u8>,
            enc_priv_key: Vec<u8>,
            hash: Option<Vec<u8>>,
        }
        #[derive(CandidType, Deserialize)]
        struct NewerPage {
            items: Vec<NewerRegisteredDomain>,
            next_key: Option<String>,
            last_change: u64,
            certificate: Vec<u8>,
            witness: Vec<u8>,
            version: Option<u64>,
        }

        let page = NewerPage {
            items: largest_items(MAX_PAGE_LIMIT as usize, 1_000_000)
                .into_iter()
                .map(|x| NewerRegisteredDomain {
                    domain: x.domain,
                    canister_id: x.canister_id,
                    enc_cert: x.enc_cert,
                    enc_priv_key: x.enc_priv_key,
                    hash: Some(vec![5; 32]),
                })
                .collect(),
            next_key: None,
            last_change: 1,
            certificate: vec![3; 1000],
            witness: vec![4; 1000],
            version: Some(1),
        };
        let reply = Encode!(&Ok::<_, CertifiedListingError>(page)).unwrap();

        let (_, skipping) =
            decoding_cost::<Result<CertifiedCertificatesPage, CertifiedListingError>>(&reply);
        assert!(
            skipping > 0 && skipping <= REPLY_SKIPPING_QUOTA,
            "{skipping}"
        );

        let page = decode_reply::<Result<CertifiedCertificatesPage, CertifiedListingError>>(&reply)
            .unwrap()
            .unwrap();
        assert_eq!(page.items.len(), MAX_PAGE_LIMIT as usize);
    }

    /// A reply of a valid certified state with an extra field: a `vec null` of `len` elements,
    /// which takes no bytes but `len` steps to decode
    fn state_with_vec_null(len: u64) -> Vec<u8> {
        #[derive(CandidType)]
        struct Crafted {
            last_change: u64,
            certificate: Vec<u8>,
            witness: Vec<u8>,
            padding: Vec<()>,
        }

        let state = FakeCanister::new(DOMAINS, 1).state();
        let encode = |len: usize| {
            let crafted = Crafted {
                last_change: state.last_change,
                certificate: state.certificate.clone(),
                witness: state.witness.clone(),
                padding: vec![(); len],
            };
            Encode!(&Ok::<_, CertifiedListingError>(crafted)).unwrap()
        };

        // Encodings of one and two elements differ only in the length (a single LEB128 byte):
        // replace it with `len`
        let (one, two) = (encode(1), encode(2));
        let diff = (0..one.len())
            .filter(|&i| one[i] != two[i])
            .collect::<Vec<_>>();
        assert_eq!((diff.len(), one.len()), (1, two.len()));

        let mut reply = one[..diff[0]].to_vec();
        reply.extend_from_slice(&leb128(len));
        reply.extend_from_slice(&one[diff[0] + 1..]);
        reply
    }

    #[test]
    fn replies_that_take_unbounded_work_to_decode_are_rejected() {
        let reply = state_with_vec_null(1 << 50);

        // Without a quota, this would take days: fail rather than hang if it doesn't stop
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(
                decode_reply::<Result<CertifiedListingState, CertifiedListingError>>(&reply)
                    .map(|_| ()),
            );
        });
        let err = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("decoding didn't stop")
            .unwrap_err();
        // The cause shows only in the debug form
        assert!(
            format!("{err:?}").contains("cost exceeds the limit"),
            "{err:?}"
        );

        // A few elements decode
        decode_reply::<Result<CertifiedListingState, CertifiedListingError>>(&state_with_vec_null(
            1000,
        ))
        .unwrap()
        .unwrap();
    }

    // ---------------------------------------------------------------------------------------
    // get_domain_status
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn get_domain_status_sends_the_domain_and_converts_the_reply() {
        let mock = Mock::start().await;
        mock.reply::<_, GetDomainStatusError>(
            "get_domain_status",
            Ok(Some(api_status(
                "my.example.com",
                RegistrationStatusApi::Failed("boom".into()),
            ))),
        );

        let client = mock.client(Arc::new(PrefixCipher));
        let status = client
            .get_domain_status(&fqdn!("my.example.com"))
            .await
            .unwrap()
            .expect("expected a status");

        assert_eq!(status.domain, fqdn!("my.example.com"));
        assert_eq!(status.canister_id, Some(principal!("aaaaa-aa")));
        // The internal type keeps the real failure reason; only serialization redacts it.
        assert_eq!(status.status, RegistrationStatus::Failed("boom".into()));

        let state = mock.state();
        assert_eq!(state.methods(), ["get_domain_status"]);
        assert_eq!(state.calls[0].canister, CANISTER_ID);
        assert!(!state.calls[0].update, "must be a query, not an update");
        assert_eq!(state.arg::<String>(0), "my.example.com");
    }

    #[tokio::test]
    async fn get_domain_status_returns_none_for_unknown_domain() {
        let mock = Mock::start().await;
        mock.reply::<Option<DomainStatusApi>, GetDomainStatusError>("get_domain_status", Ok(None));

        let client = mock.client(Arc::new(PrefixCipher));
        assert!(
            client
                .get_domain_status(&fqdn!("example.com"))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn get_domain_status_rejects_a_malformed_domain_from_the_canister() {
        let mock = Mock::start().await;
        mock.reply::<_, GetDomainStatusError>(
            "get_domain_status",
            Ok(Some(api_status(BAD_DOMAIN, RegistrationStatusApi::Expired))),
        );

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client
            .get_domain_status(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(
            matches!(err, RepositoryError::InternalError(_)),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("Failed to convert domain status"),
            "unexpected error: {err}"
        );
    }

    // ---------------------------------------------------------------------------------------
    // Canister / transport error mapping
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn canister_error_is_mapped_to_a_typed_repository_error() {
        let mock = Mock::start().await;
        mock.reply::<Option<DomainStatusApi>, _>(
            "get_domain_status",
            Err(GetDomainStatusError::Unauthorized),
        );

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client
            .get_domain_status(&fqdn!("example.com"))
            .await
            .unwrap_err();

        assert!(
            matches!(err, RepositoryError::Unauthorized),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn canister_internal_error_keeps_its_message() {
        let mock = Mock::start().await;
        mock.reply::<bool, _>(
            "has_next_task",
            Err(HasNextTaskError::InternalError("db is down".into())),
        );

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.has_next_task().await.unwrap_err();

        assert!(
            matches!(err, RepositoryError::InternalError(_)),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("db is down"),
            "lost message: {err}"
        );
    }

    #[tokio::test]
    async fn undecodable_reply_is_an_internal_error() {
        let mock = Mock::start().await;
        // A bare text instead of the expected `Result<bool, HasNextTaskError>`.
        mock.push(
            "has_next_task",
            Reply::Candid(Encode!(&"surprise").unwrap()),
        );

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.has_next_task().await.unwrap_err();

        assert!(
            err.to_string()
                .contains("Failed to decode has_next_task response"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn replica_rejection_is_an_internal_error() {
        let mock = Mock::start().await;
        mock.push("has_next_task", Reply::Reject("canister trapped".into()));

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.has_next_task().await.unwrap_err();

        assert!(
            matches!(err, RepositoryError::InternalError(_)),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string()
                .contains("Canister query has_next_task failed"),
            "unexpected error: {err}"
        );
        // The wrapper must not swallow the cause: the canister's reject message survives.
        assert!(
            err.to_string().contains("canister trapped"),
            "lost the rejection message: {err}"
        );
    }

    #[tokio::test]
    async fn http_failure_is_an_internal_error() {
        let mock = Mock::start().await;
        mock.push(
            "has_next_task",
            Reply::Status(StatusCode::INTERNAL_SERVER_ERROR),
        );

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.has_next_task().await.unwrap_err();

        assert!(
            err.to_string()
                .contains("Canister query has_next_task failed"),
            "unexpected error: {err}"
        );
        // The wrapper must not swallow the cause: the HTTP status survives.
        assert!(
            err.to_string().contains("500"),
            "lost the HTTP status: {err}"
        );
    }

    #[tokio::test]
    async fn non_cbor_response_is_an_internal_error() {
        let mock = Mock::start().await;
        mock.push("has_next_task", Reply::NotCbor);

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.has_next_task().await.unwrap_err();

        assert!(
            err.to_string()
                .contains("Canister query has_next_task failed"),
            "unexpected error: {err}"
        );
        // The wrapper must not swallow the cause: this failure is distinguishable from the
        // HTTP-level one above because the underlying decoding error is carried along.
        assert!(
            err.to_string().to_lowercase().contains("cbor"),
            "lost the decoding cause: {err}"
        );
    }

    // ---------------------------------------------------------------------------------------
    // has_next_task / get_last_change_time
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn has_next_task_returns_the_canister_value() {
        let mock = Mock::start().await;
        mock.reply::<bool, HasNextTaskError>("has_next_task", Ok(true));
        mock.reply::<bool, HasNextTaskError>("has_next_task", Ok(false));

        let client = mock.client(Arc::new(PrefixCipher));
        assert!(client.has_next_task().await.unwrap());
        assert!(!client.has_next_task().await.unwrap());

        let state = mock.state();
        assert_eq!(state.methods(), ["has_next_task", "has_next_task"]);
        // The method takes no arguments, so a Candid-encoded unit is sent.
        state.arg::<()>(0);
    }

    #[tokio::test]
    async fn get_last_change_time_returns_the_canister_timestamp() {
        let mock = Mock::start().await;
        mock.reply::<u64, GetLastChangeTimeError>("get_last_change_time", Ok(12_345));

        let client = mock.client(Arc::new(PrefixCipher));
        assert_eq!(client.get_last_change_time().await.unwrap(), 12_345);

        let state = mock.state();
        assert_eq!(state.methods(), ["get_last_change_time"]);
        // Polled every few seconds by every gateway: an update would cost the canister cycles
        assert!(!state.calls[0].update, "must be a query, not an update");
    }

    #[tokio::test]
    async fn update_reply_signed_by_another_key_is_rejected() {
        let mock = Mock::start().await;
        mock.reply::<(), TryAddTaskError>("try_add_task", Ok(()));

        // The agent trusts a different root key than the one the mock signs with
        let client = client_at(&mock.url, Arc::new(PrefixCipher));
        let err = client
            .try_add_task(InputTask::new(
                TaskKind::Issue,
                fqdn!("example.com"),
                false,
                None,
            ))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("Canister update try_add_task failed"),
            "unexpected error: {err}"
        );
    }

    // ---------------------------------------------------------------------------------------
    // all_registrations
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn all_registrations_walks_all_pages_and_decrypts() {
        let mock = Mock::start().await;
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("a.example.com", "A")],
                Some("b.example.com".into()),
            )),
        );
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("b.example.com", "B")],
                None,
            )),
        );

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        let domains = client.all_registrations(false).await.unwrap();

        assert_eq!(domains.len(), 2);
        assert_eq!(domains[0].domain, fqdn!("a.example.com"));
        assert_eq!(domains[0].canister_id, principal!("aaaaa-aa"));
        assert_eq!(domains[0].cert, b"CERT-A");
        assert_eq!(domains[0].priv_key, b"KEY-A");
        assert_eq!(domains[1].domain, fqdn!("b.example.com"));
        assert_eq!(domains[1].cert, b"CERT-B");
        assert_eq!(domains[1].priv_key, b"KEY-B");

        let state = mock.state();
        assert_eq!(
            state.methods(),
            ["list_certificates_page", "list_certificates_page"]
        );
        assert!(!state.calls[0].update, "use_update=false must query");

        // First page starts at the beginning, the second continues from `next_key`.
        let first = state.arg::<ListCertificatesPageInput>(0);
        assert_eq!(first.start_key, None);
        assert_eq!(first.limit, None);
        let second = state.arg::<ListCertificatesPageInput>(1);
        assert_eq!(second.start_key, Some("b.example.com".into()));
        assert_eq!(second.limit, None);
    }

    #[tokio::test]
    async fn all_registrations_with_use_update_hits_the_update_endpoint() {
        let mock = Mock::start().await;

        let client = mock.client(Arc::new(PrefixCipher));
        // Update calls cannot be served by the mock, so this fails - but only after the
        // request has been recorded, which is what we assert on.
        let err = client.all_registrations(true).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("Canister update list_certificates_page failed"),
            "unexpected error: {err}"
        );
        // The wrapper must not swallow the cause of a failed update either.
        assert!(
            err.to_string().contains("400"),
            "lost the HTTP status: {err}"
        );

        let state = mock.state();
        assert_eq!(state.methods(), ["list_certificates_page"]);
        assert!(state.calls[0].update, "use_update=true must be an update");
        assert_eq!(state.calls[0].canister, CANISTER_ID);
        assert_eq!(state.arg::<ListCertificatesPageInput>(0).start_key, None);
    }

    #[tokio::test]
    async fn all_registrations_without_update_fails_closed_unless_plain_queries_are_allowed() {
        for mode in [ReadMode::Unknown, ReadMode::Certified] {
            let mock = Mock::start().await;
            mock.reply::<_, ListCertificatesPageError>(
                "list_certificates_page",
                Ok(CertificatesPage::new(
                    vec![api_domain("a.example.com", "A")],
                    None,
                )),
            );

            let client = mock.client(Arc::new(PrefixCipher));
            set_mode(&client, mode);
            let err = client.all_registrations(false).await.unwrap_err();
            assert!(
                err.to_string().contains("plain queries aren't allowed"),
                "unexpected error ({mode:?}): {err}"
            );
            assert!(mock.state().calls.is_empty(), "{mode:?}: no query is sent");
        }
    }

    #[tokio::test]
    async fn plain_registrations_are_checked_once_decrypted() {
        let mock = Mock::start().await;
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("a.example.com", "A")],
                None,
            )),
        );
        // The canister serves certified queries by the time the proof is renewed
        mock.metadata(Some(Some(b"1")));

        // The proof that allows plain queries expires while the (last) page is decrypted
        let client = mock.client(Arc::new(SlowCipher));
        authorize_plain_queries(&client);
        client
            .plain_queries_until
            .store(now_ns() + 100_000_000, Ordering::SeqCst);

        let err = client.all_registrations(false).await.unwrap_err();
        assert!(
            format!("{err:?}").contains("expired during the download"),
            "unexpected error: {err:?}"
        );
        assert_eq!(client.read_mode(), ReadMode::Certified);
    }

    // Holds a transition open on purpose, while the download runs on another thread
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_registrations_are_taken_as_one_transition() {
        let mock = Mock::start().await;
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("a.example.com", "A")],
                None,
            )),
        );

        let decrypted = Arc::new(AtomicBool::new(false));
        let client = Arc::new(mock.client(Arc::new(SignalingCipher(decrypted.clone()))));
        authorize_plain_queries(&client);

        // A transition is in progress while the (last) page is decrypted, and finds that the
        // canister serves certified queries: the page isn't taken
        let transition = client.transition();
        let download = tokio::spawn({
            let client = client.clone();
            async move { client.all_registrations(false).await }
        });
        while !decrypted.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(10)).await;
        }
        sleep(Duration::from_millis(100)).await;
        assert!(
            !download.is_finished(),
            "the page is taken during the transition"
        );
        client.set_read_mode(&transition, ReadMode::Certified);
        drop(transition);

        let err = download.await.unwrap().unwrap_err();
        assert!(
            format!("{err:?}").contains("aren't allowed anymore"),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn all_registrations_propagates_decryption_failures() {
        let mock = Mock::start().await;
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("a.example.com", "A")],
                None,
            )),
        );

        let client = mock.client(Arc::new(FailingCipher));
        authorize_plain_queries(&client);
        let err = client.all_registrations(false).await.unwrap_err();

        assert!(
            err.to_string().contains("Failed to decrypt data"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn all_registrations_rejects_a_malformed_domain() {
        let mock = Mock::start().await;
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain(BAD_DOMAIN, "A")],
                None,
            )),
        );

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        let err = client.all_registrations(false).await.unwrap_err();

        assert!(
            err.to_string()
                .contains("Failed to convert RegisteredDomain"),
            "unexpected error: {err}"
        );
    }

    // ---------------------------------------------------------------------------------------
    // fetch_next_task
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn fetch_next_task_skips_the_update_when_nothing_is_pending() {
        let mock = Mock::start().await;
        mock.reply::<bool, HasNextTaskError>("has_next_task", Ok(false));

        let client = mock.client(Arc::new(PrefixCipher));
        assert!(client.fetch_next_task().await.unwrap().is_none());

        // No update call must be made when there is no task.
        assert_eq!(mock.methods(), ["has_next_task"]);
    }

    #[tokio::test]
    async fn fetch_next_task_issues_an_update_when_a_task_is_pending() {
        let mock = Mock::start().await;
        mock.reply::<bool, HasNextTaskError>("has_next_task", Ok(true));

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.fetch_next_task().await.unwrap_err();
        assert!(
            err.to_string()
                .contains("Canister update fetch_next_task failed"),
            "unexpected error: {err}"
        );

        let state = mock.state();
        assert_eq!(state.methods(), ["has_next_task", "fetch_next_task"]);
        assert!(!state.calls[0].update);
        assert!(state.calls[1].update, "fetch_next_task must be an update");
    }

    // ---------------------------------------------------------------------------------------
    // submit_task_result
    // ---------------------------------------------------------------------------------------

    fn issue_result() -> TaskResult {
        TaskResult::success(
            fqdn!("example.com"),
            TaskOutput::Issue(IssueCertificateOutput::new(
                principal!("aaaaa-aa"),
                b"CERT".to_vec(),
                b"KEY".to_vec(),
                1,
                2,
            )),
            99,
            TaskKind::Renew,
        )
        .with_duration(Duration::from_secs(42))
    }

    #[tokio::test]
    async fn submit_task_result_encrypts_certificate_and_key() {
        let mock = Mock::start().await;

        let client = mock.client(Arc::new(PrefixCipher));
        // The update itself cannot succeed against the mock; we assert on what was sent.
        let err = client.submit_task_result(issue_result()).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("Canister update submit_task_result failed"),
            "unexpected error: {err}"
        );

        let state = mock.state();
        assert_eq!(state.methods(), ["submit_task_result"]);
        assert!(state.calls[0].update);

        let sent = state.arg::<TaskResultApi>(0);
        assert_eq!(sent.domain, "example.com");
        assert_eq!(sent.task_id, 99);
        assert_eq!(sent.task_kind, TaskKindApi::Renew);
        assert_eq!(sent.duration_secs, 42);

        let TaskOutcomeApi::Success(TaskOutputApi::Issue(issued)) = sent.outcome else {
            panic!("expected a successful issuance outcome");
        };
        assert_eq!(issued.enc_cert, enc(FIELD_CERT, "example.com", b"CERT"));
        assert_eq!(
            issued.enc_priv_key,
            enc(FIELD_PRIV_KEY, "example.com", b"KEY")
        );
        assert_eq!(issued.canister_id, principal!("aaaaa-aa"));
        assert_eq!(issued.not_before, 1);
        assert_eq!(issued.not_after, 2);
    }

    #[tokio::test]
    async fn submit_task_result_reports_which_field_failed_to_encrypt() {
        let mock = Mock::start().await;

        let client = mock.client(Arc::new(FailingCipher));
        let err = client.submit_task_result(issue_result()).await.unwrap_err();

        assert!(
            matches!(err, RepositoryError::InternalError(_)),
            "unexpected error: {err}"
        );
        // The certificate is encrypted first, so it is the field that is reported.
        assert!(
            err.to_string().contains("Failed to encrypt cert"),
            "unexpected error: {err}"
        );
        // Nothing must be sent to the canister if encryption failed.
        assert!(mock.methods().is_empty());
    }

    #[tokio::test]
    async fn submit_task_result_does_not_encrypt_non_issue_outcomes() {
        let mock = Mock::start().await;

        // A failing cipher must not matter: there is nothing to encrypt in a failure result.
        let client = mock.client(Arc::new(FailingCipher));
        let err = client
            .submit_task_result(
                TaskResult::failure(
                    fqdn!("example.com"),
                    TaskFailReason::RateLimited,
                    7,
                    TaskKind::Delete,
                )
                .with_duration(Duration::from_secs(3)),
            )
            .await
            .unwrap_err();

        assert!(
            err.to_string()
                .contains("Canister update submit_task_result failed"),
            "unexpected error: {err}"
        );

        let state = mock.state();
        let sent = state.arg::<TaskResultApi>(0);
        assert_eq!(sent.task_kind, TaskKindApi::Delete);
        assert_eq!(sent.task_id, 7);
        assert_eq!(sent.duration_secs, 3);
        assert!(
            matches!(sent.outcome, TaskOutcomeApi::Failure(_)),
            "unexpected outcome: {:?}",
            sent.outcome
        );
    }

    // ---------------------------------------------------------------------------------------
    // try_add_task
    // ---------------------------------------------------------------------------------------

    #[tokio::test]
    async fn try_add_task_sends_the_converted_task() {
        let mock = Mock::start().await;

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client
            .try_add_task(InputTask::new(
                TaskKind::Issue,
                fqdn!("example.com"),
                true,
                Some(principal!("aaaaa-aa")),
            ))
            .await
            .unwrap_err();

        assert!(
            err.to_string()
                .contains("Canister update try_add_task failed"),
            "unexpected error: {err}"
        );

        let state = mock.state();
        assert_eq!(state.methods(), ["try_add_task"]);
        assert!(state.calls[0].update);

        let sent = state.arg::<InputTaskApi>(0);
        assert_eq!(sent.kind, TaskKindApi::Issue);
        assert_eq!(sent.domain, "example.com");
        assert_eq!(sent.wildcard, Some(true));
        assert_eq!(sent.canister_id, Some(principal!("aaaaa-aa")));
    }

    // ---------------------------------------------------------------------------------------
    // Caching
    // ---------------------------------------------------------------------------------------

    /// Makes the client use plain queries, as a recent proof that the canister serves no certified
    /// ones does (see `refresh`)
    /// Changes the read mode as another caller does (see `CanisterClient::set_read_mode`)
    fn set_mode(client: &CanisterClient, mode: ReadMode) {
        client.set_read_mode(&client.transition(), mode);
    }

    fn authorize_plain_queries(client: &CanisterClient) {
        set_mode(client, ReadMode::PlainQueries);
        client
            .plain_queries_until
            .store(now_ns() + 60_000_000_000, Ordering::SeqCst);
    }

    /// Programs a `get_last_change_time` + single-page `list_certificates_page` pair.
    fn program_refresh(mock: &Mock, timestamp: u64) {
        mock.reply::<u64, GetLastChangeTimeError>("get_last_change_time", Ok(timestamp));
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("a.example.com", "A")],
                None,
            )),
        );
    }

    #[tokio::test]
    async fn update_cache_fills_both_caches_using_queries() {
        let mock = Mock::start().await;
        program_refresh(&mock, 555);

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        assert!(client.get_certificates().await.unwrap().is_empty());
        assert!(client.get_custom_domains().await.unwrap().is_empty());

        client.update_cache(None).await.unwrap();

        // The certificate cache holds the decrypted cert followed by the private key.
        assert_eq!(
            client.get_certificates().await.unwrap(),
            vec![Pem(b"CERT-AKEY-A".to_vec())]
        );
        assert_eq!(
            client.get_custom_domains().await.unwrap(),
            vec![CustomDomain {
                name: fqdn!("a.example.com"),
                canister_id: principal!("aaaaa-aa"),
                timestamp: 0,
                priority: 7,
                flags: Some(DomainFlags::new([FLAG_TEST])),
            }]
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 555);

        let state = mock.state();
        assert_eq!(
            state.methods(),
            ["get_last_change_time", "list_certificates_page"]
        );
        assert!(!state.calls.iter().any(|x| x.update), "must be queries");
    }

    #[tokio::test]
    async fn update_cache_uses_the_supplied_timestamp_without_probing() {
        let mock = Mock::start().await;
        program_refresh(&mock, 555);

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        client.update_cache(Some(77)).await.unwrap();

        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 77);
        assert_eq!(mock.methods(), ["list_certificates_page"]);
        assert!(!mock.state().calls[0].update);
    }

    #[tokio::test]
    async fn all_registrations_rejects_blobs_of_another_record() {
        // Certificate & key of `a.example.com` attached to another domain
        let mut forged = api_domain("a.example.com", "A");
        forged.domain = "b.example.com".into();
        // Certificate & key swapped within the same record
        let mut swapped = api_domain("a.example.com", "A");
        std::mem::swap(&mut swapped.enc_cert, &mut swapped.enc_priv_key);

        for reg in [forged, swapped] {
            let mock = Mock::start().await;
            mock.reply::<_, ListCertificatesPageError>(
                "list_certificates_page",
                Ok(CertificatesPage::new(vec![reg], None)),
            );

            let client = mock.client(Arc::new(PrefixCipher));
            authorize_plain_queries(&client);
            let err = client.all_registrations(false).await.unwrap_err();
            assert!(
                err.to_string().contains("Failed to decrypt data"),
                "unexpected error: {err}"
            );
        }
    }

    #[tokio::test]
    async fn all_registrations_stops_after_max_pages() {
        let mock = Mock::start().await;
        for i in 0..MAX_PAGES {
            mock.reply::<_, ListCertificatesPageError>(
                "list_certificates_page",
                Ok(CertificatesPage::new(
                    vec![],
                    Some(format!("{i}.example.com")),
                )),
            );
        }

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        let err = client.all_registrations(false).await.unwrap_err();
        assert!(
            err.to_string().contains("Too many pages"),
            "unexpected error: {err}"
        );
        assert_eq!(mock.methods().len(), MAX_PAGES);
    }

    #[tokio::test]
    async fn all_registrations_rejects_a_page_that_does_not_move_forward() {
        // The second page doesn't continue past its start key, so the listing would repeat
        // the same page
        let mock = Mock::start().await;
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("a.example.com", "A")],
                Some("b.example.com".into()),
            )),
        );
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(vec![], Some("b.example.com".into()))),
        );

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        let err = client.all_registrations(false).await.unwrap_err();
        assert!(
            err.to_string().contains("which is not after it"),
            "unexpected error: {err}"
        );
        assert_eq!(mock.methods().len(), 2);
    }

    #[test]
    fn check_page_order_accepts_only_forward_pages() {
        let reg = |d: &str| api_domain(d, "X");
        let (a, b, c) = ("a.example.com", "b.example.com", "c.example.com");

        // Valid pages, including an empty one that only moves the start forward
        assert!(check_page_order(None, &[reg(a), reg(b)], Some(c)).is_ok());
        assert!(check_page_order(Some(b), &[reg(b), reg(c)], None).is_ok());
        assert!(check_page_order(Some(a), &[], Some(b)).is_ok());
        assert!(check_page_order(None, &[], None).is_ok());

        // `next_key` not after the start
        assert!(check_page_order(Some(b), &[], Some(b)).is_err());
        assert!(check_page_order(Some(b), &[], Some(a)).is_err());
        // Items before the start, repeated, unsorted or at/after `next_key`
        assert!(check_page_order(Some(b), &[reg(a)], None).is_err());
        assert!(check_page_order(None, &[reg(a), reg(a)], None).is_err());
        assert!(check_page_order(None, &[reg(b), reg(a)], None).is_err());
        assert!(check_page_order(None, &[reg(a), reg(c)], Some(c)).is_err());
        assert!(check_page_order(None, &[reg(c)], Some(b)).is_err());
    }

    #[tokio::test]
    async fn all_registrations_stops_at_max_registrations() {
        const PER_PAGE: usize = 300;
        let pages = MAX_REGISTRATIONS / PER_PAGE + 1;
        assert!(pages <= MAX_PAGES);

        let mock = Mock::start().await;
        let key = |i: usize| format!("d{i:06}.example.com");
        for p in 0..pages {
            let items = (p * PER_PAGE..(p + 1) * PER_PAGE)
                .map(|i| api_domain(&key(i), "X"))
                .collect();
            mock.reply::<_, ListCertificatesPageError>(
                "list_certificates_page",
                Ok(CertificatesPage::new(items, Some(key((p + 1) * PER_PAGE)))),
            );
        }

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        let err = client.all_registrations(false).await.unwrap_err();
        assert!(
            err.to_string().contains("Too many registrations"),
            "unexpected error: {err}"
        );
        assert_eq!(mock.methods().len(), pages);
    }

    #[tokio::test]
    async fn failed_refresh_leaves_the_cache_intact() {
        let mock = Mock::start().await;
        program_refresh(&mock, 555);

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        client.update_cache(None).await.unwrap();

        // Only the timestamp is programmed this time, so fetching the pages fails.
        mock.reply::<u64, GetLastChangeTimeError>("get_last_change_time", Ok(999));
        let err = client.update_cache(None).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("unable to fetch registrations data"),
            "unexpected error: {err:#}"
        );

        assert_eq!(
            client.get_certificates().await.unwrap(),
            vec![Pem(b"CERT-AKEY-A".to_vec())]
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 555);
    }

    #[tokio::test]
    async fn conditional_update_skips_the_fetch_when_nothing_changed() {
        let mock = Mock::start().await;
        mock.reply::<u64, GetLastChangeTimeError>("get_last_change_time", Ok(42));

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        client.last_change_time.store(42, Ordering::SeqCst);

        client.update_cache_conditional().await.unwrap();

        let state = mock.state();
        assert_eq!(state.methods(), ["get_last_change_time"]);
        assert!(!state.calls[0].update, "the change probe must be a query");
        assert!(client.get_certificates().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn conditional_update_refetches_when_the_timestamp_moved() {
        let mock = Mock::start().await;
        program_refresh(&mock, 43);

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        client.last_change_time.store(42, Ordering::SeqCst);

        client.update_cache_conditional().await.unwrap();

        let state = mock.state();
        assert_eq!(
            state.methods(),
            ["get_last_change_time", "list_certificates_page"]
        );
        assert!(!state.calls.iter().any(|x| x.update), "must be queries");
        assert_eq!(
            client.get_certificates().await.unwrap(),
            vec![Pem(b"CERT-AKEY-A".to_vec())]
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 43);
    }

    #[tokio::test]
    async fn conditional_update_keeps_the_timestamp_when_the_refresh_fails() {
        let mock = Mock::start().await;
        mock.reply::<u64, GetLastChangeTimeError>("get_last_change_time", Ok(43));

        let client = mock.client(Arc::new(PrefixCipher));
        authorize_plain_queries(&client);
        client.last_change_time.store(42, Ordering::SeqCst);

        let err = client.update_cache_conditional().await.unwrap_err();
        assert!(
            format!("{err:#}").contains("unable to fetch registrations data"),
            "unexpected error: {err:#}"
        );
        // The cached timestamp must only advance after a successful refresh.
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 42);
    }

    // ---------------------------------------------------------------------------------------
    // Certified queries
    // ---------------------------------------------------------------------------------------

    use ic_custom_domains_canister_api::certification::{
        CertifiedListing, encode_tree, registration_hash,
    };

    /// The certified registrations that a canister serves
    struct FakeCanister {
        records: Vec<RegisteredDomainApi>,
        listing: CertifiedListing,
        last_change: u64,
        /// Records per page
        page_size: usize,
        /// Age of the data certificates it serves
        certificate_age: Duration,
        /// Time (ns) of the data certificates it serves, rather than by their age
        certificate_time: Option<u64>,
        /// Canister whose certified data its certificates hold
        certified_canister: Principal,
    }

    impl FakeCanister {
        fn new(domains: &[&str], last_change: u64) -> Self {
            let mut records = domains.iter().map(|d| api_domain(d, d)).collect::<Vec<_>>();
            records.sort_by(|a, b| a.domain.cmp(&b.domain));

            let mut listing = CertifiedListing::new();
            for r in &records {
                listing.upsert(&r.domain, registration_hash(r));
            }

            Self {
                records,
                listing,
                last_change,
                page_size: 2,
                certificate_age: Duration::ZERO,
                certificate_time: None,
                certified_canister: principal!(CANISTER_ID),
            }
        }

        fn root(&self) -> [u8; 32] {
            self.listing.root()
        }

        fn certificate(&self) -> Vec<u8> {
            self.certificate_of(self.listing.certified_data(self.last_change))
        }

        /// A data certificate of `certified_data`, as it serves them
        fn certificate_of(&self, certified_data: [u8; 32]) -> Vec<u8> {
            let time = self
                .certificate_time
                .unwrap_or_else(|| now_ns() - self.certificate_age.as_nanos() as u64);
            let tree = fork(
                label(
                    "canister",
                    label(
                        self.certified_canister.as_slice().to_vec(),
                        label("certified_data", leaf(certified_data.to_vec())),
                    ),
                ),
                label("time", leaf(leb128(time))),
            );
            serde_cbor_2::to_vec(&sign(tree)).unwrap()
        }

        fn state(&self) -> CertifiedListingState {
            CertifiedListingState {
                last_change: self.last_change,
                certificate: self.certificate(),
                witness: encode_tree(&self.listing.state_witness(self.last_change)),
            }
        }

        fn page(&self, start: Option<&str>) -> CertifiedCertificatesPage {
            let mut from = self
                .records
                .iter()
                .filter(|r| start.is_none_or(|s| r.domain.as_str() >= s));
            let items = from
                .by_ref()
                .take(self.page_size)
                .cloned()
                .collect::<Vec<_>>();
            let next_key = from.next().map(|r| r.domain.clone());
            let witness = self.listing.page_witness(
                start,
                items.last().map(|r| r.domain.as_str()),
                next_key.as_deref(),
                self.last_change,
            );

            CertifiedCertificatesPage {
                items,
                next_key,
                last_change: self.last_change,
                certificate: self.certificate(),
                witness: encode_tree(&witness),
            }
        }

        /// Programs the mock to serve the state, then every page in order
        fn program(&self, mock: &Mock) {
            mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(self.state()));
            self.program_pages(mock);
        }

        fn program_pages(&self, mock: &Mock) {
            let mut start = None;
            loop {
                let page = self.page(start.as_deref());
                let next = page.next_key.clone();
                mock.reply::<_, CertifiedListingError>(
                    "list_certificates_page_certified",
                    Ok(page),
                );
                match next {
                    Some(next) => start = Some(next),
                    None => return,
                }
            }
        }
    }

    const DOMAINS: &[&str] = &["a.example.com", "b.example.com", "c.example.com"];

    fn cached_certs(client: &CanisterClient) -> Vec<Pem> {
        client.certificates.load().as_ref().clone()
    }

    fn certs_of(domains: &[&str]) -> Vec<Pem> {
        let mut domains = domains.to_vec();
        domains.sort_unstable();
        domains
            .iter()
            .map(|d| Pem(format!("CERT-{d}KEY-{d}").into_bytes()))
            .collect()
    }

    fn count(mock: &Mock, method: &str) -> usize {
        mock.methods().iter().filter(|m| *m == method).count()
    }

    /// A client that read `canister` with certified queries
    async fn certified_client(mock: &Mock, canister: &FakeCanister) -> CanisterClient {
        mock.metadata(Some(Some(b"1")));
        canister.program(mock);

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        client
    }

    #[tokio::test]
    async fn certified_refresh_fills_the_caches_with_queries() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = certified_client(&mock, &canister).await;

        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(client.get_custom_domains().await.unwrap().len(), 3);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&canister.root())
        );

        let state = mock.state();
        assert_eq!(
            state.methods(),
            [
                "read_state",
                "get_certified_listing_state",
                "list_certificates_page_certified",
                "list_certificates_page_certified"
            ]
        );
        assert!(!state.calls.iter().any(|x| x.update), "must be queries");

        // Full pages are requested, each from the previous one's next key
        let input = state.arg::<ListCertificatesPageInput>(3);
        assert_eq!(input.start_key.as_deref(), Some("c.example.com"));
        assert_eq!(input.limit, Some(MAX_PAGE_LIMIT));
    }

    #[tokio::test]
    async fn certified_poll_skips_an_unchanged_state() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = certified_client(&mock, &canister).await;

        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(canister.state()));
        client.refresh(false).await.unwrap();
        assert_eq!(count(&mock, "get_certified_listing_state"), 2);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 2);
        // The metadata is not checked again once certified queries were found
        assert_eq!(count(&mock, "read_state"), 1);
    }

    #[tokio::test]
    async fn a_certified_state_too_costly_to_decode_is_retried() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = certified_client(&mock, &canister).await;
        let before = count(&mock, "get_certified_listing_state");

        // A reply that would take unbounded work to decode (from a malicious replica), then
        // a valid one
        mock.push(
            "get_certified_listing_state",
            Reply::Candid(state_with_vec_null(1 << 50)),
        );
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(canister.state()));
        assert_eq!(
            client.get_certified_state().await.unwrap(),
            (500, canister.root())
        );
        assert_eq!(count(&mock, "get_certified_listing_state"), before + 2);
    }

    #[tokio::test]
    async fn certified_registrations_not_ready_for_long_rearm_the_timers() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let mut client = certified_client(&mock, &canister).await;
        // Long enough that asking the canister to set its timers and the next poll (with the
        // verification of its certificates) always fit into it, also on slow CI runners
        client.not_ready_rearm_after = Duration::from_secs(2);
        let longer = client.not_ready_rearm_after + Duration::from_millis(100);

        // Answers `NotReady` with `certificate` to every attempt of a poll
        let not_ready = |mock: &Mock, certificate: &[u8]| {
            for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
                mock.reply::<CertifiedListingState, _>(
                    "get_certified_listing_state",
                    Err(CertifiedListingError::NotReady(certificate.to_vec())),
                );
            }
        };
        let rearms = |mock: &Mock| {
            mock.state()
                .calls
                .iter()
                .filter(|x| x.method == "rearm_timers" && x.update)
                .count()
        };
        let building = || canister.certificate_of(BUILDING_CERTIFIED_DATA);

        // Answers that a replica could forge don't count, however long they last: without a
        // valid certificate, or with one that certifies no build
        for certificate in [b"forged".to_vec(), canister.certificate()] {
            not_ready(&mock, &certificate);
            assert!(client.get_certified_state().await.is_err());
            sleep(longer).await;
            not_ready(&mock, &certificate);
            assert!(client.get_certified_state().await.is_err());
            assert_eq!(rearms(&mock), 0);
        }

        // Certified as not ready for a while yet: nothing else is called
        not_ready(&mock, &building());
        assert!(client.get_certified_state().await.is_err());
        assert_eq!(rearms(&mock), 0);

        // Not ready for long: the canister is asked to set its timers again
        sleep(longer).await;
        not_ready(&mock, &building());
        mock.reply::<(), RearmTimersError>("rearm_timers", Ok(()));
        assert!(client.get_certified_state().await.is_err());
        assert_eq!(rearms(&mock), 1);

        // At most that often
        not_ready(&mock, &building());
        assert!(client.get_certified_state().await.is_err());
        assert_eq!(rearms(&mock), 1);

        // A verified state ends it: it takes as long again
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(canister.state()));
        client.get_certified_state().await.unwrap();
        sleep(longer).await;
        not_ready(&mock, &building());
        assert!(client.get_certified_state().await.is_err());
        assert_eq!(rearms(&mock), 1);

        // Other errors don't count
        sleep(longer).await;
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<CertifiedListingState, _>(
                "get_certified_listing_state",
                Err(CertifiedListingError::InternalError("forged".into())),
            );
        }
        assert!(client.get_certified_state().await.is_err());
        assert_eq!(rearms(&mock), 1);
    }

    #[tokio::test]
    async fn periodic_refresh_downloads_changes_and_resyncs_rarely() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let mut client = certified_client(&mock, &canister).await;

        // The certified state didn't change: nothing to download
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(canister.state()));
        client.refresh(true).await.unwrap();
        assert_eq!(count(&mock, "get_certified_listing_state"), 2);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 2);

        // It did: the registrations are downloaded
        let changed = FakeCanister::new(&DOMAINS[..2], 600);
        changed.program(&mock);
        client.refresh(true).await.unwrap();
        assert_eq!(count(&mock, "list_certificates_page_certified"), 3);
        assert_eq!(cached_certs(&client), certs_of(&DOMAINS[..2]));

        // Once a resync is due, they are downloaded although nothing changed
        client.certified_resync_interval = Duration::ZERO;
        changed.program(&mock);
        client.refresh(true).await.unwrap();
        assert_eq!(count(&mock, "list_certificates_page_certified"), 4);
        assert_eq!(cached_certs(&client), certs_of(&DOMAINS[..2]));

        // But never by a poll
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        client.refresh(false).await.unwrap();
        assert_eq!(count(&mock, "list_certificates_page_certified"), 4);
    }

    #[tokio::test]
    async fn certified_poll_downloads_a_changed_state() {
        let mock = Mock::start().await;
        let client = certified_client(&mock, &FakeCanister::new(DOMAINS, 500)).await;

        // Same last change time but other registrations: the root tells them apart
        let changed = FakeCanister::new(&DOMAINS[..2], 500);
        changed.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), certs_of(&DOMAINS[..2]));
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&changed.root())
        );
    }

    #[tokio::test]
    async fn forged_pages_are_retried_and_never_cached() {
        let mock = Mock::start().await;
        mock.metadata(Some(Some(b"1")));
        let canister = FakeCanister::new(DOMAINS, 500);

        // The first page comes from a replica that dropped a registration, its retry doesn't
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(canister.state()));
        let mut forged = canister.page(None);
        forged.items.remove(0);
        mock.reply::<_, CertifiedListingError>("list_certificates_page_certified", Ok(forged));
        canister.program_pages(&mock);

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));

        // Only forged pages: the refresh fails and the cache keeps its content
        let changed = FakeCanister::new(&DOMAINS[..1], 600);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            let mut forged = changed.page(None);
            forged.items[0].canister_id = principal!(CANISTER_ID);
            mock.reply::<_, CertifiedListingError>("list_certificates_page_certified", Ok(forged));
        }

        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("no verified page"),
            "unexpected error: {err:#}"
        );
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);
    }

    #[tokio::test]
    async fn certificates_that_dont_verify_are_rejected() {
        for case in ["too old", "of another canister", "of another subnet"] {
            let mock = Mock::start().await;
            let mut canister = FakeCanister::new(DOMAINS, 500);
            match case {
                // The agent takes certificates up to its `ingress_expiry` (3 min) old
                "too old" => canister.certificate_age = Duration::from_secs(3600),
                "of another canister" => canister.certified_canister = principal!("aaaaa-aa"),
                _ => {}
            }
            for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
                mock.reply::<_, CertifiedListingError>(
                    "get_certified_listing_state",
                    Ok(canister.state()),
                );
            }

            let client = if case == "of another subnet" {
                // Trusts the mainnet root key rather than the one the mock signs with
                client_at(&mock.url, Arc::new(PrefixCipher))
            } else {
                mock.client(Arc::new(PrefixCipher))
            };
            set_mode(&client, ReadMode::Certified);

            let err = client.refresh(false).await.unwrap_err();
            assert!(
                format!("{err:#}").contains("no verified certified state"),
                "{case}: unexpected error: {err:#}"
            );
            assert!(cached_certs(&client).is_empty(), "{case}");
            assert_eq!(count(&mock, "list_certificates_page_certified"), 0);
        }
    }

    #[tokio::test]
    async fn a_download_across_two_states_is_restarted() {
        let mock = Mock::start().await;
        mock.metadata(Some(Some(b"1")));
        let before = FakeCanister::new(DOMAINS, 500);
        let after = FakeCanister::new(&[DOMAINS, &["d.example.com"]].concat(), 600);

        // The state is verified before a change, the first page comes from before it, the
        // second from after it
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(before.state()));
        mock.reply::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(before.page(None)),
        );
        mock.reply::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(after.page(Some("c.example.com"))),
        );
        after.program_pages(&mock);

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();

        // Only the registrations of one state are cached
        assert_eq!(
            cached_certs(&client),
            certs_of(&[DOMAINS, &["d.example.com"]].concat())
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 600);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 4);
    }

    #[tokio::test]
    async fn pages_older_than_the_verified_state_are_retried() {
        let mock = Mock::start().await;
        mock.metadata(Some(Some(b"1")));
        let older = FakeCanister::new(&DOMAINS[..1], 500);
        let current = FakeCanister::new(DOMAINS, 600);

        // The state is verified at 600, then a replica replays a (valid) page of 500
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(current.state()));
        mock.reply::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(older.page(None)),
        );
        current.program_pages(&mock);

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 600);

        // Only pages of older states: nothing is cached
        let newer = FakeCanister::new(&DOMAINS[..2], 700);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(newer.state()));
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<_, CertifiedListingError>(
                "list_certificates_page_certified",
                Ok(current.page(None)),
            );
        }

        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("older than 700"),
            "unexpected error: {err:#}"
        );
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 600);
    }

    #[tokio::test]
    async fn a_registry_that_keeps_changing_is_downloaded_across_states() {
        let mock = Mock::start().await;
        mock.metadata(Some(Some(b"1")));

        // States of 500 to 800, each with another last registration (on the second page)
        let states = (0..=CERTIFIED_DOWNLOAD_ATTEMPTS)
            .map(|i| {
                let last = format!("z{i}.example.com");
                let domains = [DOMAINS, &[last.as_str()]].concat();
                FakeCanister::new(&domains, 500 + 100 * i as u64)
            })
            .collect::<Vec<_>>();

        // Every download sees a change between its two pages
        mock.reply::<_, CertifiedListingError>(
            "get_certified_listing_state",
            Ok(states[0].state()),
        );
        for pair in states.windows(2) {
            mock.reply::<_, CertifiedListingError>(
                "list_certificates_page_certified",
                Ok(pair[0].page(None)),
            );
            mock.reply::<_, CertifiedListingError>(
                "list_certificates_page_certified",
                Ok(pair[1].page(Some("c.example.com"))),
            );
        }

        // The last download is taken although its pages come from two states...
        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        let last = &states[CERTIFIED_DOWNLOAD_ATTEMPTS];
        let last_domain = format!("z{CERTIFIED_DOWNLOAD_ATTEMPTS}.example.com");
        assert_eq!(
            cached_certs(&client),
            certs_of(&[DOMAINS, &[last_domain.as_str()]].concat())
        );
        assert_eq!(
            client.last_change_time.load(Ordering::SeqCst),
            last.last_change
        );
        assert!(client.certified_root.load().is_none());

        // ...so the next poll downloads the registrations again, although they didn't change
        last.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&last.root())
        );
        assert_eq!(
            count(&mock, "list_certificates_page_certified"),
            2 * CERTIFIED_DOWNLOAD_ATTEMPTS + 2
        );

        // And it's unchanged after that
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(last.state()));
        client.refresh(false).await.unwrap();
        assert_eq!(
            count(&mock, "list_certificates_page_certified"),
            2 * CERTIFIED_DOWNLOAD_ATTEMPTS + 2
        );
    }

    #[tokio::test]
    async fn plain_queries_need_a_recent_proof() {
        let mock = Mock::start().await;
        mock.metadata(Some(None));
        program_refresh(&mock, 555);
        let client = mock.client(Arc::new(PrefixCipher));

        // An absence proof that the agent takes, but not recent: e.g. replayed from before an
        // upgrade
        mock.metadata_time(Some(now_ns() - 120 * 1_000_000_000));
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("ago"),
            "unexpected error: {err:#}"
        );
        assert_eq!(client.read_mode(), ReadMode::Unknown);
        assert_eq!(count(&mock, "get_last_change_time"), 0);

        // A recent one allows plain queries...
        mock.metadata_time(None);
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);

        // ...until it isn't recent anymore: then a poll checks the metadata again (and uses
        // certified queries once the canister serves them)
        client.plain_queries_until.store(0, Ordering::SeqCst);
        mock.metadata(Some(Some(b"1")));
        // Read before the data certificates below are made, as in reality
        mock.metadata_time(Some(
            client.certified_reads_absent_at.load(Ordering::SeqCst) + 1,
        ));
        let canister = FakeCanister::new(DOMAINS, 600);
        canister.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(count(&mock, "read_state"), 3);
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
    }

    #[tokio::test]
    async fn a_restarted_download_takes_no_state_older_than_seen() {
        let mock = Mock::start().await;
        mock.metadata(Some(Some(b"1")));
        let before = FakeCanister::new(DOMAINS, 500);
        let after = FakeCanister::new(&[DOMAINS, &["d.example.com"]].concat(), 600);

        // A change between the pages restarts the download, after which a replica replays
        // (valid) pages of the older state
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(before.state()));
        mock.reply::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(before.page(None)),
        );
        mock.reply::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(after.page(Some("c.example.com"))),
        );
        before.program_pages(&mock);
        after.program_pages(&mock);

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();

        // The replayed pages are rejected and their queries retried: after the restart, the
        // download only takes pages of the newest state it saw
        assert_eq!(
            cached_certs(&client),
            certs_of(&[DOMAINS, &["d.example.com"]].concat())
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 600);
    }

    #[tokio::test]
    async fn a_downgrade_is_noticed_on_a_full_refresh() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = certified_client(&mock, &canister).await;

        // Downgraded to a version without certified queries: its certified data, kept across
        // the upgrade, still certifies the old registrations, which a replica may serve
        mock.metadata(Some(None));
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(canister.state()));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::Certified);

        // A full refresh checks the metadata, and uses plain queries then
        program_refresh(&mock, 555);
        client.refresh(true).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);
        assert!(client.certified_root.load().is_none());
    }

    /// Programs a change of the plain listing, downloaded in two pages, the second of which
    /// arrives after a delay, and makes the proof that allowed plain queries expire before it
    fn program_slow_plain_download(mock: &Mock, client: &CanisterClient, timestamp: u64) {
        mock.reply::<u64, GetLastChangeTimeError>("get_last_change_time", Ok(timestamp));
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("a.example.com", "B")],
                Some("b.example.com".into()),
            )),
        );
        mock.reply_slow::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("b.example.com", "B")],
                None,
            )),
            Duration::from_millis(500),
        );

        let deadline = now_ns() + 250_000_000;
        client.plain_queries_until.store(deadline, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn plain_downloads_renew_their_proof() {
        let mock = Mock::start().await;
        mock.metadata(Some(None));
        program_refresh(&mock, 555);

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        assert_eq!(count(&mock, "read_state"), 1);

        // The proof expires during the download, and a fresh one still allows plain queries:
        // the download goes on
        program_slow_plain_download(&mock, &client, 556);
        client.refresh(false).await.unwrap();
        assert_eq!(count(&mock, "read_state"), 2);
        assert_eq!(
            cached_certs(&client),
            vec![Pem(b"CERT-BKEY-B".to_vec()), Pem(b"CERT-BKEY-B".to_vec())]
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 556);

        // It expires again, and the canister was upgraded to serve certified queries in the
        // meantime: the download is discarded, as a replica could have forged its pages since
        program_slow_plain_download(&mock, &client, 557);
        mock.metadata(Some(Some(b"1")));
        mock.metadata_time(Some(
            client.certified_reads_absent_at.load(Ordering::SeqCst) + 1,
        ));
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("expired during the download"),
            "unexpected error: {err:#}"
        );
        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 556);
        assert_eq!(cached_certs(&client).len(), 2);
    }

    #[tokio::test]
    async fn a_verified_probe_raises_the_floor_even_if_its_download_fails() {
        let mock = Mock::start().await;
        let client = certified_client(&mock, &FakeCanister::new(DOMAINS, 500)).await;

        // A state of 700 is verified, but its pages can't be fetched
        let newest = FakeCanister::new(&DOMAINS[..1], 700);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(newest.state()));
        assert!(client.refresh(false).await.is_err());
        let pages = count(&mock, "list_certificates_page_certified");

        // A (valid) state of 600 replayed later is older than one already verified: nothing is
        // downloaded
        let replayed = FakeCanister::new(&DOMAINS[..2], 600);
        replayed.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);
        assert_eq!(count(&mock, "list_certificates_page_certified"), pages);
    }

    #[tokio::test]
    async fn certified_queries_older_than_a_certified_absence_are_replays() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = certified_client(&mock, &canister).await;

        // Downgraded: a full refresh finds its metadata absent and uses plain queries
        mock.metadata(Some(None));
        program_refresh(&mock, 555);
        client.refresh(true).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        let absent = client.certified_reads_absent_at.load(Ordering::SeqCst);

        // A (valid) proof of certified queries from before the downgrade is a replay
        mock.metadata(Some(Some(b"1")));
        mock.metadata_time(Some(absent - 5_000_000_000));
        let states = count(&mock, "get_certified_listing_state");
        let err = client.refresh(true).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("their absence was already certified"),
            "unexpected error: {err:#}"
        );
        assert_eq!(count(&mock, "get_certified_listing_state"), states);
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);

        // And so is certified data of from before it, as the canister keeps it, even with a
        // newer proof
        mock.metadata_time(Some(absent + 1));
        let mut stale = FakeCanister::new(DOMAINS, 500);
        stale.certificate_age = Duration::from_secs(10);
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<_, CertifiedListingError>(
                "get_certified_listing_state",
                Ok(stale.state()),
            );
        }
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("their absence was already certified"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            count(&mock, "get_certified_listing_state"),
            states + CERTIFIED_QUERY_ATTEMPTS,
            "the data certificates are checked"
        );
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);
    }

    #[tokio::test]
    async fn a_plain_download_is_discarded_if_another_caller_changes_the_mode() {
        let mock = Mock::start().await;
        mock.metadata(Some(None));
        program_refresh(&mock, 555);

        let client = Arc::new(mock.client(Arc::new(PrefixCipher)));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);

        // While a plain download is under way (its proof stays valid), another caller finds
        // that the canister serves certified queries now
        program_slow_plain_download(&mock, &client, 556);
        client
            .plain_queries_until
            .store(now_ns() + 60_000_000_000, Ordering::SeqCst);
        let refresh = tokio::spawn({
            let client = client.clone();
            async move { client.refresh(false).await }
        });
        // Once the download requested its pages (the second one's reply is slow)
        for _ in 0..100 {
            if count(&mock, "list_certificates_page") >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(count(&mock, "list_certificates_page") >= 2);
        set_mode(&client, ReadMode::Certified);

        let err = refresh.await.unwrap().unwrap_err();
        assert!(
            format!("{err:#}").contains("plain queries aren't used anymore"),
            "unexpected error: {err:#}"
        );
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 555);
    }

    #[tokio::test]
    async fn a_plain_download_is_discarded_if_the_mode_changed_and_back() {
        let mock = Mock::start().await;
        mock.metadata(Some(None));
        program_refresh(&mock, 555);

        let client = Arc::new(mock.client(Arc::new(PrefixCipher)));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);

        // While a plain download is under way, the canister is found to serve certified
        // queries, then not anymore: plain queries are allowed again by the end, but weren't
        // all along
        program_slow_plain_download(&mock, &client, 556);
        client
            .plain_queries_until
            .store(now_ns() + 60_000_000_000, Ordering::SeqCst);
        let refresh = tokio::spawn({
            let client = client.clone();
            async move { client.refresh(false).await }
        });
        for _ in 0..100 {
            if count(&mock, "list_certificates_page") >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(count(&mock, "list_certificates_page") >= 2);
        set_mode(&client, ReadMode::Certified);
        set_mode(&client, ReadMode::PlainQueries);

        let err = refresh.await.unwrap().unwrap_err();
        assert!(
            format!("{err:#}").contains("the read mode changed during the download"),
            "unexpected error: {err:#}"
        );
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 555);
    }

    #[tokio::test]
    async fn a_plain_poll_is_discarded_if_the_mode_changed_and_back_since_its_probe() {
        let mock = Mock::start().await;
        mock.metadata(Some(None));
        program_refresh(&mock, 555);

        let client = Arc::new(mock.client(Arc::new(PrefixCipher)));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);

        // The mode changes and back while the poll reads the last change time: the download
        // that follows is consistent, but the time it publishes isn't
        mock.reply_slow::<u64, GetLastChangeTimeError>(
            "get_last_change_time",
            Ok(556),
            Duration::from_millis(300),
        );
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("b.example.com", "B")],
                None,
            )),
        );
        client
            .plain_queries_until
            .store(now_ns() + 60_000_000_000, Ordering::SeqCst);
        let refresh = tokio::spawn({
            let client = client.clone();
            async move { client.refresh(false).await }
        });
        for _ in 0..100 {
            if count(&mock, "get_last_change_time") >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count(&mock, "get_last_change_time"), 2);
        set_mode(&client, ReadMode::Certified);
        set_mode(&client, ReadMode::PlainQueries);

        let err = refresh.await.unwrap().unwrap_err();
        assert!(
            format!("{err:#}").contains("the read mode changed during the download"),
            "unexpected error: {err:#}"
        );
        assert_eq!(count(&mock, "list_certificates_page"), 2);
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 555);
    }

    #[tokio::test]
    async fn a_plain_poll_is_discarded_if_the_mode_changes_during_its_probe() {
        let mock = Mock::start().await;
        let client = Arc::new(mock.client(Arc::new(PrefixCipher)));
        authorize_plain_queries(&client);

        // The change probe is slow, and another caller finds that the canister serves certified
        // queries now while it's under way
        mock.reply_slow::<u64, GetLastChangeTimeError>(
            "get_last_change_time",
            Ok(556),
            Duration::from_millis(500),
        );
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("a.example.com", "B")],
                None,
            )),
        );
        let refresh = tokio::spawn({
            let client = client.clone();
            async move { client.refresh(false).await }
        });

        for _ in 0..100 {
            if count(&mock, "get_last_change_time") >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count(&mock, "get_last_change_time"), 1);
        set_mode(&client, ReadMode::Certified);

        let err = refresh.await.unwrap().unwrap_err();
        assert!(
            format!("{err:#}").contains("plain queries aren't used anymore"),
            "unexpected error: {err:#}"
        );
        assert!(cached_certs(&client).is_empty());
        assert_eq!(count(&mock, "list_certificates_page"), 0);
    }

    #[tokio::test]
    async fn a_certified_download_is_discarded_if_a_downgrade_is_found_meanwhile() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = Arc::new(certified_client(&mock, &canister).await);

        // A change, whose second page is slow. Its pages are certified after the absence found
        // below (the canister keeps its certified data when downgraded), so they verify.
        let mut changed = FakeCanister::new(&[DOMAINS, &["d.example.com"]].concat(), 600);
        let certified_at = now_ns();
        changed.certificate_time = Some(certified_at);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        mock.reply::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(changed.page(None)),
        );
        mock.reply_slow::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(changed.page(Some("c.example.com"))),
            Duration::from_millis(500),
        );
        let refresh = tokio::spawn({
            let client = client.clone();
            async move { client.refresh(false).await }
        });

        // While it's downloaded, another caller finds the canister downgraded
        for _ in 0..100 {
            if count(&mock, "list_certificates_page_certified") >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(count(&mock, "list_certificates_page_certified") >= 4);
        {
            let transition = client.transition();
            client
                .certified_reads_absent_at
                .store(certified_at - 1, Ordering::SeqCst);
            client.set_read_mode(&transition, ReadMode::PlainQueries);
        }

        let err = refresh.await.unwrap().unwrap_err();
        assert!(
            format!("{err:#}").contains("discarding the download"),
            "unexpected error: {err:#}"
        );
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);
    }

    #[tokio::test]
    async fn certificates_older_than_the_re_enabling_proof_are_replays() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = certified_client(&mock, &canister).await;

        // Downgraded: a full refresh finds its metadata absent
        mock.metadata(Some(None));
        program_refresh(&mock, 555);
        client.refresh(true).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        let absent = client.certified_reads_absent_at.load(Ordering::SeqCst);

        // During the downgrade, a replica saves a certificate of the certified data that the
        // canister kept; then it's upgraded again
        let mut saved = FakeCanister::new(DOMAINS, 500);
        saved.certificate_time = Some(absent + 1_000_000_000);
        mock.metadata(Some(Some(b"1")));
        mock.metadata_time(Some(absent + 2_000_000_000));

        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<_, CertifiedListingError>(
                "get_certified_listing_state",
                Ok(saved.state()),
            );
        }
        let err = client.refresh(true).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("older than the proof of"),
            "unexpected error: {err:#}"
        );
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);

        // Certificates of after the upgrade are taken
        let mut upgraded = FakeCanister::new(DOMAINS, 600);
        upgraded.certificate_time = Some(absent + 3_000_000_000);
        upgraded.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
    }

    #[tokio::test]
    async fn a_fresh_client_takes_no_certificate_older_than_its_first_proof() {
        let mock = Mock::start().await;
        mock.metadata(Some(Some(b"1")));
        let proof = now_ns();
        mock.metadata_time(Some(proof));

        // A replica replays a certificate of the certified data that the canister kept during a
        // downgrade, made before it was upgraded again: before the proof, but recent enough
        let mut replayed = FakeCanister::new(DOMAINS, 500);
        replayed.certificate_time = Some(proof - 1_000_000_000);
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<_, CertifiedListingError>(
                "get_certified_listing_state",
                Ok(replayed.state()),
            );
        }
        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("older than the proof of"),
            "unexpected error: {err:#}"
        );
        assert!(cached_certs(&client).is_empty());

        // Certificates as new as the proof are taken
        let mut upgraded = FakeCanister::new(&[DOMAINS, &["d.example.com"]].concat(), 600);
        upgraded.certificate_time = Some(proof);
        upgraded.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(
            cached_certs(&client),
            certs_of(&[DOMAINS, &["d.example.com"]].concat())
        );
    }

    #[tokio::test]
    async fn an_older_certified_state_is_ignored() {
        let mock = Mock::start().await;
        let client = certified_client(&mock, &FakeCanister::new(DOMAINS, 500)).await;

        // E.g. replayed by a replica, within the certificates' validity
        let older = FakeCanister::new(&DOMAINS[..1], 400);
        older.program(&mock);
        client.refresh(true).await.unwrap();

        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 2);
    }

    #[tokio::test]
    async fn plain_queries_only_for_a_certified_absence_of_the_metadata() {
        let mock = Mock::start().await;
        mock.metadata(Some(None));
        program_refresh(&mock, 555);

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);
        assert_eq!(
            mock.methods(),
            [
                "read_state",
                "get_last_change_time",
                "list_certificates_page"
            ]
        );
        assert!(client.certified_root.load().is_none());

        // Polls don't check the metadata again
        mock.reply::<u64, GetLastChangeTimeError>("get_last_change_time", Ok(555));
        client.refresh(false).await.unwrap();
        assert_eq!(count(&mock, "read_state"), 1);

        // Full refreshes do, and switch to certified queries once the canister serves them
        mock.metadata(Some(Some(b"1")));
        // Read before the data certificates below are made, as in reality
        mock.metadata_time(Some(
            client.certified_reads_absent_at.load(Ordering::SeqCst) + 1,
        ));
        let canister = FakeCanister::new(DOMAINS, 600);
        canister.program(&mock);
        client.refresh(true).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
    }

    #[tokio::test]
    async fn no_fallback_without_a_certified_answer_about_the_metadata() {
        // `read_state` fails (not certified): nothing is read
        let mock = Mock::start().await;
        program_refresh(&mock, 555);

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("unable to find out"),
            "unexpected error: {err:#}"
        );
        assert_eq!(client.read_mode(), ReadMode::Unknown);
        assert_eq!(mock.methods(), ["read_state"]);
        assert!(cached_certs(&client).is_empty());

        // A metadata section answered without a valid signature doesn't count either
        let mock = Mock::start().await;
        mock.metadata(Some(None));
        let client = client_at(&mock.url, Arc::new(PrefixCipher));
        assert!(client.refresh(false).await.is_err());
        assert_eq!(client.read_mode(), ReadMode::Unknown);
    }

    #[tokio::test]
    async fn a_failed_certified_refresh_checks_the_metadata_again() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = certified_client(&mock, &canister).await;

        // Nothing programmed: the state query fails
        assert!(client.refresh(false).await.is_err());
        assert_eq!(client.read_mode(), ReadMode::Unknown);

        // The metadata still says certified queries, so they're used again
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(canister.state()));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(count(&mock, "read_state"), 2);
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));

        // A full refresh can't check the metadata: nothing is read until a check succeeds, and
        // the caches are kept
        mock.metadata(None);
        canister.program(&mock);
        let queried = count(&mock, "get_certified_listing_state");
        let err = client.refresh(true).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("unable to find out"),
            "unexpected error: {err:#}"
        );
        assert_eq!(client.read_mode(), ReadMode::Unknown);
        assert_eq!(count(&mock, "get_certified_listing_state"), queried);
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));

        // The next poll checks again
        mock.metadata(Some(Some(b"1")));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(count(&mock, "read_state"), 4);
    }

    #[tokio::test]
    async fn a_late_failed_metadata_check_keeps_a_newer_decision() {
        let mock = Mock::start().await;
        mock.metadata(Some(None));
        program_refresh(&mock, 555);
        let client = Arc::new(mock.client(Arc::new(PrefixCipher)));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        let changes = client.read_mode_changes();

        // A check whose answer, a failure, comes late
        mock.metadata(None);
        mock.read_state_delay(Duration::from_millis(300));
        let late = tokio::spawn({
            let client = client.clone();
            async move { client.check_read_mode().await }
        });
        for _ in 0..100 {
            if count(&mock, "read_state") >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count(&mock, "read_state"), 2);

        // Meanwhile, a newer check succeeds, and keeps plain queries (no change of the mode):
        // the late failure doesn't undo it
        mock.metadata(Some(None));
        assert_eq!(
            client.check_read_mode().await.unwrap(),
            ReadMode::PlainQueries
        );
        assert!(late.await.unwrap().is_err());
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        assert_eq!(client.read_mode_changes(), changes);

        // Without a newer one, a failure still makes the mode unknown
        mock.metadata(None);
        assert!(client.check_read_mode().await.is_err());
        assert_eq!(client.read_mode(), ReadMode::Unknown);
    }

    #[tokio::test]
    async fn a_failed_certified_refresh_keeps_a_newer_mode() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = Arc::new(certified_client(&mock, &canister).await);
        let queried = count(&mock, "get_certified_listing_state");

        // A poll whose certified state query fails (slowly, and then the other attempts)
        mock.reply_slow::<CertifiedListingState, _>(
            "get_certified_listing_state",
            Err(CertifiedListingError::InternalError("failed".into())),
            Duration::from_millis(300),
        );
        let refresh = tokio::spawn({
            let client = client.clone();
            async move { client.refresh(false).await }
        });
        for _ in 0..100 {
            if count(&mock, "get_certified_listing_state") > queried {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(count(&mock, "get_certified_listing_state") > queried);

        // Meanwhile, another caller found a newer answer, e.g. a certified absence of the
        // metadata: the failed poll doesn't undo it
        set_mode(&client, ReadMode::PlainQueries);
        assert!(refresh.await.unwrap().is_err());
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
    }

    #[test]
    fn decode_leb128_reads_exactly_one_value() {
        for v in [0, 1, 127, 128, 300, now_ns(), u64::MAX] {
            assert_eq!(decode_leb128(&leb128(v)), Some(v), "{v}");
        }

        // Empty, unterminated, with trailing bytes, or over 64 bits
        assert_eq!(decode_leb128(&[]), None);
        assert_eq!(decode_leb128(&[0x80]), None);
        assert_eq!(decode_leb128(&[0x01, 0x00]), None);
        assert_eq!(
            decode_leb128(&[0xff; 9].iter().chain(&[0x02]).copied().collect::<Vec<_>>()),
            None
        );
        assert_eq!(
            decode_leb128(
                &[0x80; 10]
                    .iter()
                    .chain(&[0x00])
                    .copied()
                    .collect::<Vec<_>>()
            ),
            None
        );
    }

    #[tokio::test]
    async fn a_replayed_absence_of_the_metadata_does_not_downgrade() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        let client = certified_client(&mock, &canister).await;
        let seen = client.certified_reads_seen_at.load(Ordering::SeqCst);
        assert!(seen > 0);

        // A certified refresh fails, so the metadata is checked again. A replica answers with
        // a (still valid) certificate from before the canister served certified queries.
        assert!(client.refresh(false).await.is_err());
        assert_eq!(client.read_mode(), ReadMode::Unknown);
        mock.metadata(Some(None));
        mock.metadata_time(Some(seen - 60_000_000_000));
        program_refresh(&mock, 555);

        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("but certified queries were already seen"),
            "unexpected error: {err:#}"
        );
        assert_eq!(client.read_mode(), ReadMode::Unknown);
        assert_eq!(count(&mock, "list_certificates_page"), 0);
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));

        // An absence certified later than certified queries were seen is a real downgrade
        mock.metadata_time(None);
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        assert_eq!(cached_certs(&client), vec![Pem(b"CERT-AKEY-A".to_vec())]);
    }

    #[tokio::test]
    async fn an_absent_path_in_a_delegation_is_no_proof() {
        #[derive(serde::Serialize)]
        struct RawDelegation {
            #[serde(with = "crate::ic_agent::export::serde_bytes")]
            subnet_id: Vec<u8>,
            #[serde(with = "crate::ic_agent::export::serde_bytes")]
            certificate: Vec<u8>,
        }

        #[derive(serde::Serialize)]
        struct RawCertificate {
            tree: HashTree<Vec<u8>>,
            #[serde(with = "crate::ic_agent::export::serde_bytes")]
            signature: Vec<u8>,
            delegation: RawDelegation,
        }

        // A genuine certificate of the root key, which has no subnets at all, delegating to a
        // subnet it lacks: the agent looks the subnet up before checking the outer signature
        let root_signed = sign(label("time", leaf(leb128(now_ns()))));
        let forged = RawCertificate {
            tree: fork(
                label("canister", leaf(vec![])),
                label("time", leaf(leb128(now_ns()))),
            ),
            signature: vec![0; 48],
            delegation: RawDelegation {
                subnet_id: principal!("aaaaa-aa").as_slice().to_vec(),
                certificate: serde_cbor_2::to_vec(&root_signed).unwrap(),
            },
        };

        let mock = Mock::start().await;
        mock.read_state_certificate(serde_cbor_2::to_vec(&forged).unwrap());
        program_refresh(&mock, 555);
        let client = mock.client(Arc::new(PrefixCipher));

        // This is an "absent path" error of the agent, but not about the metadata
        let err = client
            .agent
            .read_state_canister_metadata(client.canister_id, CERTIFIED_READS_METADATA)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AgentError::LookupPathAbsent(_)),
            "unexpected error: {err:?}"
        );

        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("unable to find out"),
            "unexpected error: {err:#}"
        );
        assert_eq!(client.read_mode(), ReadMode::Unknown);
        assert_eq!(count(&mock, "list_certificates_page"), 0);
        assert!(cached_certs(&client).is_empty());
    }

    #[tokio::test]
    async fn a_certificate_of_another_subnet_is_no_proof() {
        // A genuine, fresh certificate of the root key without a delegation (as the root
        // subnet's are), for a subnet that hosts other canisters only
        let other = fork(
            label(
                "canister",
                label(
                    principal!("ryjl3-tyaaa-aaaaa-aaaba-cai")
                        .as_slice()
                        .to_vec(),
                    label("module_hash", leaf(vec![0; 32])),
                ),
            ),
            label("time", leaf(leb128(now_ns()))),
        );

        let mock = Mock::start().await;
        mock.read_state_certificate(serde_cbor_2::to_vec(&sign(other)).unwrap());
        program_refresh(&mock, 555);
        let client = mock.client(Arc::new(PrefixCipher));

        // The agent accepts it, and it proves the metadata absent along with the canister
        let err = client
            .agent
            .read_state_canister_metadata(client.canister_id, CERTIFIED_READS_METADATA)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AgentError::LookupPathAbsent(_)),
            "unexpected error: {err:?}"
        );

        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("doesn't cover the canister"),
            "unexpected error: {err:#}"
        );
        assert_eq!(client.read_mode(), ReadMode::Unknown);
        assert_eq!(count(&mock, "list_certificates_page"), 0);
        assert!(cached_certs(&client).is_empty());
    }

    #[tokio::test]
    async fn plain_queries_need_a_fresh_certified_absence_of_the_metadata() {
        let mock = Mock::start().await;
        mock.metadata(Some(None));
        program_refresh(&mock, 555);

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        let cached = cached_certs(&client);

        // A full refresh can't check the metadata again: nothing is read with plain queries,
        // and the caches are kept until a certified answer allows them again
        mock.metadata(None);
        program_refresh(&mock, 556);
        let err = client.refresh(true).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("unable to find out"),
            "unexpected error: {err:#}"
        );
        assert_eq!(client.read_mode(), ReadMode::Unknown);
        assert_eq!(count(&mock, "list_certificates_page"), 1);
        assert_eq!(cached_certs(&client), cached);

        // The next poll checks again
        mock.metadata(Some(None));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);
        assert_eq!(count(&mock, "read_state"), 3);
    }

    #[tokio::test]
    async fn failed_certified_queries_are_retried() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        mock.metadata(Some(Some(b"1")));

        // A replica answers each query with an error first
        mock.reply::<CertifiedListingState, _>(
            "get_certified_listing_state",
            Err(CertifiedListingError::InternalError("forged".into())),
        );
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(canister.state()));
        mock.reply::<CertifiedCertificatesPage, _>(
            "list_certificates_page_certified",
            Err(CertifiedListingError::NotReady(vec![])),
        );
        canister.program_pages(&mock);

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(count(&mock, "get_certified_listing_state"), 2);
    }

    #[tokio::test]
    async fn certified_downloads_are_bounded_by_registrations_not_pages() {
        let names = (0..=MAX_REGISTRATIONS)
            .map(|i| format!("d{i:05}.example.com"))
            .collect::<Vec<_>>();
        let names = names.iter().map(String::as_str).collect::<Vec<_>>();

        // More pages than `MAX_PAGES` (pages are cut by size too) are fine
        let mut canister = FakeCanister::new(&names[..MAX_PAGES * 3], 500);
        canister.page_size = 2;
        let mock = Mock::start().await;
        let client = certified_client(&mock, &canister).await;
        assert_eq!(cached_certs(&client).len(), MAX_PAGES * 3);
        assert!(count(&mock, "list_certificates_page_certified") > MAX_PAGES);

        // More registrations than `MAX_REGISTRATIONS` aren't
        let mut canister = FakeCanister::new(&names, 500);
        canister.page_size = 400;
        let mock = Mock::start().await;
        mock.metadata(Some(Some(b"1")));
        canister.program(&mock);
        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("Too many registrations"),
            "unexpected error: {err:#}"
        );
        assert!(cached_certs(&client).is_empty());
    }

    #[tokio::test]
    async fn downloads_across_states_may_hold_more_than_any_state() {
        // States of 500 to 800, each of `MAX_REGISTRATIONS`: each removes the first registration
        // of the one before, and adds another at the end
        let base = (0..MAX_REGISTRATIONS)
            .map(|i| format!("d{i:05}.example.com"))
            .collect::<Vec<_>>();
        let states = (0..=CERTIFIED_DOWNLOAD_ATTEMPTS)
            .map(|i| {
                let added = (0..i).map(|j| {
                    format!(
                        "d{:05}{}.example.com",
                        MAX_REGISTRATIONS - 1,
                        (b'a' + j as u8) as char
                    )
                });
                let names = base[i..].iter().cloned().chain(added).collect::<Vec<_>>();
                assert_eq!(names.len(), MAX_REGISTRATIONS);
                let names = names.iter().map(String::as_str).collect::<Vec<_>>();
                let mut canister = FakeCanister::new(&names, 500 + 100 * i as u64);
                canister.page_size = 600;
                canister
            })
            .collect::<Vec<_>>();

        // Every download sees a change between its two pages: the first from a state, which
        // has the registration that the second, from the next state, doesn't
        let mock = Mock::start().await;
        mock.metadata(Some(Some(b"1")));
        mock.reply::<_, CertifiedListingError>(
            "get_certified_listing_state",
            Ok(states[0].state()),
        );
        for (i, pair) in states.windows(2).enumerate() {
            let next_key = format!("d{:05}.example.com", 600 + i);
            mock.reply::<_, CertifiedListingError>(
                "list_certificates_page_certified",
                Ok(pair[0].page(None)),
            );
            mock.reply::<_, CertifiedListingError>(
                "list_certificates_page_certified",
                Ok(pair[1].page(Some(&next_key))),
            );
        }

        // The last download holds one more registration than any state, and is taken
        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client).len(), MAX_REGISTRATIONS + 1);
        assert!(client.certified_root.load().is_none());
    }

    // ---------------------------------------------------------------------------------------
    // Pacing of the downloads
    // ---------------------------------------------------------------------------------------

    /// Poll interval of the clients whose downloads are paced, the default one
    const POLL: Duration = Duration::from_secs(5);
    /// Their `min_download_interval`, the default one
    const PACING: Duration = MIN_DOWNLOAD_INTERVAL;

    /// Makes `client` pace its downloads by `interval` on a virtual clock, which only the
    /// returned handle moves: the mock replica serves real sockets, so the runtime's time can't
    /// be paused
    fn virtual_clock(client: &mut CanisterClient, interval: Duration) -> Arc<Mutex<Instant>> {
        let clock = Arc::new(Mutex::new(Instant::now()));
        let now = clock.clone();
        client.clock = Arc::new(move || *now.lock().unwrap());
        client.min_download_interval = interval;
        clock
    }

    /// Number of downloads of the registrations with `method` (requests of their first page)
    /// among the calls from the `from`-th on
    fn downloads_since(mock: &Mock, method: &str, from: usize) -> usize {
        let state = mock.state();
        (from..state.calls.len())
            .filter(|&i| {
                state.calls[i].method == method
                    && state
                        .arg::<ListCertificatesPageInput>(i)
                        .start_key
                        .is_none()
            })
            .count()
    }

    /// Number of calls that the mock recorded
    fn calls(mock: &Mock) -> usize {
        mock.state.lock().unwrap().calls.len()
    }

    /// Polls of a client whose downloads are paced, on a virtual clock (see `virtual_clock`)
    struct PacedPolls<'a> {
        mock: &'a Mock,
        client: &'a CanisterClient,
        clock: Arc<Mutex<Instant>>,
        /// Method that reads the pages of the registrations
        pages: &'static str,
        /// Makes the mock serve the registrations of a `last_change`, in place of anything
        /// programmed before
        serve: fn(&Mock, u64),
        last_change: u64,
        /// Virtual time since the start
        now: Duration,
    }

    impl PacedPolls<'_> {
        /// Polls `polls` times, `POLL` of virtual time apart, the registrations changing before
        /// every `change_every`-th poll (never with 0). Returns the virtual times of the polls
        /// that downloaded them, each of which did once and cached the newest registrations.
        async fn run(&mut self, polls: usize, change_every: usize) -> Vec<Duration> {
            let mut downloads = vec![];

            for i in 1..=polls {
                *self.clock.lock().unwrap() += POLL;
                self.now += POLL;
                if change_every > 0 && i % change_every == 0 {
                    self.last_change += 1;
                }

                (self.serve)(self.mock, self.last_change);
                let from = calls(self.mock);
                self.client.refresh(false).await.unwrap();

                match downloads_since(self.mock, self.pages, from) {
                    0 => {}
                    1 => {
                        assert_eq!(
                            self.client.last_change_time.load(Ordering::SeqCst),
                            self.last_change
                        );
                        downloads.push(self.now);
                    }
                    n => panic!("{n} downloads by a poll"),
                }
            }

            downloads
        }

        /// A forced refresh (see `CanisterClient::refresh`) right after a change, which
        /// downloads the registrations however recent the last download
        async fn force(&mut self) {
            self.last_change += 1;
            (self.serve)(self.mock, self.last_change);
            let from = calls(self.mock);
            self.client.refresh(true).await.unwrap();

            assert_eq!(downloads_since(self.mock, self.pages, from), 1);
            assert_eq!(
                self.client.last_change_time.load(Ordering::SeqCst),
                self.last_change
            );
        }
    }

    /// Checks that downloads at `times`, after one at `first`, were at least `PACING` apart,
    /// and at most a poll more: the registrations kept changing, so none of their changes was
    /// held back for longer
    fn assert_paced(first: Duration, times: &[Duration]) {
        let mut last = first;
        for &t in times {
            assert!(
                t - last >= PACING && t - last <= PACING + POLL,
                "a download at {t:?}, the one before at {last:?}"
            );
            last = t;
        }
    }

    /// The certified registrations of `last_change`, which differ with it, on a single page
    fn certified_at(last_change: u64) -> FakeCanister {
        let domains = if last_change.is_multiple_of(2) {
            DOMAINS
        } else {
            &DOMAINS[..2]
        };
        let mut canister = FakeCanister::new(domains, last_change);
        canister.page_size = DOMAINS.len();
        canister
    }

    /// Makes the mock serve `certified_at(last_change)`, in place of anything programmed before
    fn serve_certified(mock: &Mock, last_change: u64) {
        mock.state.lock().unwrap().replies.clear();
        certified_at(last_change).program(mock);
    }

    /// Makes the mock serve the plain registrations of `last_change` (which differ with it), in
    /// place of anything programmed before
    fn serve_plain(mock: &Mock, last_change: u64) {
        mock.state.lock().unwrap().replies.clear();
        mock.reply::<u64, GetLastChangeTimeError>("get_last_change_time", Ok(last_change));
        mock.reply::<_, ListCertificatesPageError>(
            "list_certificates_page",
            Ok(CertificatesPage::new(
                vec![api_domain("a.example.com", &last_change.to_string())],
                None,
            )),
        );
    }

    /// Polls of `client`, which uses plain queries, with its downloads paced by `interval`
    fn plain_polls<'a>(
        mock: &'a Mock,
        client: &'a mut CanisterClient,
        interval: Duration,
    ) -> PacedPolls<'a> {
        mock.metadata(Some(None));
        authorize_plain_queries(client);
        let clock = virtual_clock(client, interval);
        PacedPolls {
            mock,
            client,
            clock,
            pages: "list_certificates_page",
            serve: serve_plain,
            last_change: 500,
            now: Duration::ZERO,
        }
    }

    /// However often the registrations change (the canister bounds that per domain only, so a
    /// registrant with many domains can change them at every poll), a client downloads them at
    /// most once per `min_download_interval`: the downloads per hour have a bound that doesn't
    /// depend on how often they change. None of the changes is lost: the first poll after that
    /// time downloads the newest registrations, without waiting for another change. And a change
    /// after a quiet period is downloaded by the next poll.
    #[tokio::test]
    async fn plain_downloads_of_changes_are_paced() {
        let mock = Mock::start().await;
        let mut client = mock.client(Arc::new(PrefixCipher));
        let mut polls = plain_polls(&mock, &mut client, PACING);

        // The first poll fills the caches
        assert_eq!(polls.run(1, 0).await, [POLL]);

        // A virtual hour with a change before every poll: 720 changes, 120 downloads
        let downloads = polls.run(720, 1).await;
        assert_eq!(polls.last_change, 1220);
        assert_eq!(downloads.len(), 120);
        assert_paced(POLL, &downloads);

        // Fewer changes make as many downloads (here per 10 virtual minutes), as long as one
        // comes in every interval
        for change_every in [2, 3, 6] {
            let start = polls.now;
            let downloads = polls.run(120, change_every).await;
            assert_eq!(downloads.len(), 20, "a change every {change_every} polls");
            assert_paced(start, &downloads);
        }

        // A change after a quiet period is downloaded by the next poll
        assert!(polls.run(7, 0).await.is_empty());
        assert_eq!(polls.run(1, 1).await, [polls.now]);

        // One right after a download is downloaded once the interval ended, though no other
        // change came
        let last = polls.now;
        assert!(polls.run(1, 1).await.is_empty());
        assert_eq!(polls.run(6, 0).await, [last + PACING]);
        assert_eq!(
            cached_certs(polls.client),
            [Pem(
                format!("CERT-{0}KEY-{0}", polls.last_change).into_bytes()
            )]
        );

        // The periodic refresh, which downloads plain registrations in any case, isn't held
        // back
        assert!(polls.run(1, 1).await.is_empty());
        polls.force().await;
    }

    /// Same as `plain_downloads_of_changes_are_paced`, with certified queries: the change is
    /// found and checked in the same way, only its download waits
    #[tokio::test]
    async fn certified_downloads_of_changes_are_paced() {
        let mock = Mock::start().await;
        let mut client = certified_client(&mock, &FakeCanister::new(DOMAINS, 500)).await;
        client.certified_resync_interval = Duration::ZERO;
        let clock = virtual_clock(&mut client, PACING);
        let mut polls = PacedPolls {
            mock: &mock,
            client: &client,
            clock,
            pages: "list_certificates_page_certified",
            serve: serve_certified,
            last_change: 500,
            now: Duration::ZERO,
        };

        // Two virtual minutes with a change before every poll: 24 changes, 4 downloads. Every
        // poll still probes (and verifies) the certified state.
        let probes = count(&mock, "get_certified_listing_state");
        let downloads = polls.run(24, 1).await;
        assert_eq!(downloads.len(), 4);
        assert_paced(Duration::ZERO, &downloads);
        assert_eq!(count(&mock, "get_certified_listing_state"), probes + 24);

        // A change after a quiet period is downloaded by the next poll
        assert!(polls.run(7, 0).await.is_empty());
        assert_eq!(polls.run(1, 1).await, [polls.now]);

        // One right after a download is downloaded once the interval ended, though no other
        // change came
        let last = polls.now;
        assert!(polls.run(1, 1).await.is_empty());
        assert_eq!(polls.run(6, 0).await, [last + PACING]);
        let canister = certified_at(polls.last_change);
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&canister.root())
        );
        assert_eq!(cached_certs(&client).len(), canister.records.len());

        // The resync of the periodic refresh isn't held back
        assert!(polls.run(1, 1).await.is_empty());
        polls.force().await;
    }

    /// Moves the virtual clock of `virtual_clock` by `by`
    fn advance(clock: &Mutex<Instant>, by: Duration) {
        *clock.lock().unwrap() += by;
    }

    /// Registrations read with plain queries, which a replica could have forged, are replaced by
    /// the first download with certified queries, however recent their own download. Those of a
    /// certified download aren't, also if they come from several states.
    #[tokio::test]
    async fn plain_caches_are_replaced_by_certified_downloads_at_once() {
        let mock = Mock::start().await;
        let mut client = mock.client(Arc::new(PrefixCipher));
        let clock = virtual_clock(&mut client, PACING);

        mock.metadata(Some(None));
        authorize_plain_queries(&client);
        serve_plain(&mock, 500);
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::PlainQueries);

        // The canister serves certified queries now, which the next poll finds as the proof
        // that allowed plain ones isn't recent anymore
        advance(&clock, POLL);
        client.plain_queries_until.store(0, Ordering::SeqCst);
        mock.metadata(Some(Some(b"1")));
        let canister = certified_at(600);
        canister.program(&mock);
        let from = calls(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(client.read_mode(), ReadMode::Certified);
        assert_eq!(
            downloads_since(&mock, "list_certificates_page_certified", from),
            1
        );
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&canister.root())
        );
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));

        // Its changes are paced then
        advance(&clock, POLL);
        serve_certified(&mock, 601);
        let from = calls(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(
            downloads_since(&mock, "list_certificates_page_certified", from),
            0
        );
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
    }

    /// Registrations downloaded from several certified states (see `CertifiedDownload::root`)
    /// are downloaded again once the pacing allows it, as those of one state
    #[tokio::test]
    async fn mixed_certified_downloads_are_paced() {
        let mock = Mock::start().await;
        mock.metadata(Some(Some(b"1")));
        let mut client = mock.client(Arc::new(PrefixCipher));
        let clock = virtual_clock(&mut client, PACING);

        // Every download sees a change between its pages
        let states = (0..=CERTIFIED_DOWNLOAD_ATTEMPTS)
            .map(|i| {
                let last = format!("z{i}.example.com");
                FakeCanister::new(&[DOMAINS, &[last.as_str()]].concat(), 500 + i as u64)
            })
            .collect::<Vec<_>>();
        mock.reply::<_, CertifiedListingError>(
            "get_certified_listing_state",
            Ok(states[0].state()),
        );
        for pair in states.windows(2) {
            mock.reply::<_, CertifiedListingError>(
                "list_certificates_page_certified",
                Ok(pair[0].page(None)),
            );
            mock.reply::<_, CertifiedListingError>(
                "list_certificates_page_certified",
                Ok(pair[1].page(Some("c.example.com"))),
            );
        }
        client.refresh(false).await.unwrap();
        assert!(client.certified_root.load().is_none());

        let last = &states[CERTIFIED_DOWNLOAD_ATTEMPTS];
        let mut downloads = vec![];
        for poll in 1..=6 {
            advance(&clock, POLL);
            mock.state.lock().unwrap().replies.clear();
            last.program(&mock);
            let from = calls(&mock);
            client.refresh(false).await.unwrap();
            if downloads_since(&mock, "list_certificates_page_certified", from) > 0 {
                downloads.push(poll);
            }
        }
        assert_eq!(downloads, [6]);
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&last.root())
        );
    }

    /// A change that a poll found, but whose download it held back (see `change_download_due`),
    /// is downloaded once it may be, though the polls then only get older certified states (from
    /// replicas that lag behind or replay them): from the state that the poll found on, never an
    /// older one
    #[tokio::test]
    async fn held_back_downloads_are_not_left_to_newer_probes() {
        let mock = Mock::start().await;
        let old = certified_at(500);
        let mut client = certified_client(&mock, &old).await;
        let clock = virtual_clock(&mut client, PACING);

        let new = certified_at(501);
        advance(&clock, POLL);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(new.state()));
        client.refresh(false).await.unwrap();
        assert_eq!(client.certified_floor.load(Ordering::SeqCst), 501);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);

        // A page of the older state, which is refused, before one of the newer state
        mock.reply::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(old.page(None)),
        );
        new.program_pages(&mock);

        let mut downloads = vec![];
        for poll in 2..=7 {
            advance(&clock, POLL);
            mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(old.state()));
            let from = calls(&mock);
            client.refresh(false).await.unwrap();
            if downloads_since(&mock, "list_certificates_page_certified", from) > 0 {
                downloads.push(poll);
            }
        }

        // At the poll that would have downloaded it, had it found it
        assert_eq!(downloads, [6]);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 3);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 501);
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&new.root())
        );
        assert_eq!(cached_certs(&client), certs_of(&DOMAINS[..2]));
    }

    /// Same as `held_back_downloads_are_not_left_to_newer_probes`, with a state of the cached
    /// `last_change` (e.g. after a snapshot was loaded into the canister), while the polls then
    /// get the cached state again (from replicas that lag behind)
    #[tokio::test]
    async fn held_back_downloads_of_a_state_of_the_cached_timestamp_are_made() {
        let mock = Mock::start().await;
        let old = FakeCanister::new(DOMAINS, 500);
        let mut client = certified_client(&mock, &old).await;
        let clock = virtual_clock(&mut client, PACING);

        let new = FakeCanister::new(&DOMAINS[..2], 500);
        assert_ne!(new.root(), old.root());
        advance(&clock, POLL);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(new.state()));
        let from = calls(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(
            downloads_since(&mock, "list_certificates_page_certified", from),
            0
        );
        new.program_pages(&mock);

        let mut downloads = vec![];
        for poll in 2..=7 {
            advance(&clock, POLL);
            mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(old.state()));
            let from = calls(&mock);
            client.refresh(false).await.unwrap();
            if downloads_since(&mock, "list_certificates_page_certified", from) > 0 {
                downloads.push(poll);
            }
        }

        // At the poll that would have downloaded it, had it found it
        assert_eq!(downloads, [6]);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&new.root())
        );
        assert_eq!(cached_certs(&client), certs_of(&DOMAINS[..2]));
    }

    /// Same as `held_back_downloads_are_not_left_to_newer_probes`, with plain queries: a change
    /// that a poll found, but whose download it held back, is downloaded once it may be, though
    /// the polls then get the cached timestamp again (e.g. from replicas that lag behind). The
    /// download is cached with the timestamp of the poll that made it, and the polls after it
    /// download no more until they find another change.
    #[tokio::test]
    async fn held_back_plain_downloads_are_not_left_to_newer_probes() {
        let mock = Mock::start().await;
        let mut client = mock.client(Arc::new(PrefixCipher));
        mock.metadata(Some(None));
        authorize_plain_queries(&client);
        let clock = virtual_clock(&mut client, PACING);

        serve_plain(&mock, 500);
        client.refresh(false).await.unwrap();
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);

        // The next poll finds a change, whose download it holds back. The page of the change
        // stays programmed for the download below.
        advance(&clock, POLL);
        serve_plain(&mock, 501);
        let from = calls(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(downloads_since(&mock, "list_certificates_page", from), 0);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);

        let mut downloads = vec![];
        for poll in 2..=14 {
            advance(&clock, POLL);
            mock.reply::<u64, GetLastChangeTimeError>("get_last_change_time", Ok(500));
            let from = calls(&mock);
            client.refresh(false).await.unwrap();
            if downloads_since(&mock, "list_certificates_page", from) > 0 {
                downloads.push(poll);
            }
        }

        // At the poll that would have downloaded it, had it found it
        assert_eq!(downloads, [6]);
        assert_eq!(count(&mock, "list_certificates_page"), 2);
        assert_eq!(cached_certs(&client), [Pem(b"CERT-501KEY-501".to_vec())]);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);
    }

    /// Without pacing, every change is downloaded by the next poll
    #[tokio::test]
    async fn unpaced_downloads_follow_every_change() {
        let mock = Mock::start().await;
        let mut client = mock.client(Arc::new(PrefixCipher));
        let mut polls = plain_polls(&mock, &mut client, Duration::ZERO);

        let downloads = polls.run(12, 1).await;
        assert_eq!(downloads, (1..=12).map(|i| POLL * i).collect::<Vec<_>>());
    }
}

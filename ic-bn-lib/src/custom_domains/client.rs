//! # Canister Client
//!
//! This module provides a client for interacting with the custom domains canister.
//! It handles all communication, serialization, encryption, and error handling.

use std::{
    collections::BTreeMap,
    str::FromStr,
    sync::{
        Arc, Mutex as StdMutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, anyhow};
use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use candid::{CandidType, Deserialize, Encode, Principal, de::DecoderConfig};
use derive_new::new;
use fqdn::FQDN;
use ic_custom_domains_canister_api::{
    CertifiedCertificatesPage, CertifiedChangesPage, CertifiedListingError, CertifiedListingState,
    ChangeKey, DomainStatus as DomainStatusApi, FetchTaskError, GetDomainStatusError,
    HasNextTaskError, InputTask as InputTaskApi, ListCertificatesPageInput, ListChangesInput,
    MAX_PAGE_LIMIT, RearmTimersError, RegisteredDomain as RegisteredDomainApi,
    ScheduledTask as ScheduledTaskApi, SubmitTaskError, TaskResult as TaskResultApi,
    TryAddTaskError,
    certification::{
        BUILDING_CERTIFIED_DATA, CertifiedStateInfo, decode_certificate, decode_tree,
        verify_changes, verify_page, verify_state, verify_state_info,
    },
};
use tokio::{
    select,
    sync::Mutex,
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
            },
            types::{
                domain::{DomainStatus, RegisteredDomain},
                task::{InputTask, ScheduledTask, TaskOutcome, TaskOutput, TaskResult},
            },
        },
        flags::DomainFlags,
    },
    ic_agent::{Agent, Certificate, lookup_value},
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

/// How often the periodic refresh downloads all registrations although their certified state
/// didn't change. Every change of the registrations changes their certified root hash, which
/// every poll and refresh compares with the cached one, so this is only a safety net.
const CERTIFIED_RESYNC_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Time for which the certified registrations may answer `NotReady` before the client asks the
/// canister to set its timers again (see `certified_not_ready`), and at most how often it does:
/// a build of the listing, which the timers do after an upgrade, ends well before
const NOT_READY_REARM_AFTER: Duration = Duration::from_secs(5 * 60);

/// Default minimum time between the full downloads that changes of the registrations trigger,
/// see `change_download_due` (and `--custom-domains-canister-min-download-interval`)
const MIN_DOWNLOAD_INTERVAL: Duration = Duration::from_secs(30);

/// Upper bound on the number of registrations a download accepts, the canister's
/// `MAX_STORED_DOMAINS`
#[cfg(not(test))]
const MAX_REGISTRATIONS: usize = 1_000_000;
#[cfg(test)]
const MAX_REGISTRATIONS: usize = 1_000;

/// Upper bound on the registrations of a certified download whose pages came from different
/// states (see `all_registrations_certified`): together, they can hold more than any single
/// state, by the changes made during the download (e.g. a registration removed from a page
/// already downloaded, and another added to a page to come). Each page is still verified, so
/// only genuine changes add up to it. It bounds the changes read from the log of changes too
/// (see `apply_changes`), which holds an entry per listed registration and per recent removal.
const MAX_MIXED_STATE_REGISTRATIONS: usize = 2 * MAX_REGISTRATIONS;

/// Names of the encrypted fields of a record, for error messages
const FIELD_CERT: &str = "cert";
const FIELD_PRIV_KEY: &str = "priv_key";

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

/// Registrations downloaded with certified queries
struct CertifiedDownload {
    /// The registrations, with the domain each is listed under
    registrations: Vec<(String, RegisteredDomain)>,
    /// `last_change` of the oldest certified state that a page came from
    first_last_change: u64,
    /// `last_change` of the newest certified state that a page came from
    last_change: u64,
    /// Root hash of the certified registrations, if all pages came from the same state: then
    /// the registrations are exactly those at `last_change`. Otherwise each page holds those
    /// of its own state, at or after the previous page's.
    root: Option<[u8; 32]>,
}

/// A certified state of the registrations, verified
struct VerifiedState {
    info: CertifiedStateInfo,
    /// Time (ns since the epoch) of the certificate that showed it
    time: u64,
}

/// The newest certified state verified so far, see `CanisterClient::certified_floor`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Floor {
    /// Its `last_change`
    last_change: u64,
    /// Time (ns since the epoch) of the first certificate that showed it
    seen_at: u64,
}

/// The cached registrations, by the domain they're listed under: their certificate and key, and
/// their custom domain. Shared, so that applying changes copies none of the others.
type Entries = BTreeMap<String, Arc<(Pem, CustomDomain)>>;

/// How the cached registrations relate to the canister's, as refreshes keep it (see
/// `CanisterClient::sync`)
#[derive(Default)]
struct SyncState {
    /// The version (`last_change`) of the certified state whose registrations the cache holds
    /// exactly, if it does: with every change up to that version and none after. The changes
    /// since, from the canister's log of changes, bring it up to date (see `apply_changes`).
    /// After a download whose pages came from different states, the oldest one's: the changes
    /// since then include all that the download may have missed.
    base: Option<u64>,
}

/// A verified certified state that shows the canister's last change time going back (see
/// `CanisterClient::note_set_back`): no other replica's reply can change that
#[derive(Debug)]
struct SetBack {
    from: u64,
    to: u64,
}

impl std::fmt::Display for SetBack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the canister's last change time went back from {} to {}",
            self.from, self.to
        )
    }
}

impl std::error::Error for SetBack {}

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
    /// How the cached registrations relate to the canister's. Held for the whole of a refresh,
    /// so that refreshes run one at a time (see `refresh`).
    #[new(default)]
    sync: Mutex<SyncState>,
    /// `last_change` of the certified state that the caches hold
    #[new(default)]
    last_change_time: AtomicU64,
    /// Root hash of the certified registrations that the caches hold, if they are those of a
    /// single certified state (see `CertifiedDownload::root`)
    #[new(default)]
    certified_root: ArcSwapOption<[u8; 32]>,
    /// The newest verified certified state (of the probe or of a page), cached or not: a
    /// replica may replay an older one (while the agent takes its certificate), which is never
    /// accepted
    #[new(default)]
    certified_floor: StdMutex<Floor>,
    /// Time (ns since the epoch) of the newest certificate that showed the canister's last
    /// change time going back (see `refresh_certified`): an older certificate may show its
    /// history before, which a replica could replay (while the agent takes its certificate), and
    /// is rejected
    #[new(default)]
    set_back_at: AtomicU64,
    /// Whether the next download must read all registrations: the canister's `last_change`
    /// went back (see `note_set_back`), so the changes since the cached version don't tell how
    /// the canister's registrations differ from the cached ones anymore
    #[new(default)]
    full_download_required: AtomicBool,
    /// See `CERTIFIED_RESYNC_INTERVAL`
    #[new(value = "CERTIFIED_RESYNC_INTERVAL")]
    certified_resync_interval: Duration,
    /// Since when the certified registrations answer `NotReady`, see `certified_not_ready`
    #[new(default)]
    certified_not_ready_since: ArcSwapOption<Instant>,
    /// When the client last asked the canister to set its timers again
    #[new(default)]
    timers_rearmed_at: ArcSwapOption<Instant>,
    #[new(value = "NOT_READY_REARM_AFTER")]
    not_ready_rearm_after: Duration,
    /// When a full download last filled the caches, see `change_download_due` and
    /// `certified_resync_due`
    #[new(default)]
    last_download: ArcSwapOption<Instant>,
    /// Whether a poll found a certified state that differs from the cached one and held back
    /// its full download (see `change_download_due`), with no download since. The first poll
    /// that may download then does so, whatever state it finds: from the newest verified one on
    /// (see `certified_floor`), as replicas may lag behind or replay older states for a while.
    /// Also the cached state, as a loaded snapshot or a reinstall can set `last_change` back
    /// (see `CertifiedListingState::last_change`), so that two states have the same one.
    #[new(default)]
    certified_download_held_back: AtomicBool,
    /// The current time for `last_download`: `Instant::now`, but for tests
    #[new(value = "Arc::new(Instant::now)")]
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    /// The cached registrations, which `get_certificates` and `get_custom_domains` read
    #[new(default)]
    cache: ArcSwap<Entries>,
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
    /// refresh), it also downloads them all if they didn't, which only happens once per
    /// `CERTIFIED_RESYNC_INTERVAL`.
    ///
    /// They are read with certified queries, whose replies the client verifies against the
    /// canister's certified data, so that a single replica can't alter them. Update calls would
    /// achieve the same, but the canister pays for each of them, which every gateway polling
    /// it every few seconds and downloading the registry on every change would make costly.
    ///
    /// A change is read from the canister's certified log of changes, which holds the changes
    /// since the cached registrations (see `apply_changes`), unless the log doesn't hold them
    /// all anymore (or the canister keeps none): then all registrations are downloaded, only
    /// once `min_download_interval` passed since the last such download (see
    /// `change_download_due`).
    ///
    /// Refreshes run one at a time. One that fails leaves the caches as they are.
    pub(crate) async fn refresh(&self, force: bool) -> Result<(), anyhow::Error> {
        let mut sync = self.sync.lock().await;

        // The certified root hash tells every change of the registrations, so a full download
        // that finds no change is only forced rarely
        let force = force && self.certified_resync_due();
        self.refresh_certified(&mut sync, force).await
    }

    /// Whether all registrations should be downloaded although their certified state didn't
    /// change, see `CERTIFIED_RESYNC_INTERVAL`
    fn certified_resync_due(&self) -> bool {
        self.last_download.load().as_deref().is_none_or(|t| {
            (self.clock)().saturating_duration_since(*t) >= self.certified_resync_interval
        })
    }

    /// Whether a change of the registrations, which a poll just found (with the checks of
    /// replays that it takes), may be downloaded in full now. A full download reads and
    /// decrypts all registrations, and changes may come every few seconds (the canister bounds
    /// them per domain only), so one is made only once `min_download_interval` passed since the
    /// caches were last filled. A change found sooner isn't lost: the caches keep the older
    /// state, which every poll compares with the canister's again, so the first poll after that
    /// time downloads it, also if it gets an older or the cached state (see
    /// `certified_download_held_back`). Forced downloads (see `refresh`) aren't held back, nor
    /// are the changes read from the log of changes, which cost as much as they change.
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

    /// When a full download last filled the caches
    #[cfg(test)]
    pub(crate) fn last_full_download(&self) -> Option<Instant> {
        self.last_download.load_full().map(|t| *t)
    }

    /// Whether a full download may run now, which a change that a poll found calls for, or
    /// `force`: changes are paced (see `change_download_due`)
    fn certified_download_due(&self, force: bool) -> bool {
        force || self.change_download_due()
    }

    fn floor(&self) -> Floor {
        *self
            .certified_floor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Records that a verified certificate of `time` showed a certified state of `last_change`,
    /// see `certified_floor`
    fn raise_floor(&self, last_change: u64, time: u64) {
        let mut floor = self
            .certified_floor
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        // Once the last change time went back, a certificate of before doesn't tell when the
        // history since showed the floor (no certificate older than `set_back_at` is taken)
        let set_back_at = self.set_back_at.load(Ordering::SeqCst);
        if last_change > floor.last_change
            || (last_change == floor.last_change && floor.seen_at < set_back_at)
        {
            *floor = Floor {
                last_change,
                seen_at: time,
            };
        } else if last_change == floor.last_change {
            floor.seen_at = floor.seen_at.min(time);
        }
    }

    /// Records it if a verified certificate of `time` shows the canister's last change time
    /// going back to `last_change`: certified after a newer state was (see `certified_floor`).
    /// Then a reinstall or a loaded snapshot set it back, rather than a replica lagging behind
    /// or replaying an older state. The next download reads all registrations (see
    /// `full_download_required`), and no certificate older than this one is taken anymore (see
    /// `set_back_at`).
    fn note_set_back(&self, last_change: u64, time: u64) -> Option<SetBack> {
        let floor = self.floor();
        if last_change >= floor.last_change || time <= floor.seen_at {
            return None;
        }

        if !self.full_download_required.swap(true, Ordering::SeqCst) {
            warn!(
                "{self:?}: the canister's last change time went back from {} to \
                 {last_change}, the next download reads all registrations",
                floor.last_change
            );
        }
        self.set_back_at.fetch_max(time, Ordering::SeqCst);

        Some(SetBack {
            from: floor.last_change,
            to: last_change,
        })
    }

    /// The version from which on the changes bring the cached registrations up to date with a
    /// certified state of `info`, if the canister's log of changes holds them all
    fn changes_base(&self, sync: &SyncState, info: &CertifiedStateInfo) -> Option<u64> {
        let base = sync
            .base
            .filter(|_| !self.full_download_required.load(Ordering::SeqCst))?;
        (info.log_floor? <= base && base <= info.last_change).then_some(base)
    }

    /// Fetches and caches the registrations with certified queries if their certified state
    /// differs from the cached one, or with `force` in any case
    async fn refresh_certified(
        &self,
        sync: &mut SyncState,
        force: bool,
    ) -> Result<(), anyhow::Error> {
        let VerifiedState { info, time } = self.get_certified_state().await?;
        let (last_change, root) = (info.last_change, info.root);

        // A replica can replay a certified state up to `ingress_expiry` old (see
        // `verify_certificate`), but never one older than the cached
        let floor = self.floor();
        let min_last_change = if last_change < floor.last_change {
            warn!(
                "{self:?}: ignoring a certified state of {last_change}, \
                 older than one already verified, of {}",
                floor.last_change
            );

            // If it's a set-back rather than a replay, `get_certified_state` noted it (see
            // `note_set_back`).
            // A newer state that a poll found, but held back the download of, is downloaded
            // once it may be, as if this poll found it, rather than left to a poll that finds
            // it again (see `certified_download_held_back`)
            if !self.certified_download_held_back.load(Ordering::SeqCst)
                || !self.certified_download_due(force)
            {
                return Ok(());
            }
            floor.last_change
        } else {
            // Even if the download fails: any later state must be at least as new
            self.raise_floor(last_change, time);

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

            // The changes since the cached registrations, if the log holds them
            if !force && let Some(since) = self.changes_base(sync, &info) {
                match self.apply_changes(sync, since, last_change).await {
                    Ok(()) => return Ok(()),
                    Err(err) => warn!(
                        "{self:?}: unable to read the changes since {since}, reading all \
                         registrations instead: {err:#}"
                    ),
                }
            }

            // Left for a later poll (the caches keep the older state, see
            // `certified_download_held_back`): as for an unchanged state, after the same checks
            if !self.certified_download_due(force) {
                self.certified_download_held_back
                    .store(true, Ordering::SeqCst);
                return Ok(());
            }
            // Nor any state older than one that a failed read of the changes verified
            last_change.max(self.floor().last_change)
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

        self.cache.store(Arc::new(
            download
                .registrations
                .into_iter()
                .map(|(domain, registration)| (domain, Arc::new(self.cache_entry(registration))))
                .collect(),
        ));
        sync.base = Some(download.first_last_change);
        self.full_download_required.store(false, Ordering::SeqCst);

        self.last_change_time
            .store(download.last_change, Ordering::SeqCst);
        // Registrations of different states aren't those of any: without a root, the next poll
        // reads the changes since the oldest one (or downloads them all again)
        self.certified_root.store(download.root.map(Arc::new));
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

    /// Brings the cached registrations, exactly those of the certified state of `since` (see
    /// `SyncState::base`), up to date with the changes since, from verified pages of the
    /// canister's log of changes of states at or after `min_last_change`. Nothing changes
    /// unless every page verifies, and the log still held every change since `since`.
    ///
    /// The log holds an entry per registration, at the version of its last change: so the
    /// pages from after `since` on hold every registration that changed since, as listed now,
    /// or removed. They may come from different states, as the registrations may change during
    /// the download: a registration that changes moves to the end of the log, after every page
    /// read before, so a later page has it as well. So the result is exactly the registrations of
    /// the last page's state.
    async fn apply_changes(
        &self,
        sync: &mut SyncState,
        since: u64,
        min_last_change: u64,
    ) -> Result<(), anyhow::Error> {
        let mut staged = vec![];
        let mut start = ChangeKey::after(since);
        // No page may come from a state older than any page before it
        let mut min = min_last_change;
        let mut state = None;

        // Each verified page holds exactly the changes from its start up to its next key, which
        // is after the start: so the download moves forward through the log, with at most a
        // page per change and a last one
        for _ in 0..=MAX_MIXED_STATE_REGISTRATIONS {
            let (page, info) = self.get_changes_page(&start, since, min).await?;
            min = min.max(page.last_change);

            if staged.len() + page.items.len() > MAX_MIXED_STATE_REGISTRATIONS {
                return Err(anyhow!(
                    "Too many changes (more than {MAX_MIXED_STATE_REGISTRATIONS})"
                ));
            }

            for change in page.items {
                let entry = change
                    .registered_domain()
                    .map(|r| {
                        self.decrypt_registration(r)
                            .map(|r| Arc::new(self.cache_entry(r)))
                    })
                    .transpose()?;
                staged.push((change.domain, entry));
            }

            match page.next_key {
                Some(next) => start = next,
                None => {
                    state = Some(info);
                    break;
                }
            }
        }

        let Some(state) = state else {
            return Err(anyhow!(
                "Too many pages of changes (more than {})",
                MAX_MIXED_STATE_REGISTRATIONS + 1
            ));
        };

        // Later pages override earlier ones
        let count = staged.len();
        let mut entries = Entries::clone(&self.cache.load());
        for (domain, entry) in staged {
            match entry {
                Some(entry) => entries.insert(domain, entry),
                None => entries.remove(&domain),
            };
        }
        let cached = entries.len();
        self.cache.store(Arc::new(entries));
        sync.base = Some(state.last_change);

        self.last_change_time
            .store(state.last_change, Ordering::SeqCst);
        self.certified_root.store(Some(Arc::new(state.root)));
        self.certified_download_held_back
            .store(false, Ordering::SeqCst);

        info!(
            "Cache updated with {count} changes since {since}, to certified state of {}: \
             {cached} certs",
            state.last_change,
        );
        Ok(())
    }

    /// All registrations of a certified state, downloaded with certified queries as `refresh`
    /// does, but without touching the caches: e.g. to check what the canister stores. Fails if
    /// the registrations kept changing during the download (see `CertifiedDownload::root`).
    ///
    /// It waits for a running refresh, and refreshes wait for it, as both raise
    /// `certified_floor`: a refresh mustn't publish a state older than one that this verified.
    pub async fn certified_registrations(&self) -> Result<Vec<RegisteredDomain>, anyhow::Error> {
        let _sync = self.sync.lock().await;

        // From the verified state on, as a refresh: its probe also deals with a canister whose
        // certified registrations answer `NotReady` (see `certified_not_ready`)
        let VerifiedState { info, time } = self.get_certified_state().await?;
        self.raise_floor(info.last_change, time);
        let min_last_change = self.floor().last_change;

        let download = self.all_registrations_certified(min_last_change).await;

        // A newer state than the cached one, which this verified (also if the download failed),
        // is downloaded by the next refresh, as if its poll had found it but held it back,
        // whatever state its probe gets (see `certified_download_held_back`)
        if self.floor().last_change > self.last_change_time.load(Ordering::SeqCst) {
            self.certified_download_held_back
                .store(true, Ordering::SeqCst);
        }

        let download = download?;
        if download.root.is_none() {
            return Err(anyhow!(
                "the registrations kept changing during the download, up to their certified \
                 state of {}",
                download.last_change
            ));
        }

        Ok(download
            .registrations
            .into_iter()
            .map(|(_, registration)| registration)
            .collect())
    }

    /// Checks a certificate from a query reply (the canister's data certificate) and returns the
    /// canister's certified data from it, and the certificate's time. `Agent::verify` checks
    /// that the subnet that signed it hosts the canister, and that it's no older than the
    /// agent's `ingress_expiry`, which bounds how long a replica can replay an older state.
    fn verify_certificate(&self, certificate: &[u8]) -> Result<(Vec<u8>, u64), anyhow::Error> {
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

        let time = certificate_time(&certificate)?;
        let set_back_at = self.set_back_at.load(Ordering::SeqCst);
        if time < set_back_at {
            return Err(anyhow!(
                "a certificate of {time} ns, older than the one of {set_back_at} ns that showed \
                 the canister's last change time going back: a replay of its history before"
            ));
        }

        Ok((certified_data.to_vec(), time))
    }

    /// The certified state of the registrations: their `last_change`, root hash and log floor.
    /// A set-back that a verified certificate shows is noted (see `note_set_back`), also if the
    /// rest of its reply fails the checks.
    async fn get_certified_state(&self) -> Result<VerifiedState, anyhow::Error> {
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

                let (certified_data, time) = self.verify_certificate(&state.certificate)?;
                let witness = decode_tree(&state.witness)?;
                let info = verify_state_info(&certified_data, &witness)?;
                // The caller deals with an older state, see `refresh_certified`
                self.note_set_back(info.last_change, time);
                if info.last_change != state.last_change {
                    return Err(anyhow!(
                        "certified last change time is {}, the reply has {}",
                        info.last_change,
                        state.last_change
                    ));
                }

                Ok(VerifiedState { info, time })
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
            Ok((certified_data, _)) if certified_data == BUILDING_CERTIFIED_DATA => true,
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

                let (certified_data, time) = self.verify_certificate(&page.certificate)?;
                let witness = decode_tree(&page.witness)?;
                // Whatever else the reply holds, its certificate shows the state
                let (last_change, _) = verify_state(&certified_data, &witness)?;
                if let Some(set_back) = self.note_set_back(last_change, time) {
                    return Err(anyhow::Error::new(set_back));
                }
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
                self.raise_floor(page.last_change, time);

                Ok::<_, anyhow::Error>((page, root))
            }
            .await;

            match verified {
                Ok(v) => return Ok(v),
                // Another replica's page can't change that
                Err(err) if err.is::<SetBack>() => return Err(err),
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

    /// A verified page of the log of changes from `start`, of a certified state at or after
    /// `min_last_change`, whose log still holds every change since `since`, and what that state
    /// tells
    async fn get_changes_page(
        &self,
        start: &ChangeKey,
        since: u64,
        min_last_change: u64,
    ) -> Result<(CertifiedChangesPage, CertifiedStateInfo), anyhow::Error> {
        let input = ListChangesInput {
            start: start.clone(),
            limit: Some(MAX_PAGE_LIMIT),
        };
        let mut error = None;

        // A failed query (or an undecodable reply) may come from a single replica too
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            let verified = async {
                let page = self
                    .query::<_, CertifiedChangesPage, CertifiedListingError>(
                        "list_changes_certified",
                        &input,
                    )
                    .await?;

                let (certified_data, time) = self.verify_certificate(&page.certificate)?;
                let witness = decode_tree(&page.witness)?;
                // Whatever else the reply holds, its certificate shows the state
                let (last_change, _) = verify_state(&certified_data, &witness)?;
                if let Some(set_back) = self.note_set_back(last_change, time) {
                    return Err(anyhow::Error::new(set_back));
                }
                let info = verify_changes(
                    &certified_data,
                    &witness,
                    (start.version, &start.domain),
                    &page.items,
                    page.next_key
                        .as_ref()
                        .map(|k| (k.version, k.domain.as_str())),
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
                self.raise_floor(page.last_change, time);

                Ok::<_, anyhow::Error>((page, info))
            }
            .await;

            match verified {
                // Another replica's page can't change that: the changes since the cached
                // registrations don't tell how the canister's differ from them anymore
                Err(err) if err.is::<SetBack>() => return Err(err),
                // The log doesn't hold every change since `since` anymore (it dropped some
                // removals): retrying can't help
                Ok((_, info)) if info.log_floor.is_none_or(|floor| floor > since) => {
                    return Err(anyhow!(
                        "the log of changes holds those after {:?} only, not all since {since}",
                        info.log_floor
                    ));
                }
                Ok(v) => return Ok(v),
                Err(err) => {
                    warn!(
                        "{self:?}: no verified page of changes from {}/{}: {err:#}",
                        start.version, start.domain
                    );
                    error = Some(err);
                }
            }
        }

        Err(error
            .unwrap_or_else(|| anyhow!("no attempt"))
            .context(format!(
                "no verified page of changes from {}/{}",
                start.version, start.domain
            )))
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
            let mut first = None;
            let mut state = None;
            let mut consistent = true;

            // Each verified page holds exactly the certified registrations from its start key up
            // to its next key, which is after the start key: so the download moves forward
            // through them, with at most a page per registration and a last one.
            for _ in 0..=MAX_MIXED_STATE_REGISTRATIONS {
                let (page, root) = self.get_certified_page(start_key.clone(), min).await?;
                min = min.max(page.last_change);
                let first_last_change = *first.get_or_insert(page.last_change);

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
                    let domain = reg.domain.clone();
                    registrations.push((domain, self.decrypt_registration(reg)?));
                }

                start_key = page.next_key;
                if start_key.is_none() {
                    let (last_change, root) = page_state;
                    return Ok(CertifiedDownload {
                        registrations,
                        first_last_change,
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

    /// The entry of the caches for a registration: its certificate and key, and its custom
    /// domain
    fn cache_entry(&self, registration: RegisteredDomain) -> (Pem, CustomDomain) {
        (
            Pem([registration.cert, registration.priv_key].concat()),
            CustomDomain {
                name: registration.domain,
                canister_id: registration.canister_id,
                timestamp: 0,
                priority: self.priority,
                flags: self.custom_domain_flags,
            },
        )
    }

    /// Decrypts and converts a registration from the canister
    fn decrypt_registration(
        &self,
        mut reg: RegisteredDomainApi,
    ) -> Result<RegisteredDomain, RepositoryError> {
        reg.enc_cert = self.decrypt_field(FIELD_CERT, &reg.domain, &reg.enc_cert)?;
        reg.enc_priv_key = self.decrypt_field(FIELD_PRIV_KEY, &reg.domain, &reg.enc_priv_key)?;

        RegisteredDomain::try_from(reg).map_err(|err| {
            RepositoryError::InternalError(anyhow!("Failed to convert RegisteredDomain: {err}"))
        })
    }

    /// Encrypts sensitive data before sending it to canister
    fn encrypt_field(&self, field: &str, data: &[u8]) -> Result<Vec<u8>, RepositoryError> {
        self.certificate_cipher.encrypt(data).map_err(|err| {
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
        self.certificate_cipher.decrypt(data).map_err(|err| {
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
            issued_certificate.cert = self.encrypt_field(FIELD_CERT, &issued_certificate.cert)?;

            issued_certificate.priv_key =
                self.encrypt_field(FIELD_PRIV_KEY, &issued_certificate.priv_key)?;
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
}

#[async_trait]
impl ProvidesCertificates for CanisterClient {
    async fn get_certificates(&self) -> Result<Vec<Pem>, crate::tls::Error> {
        Ok(self
            .cache
            .load()
            .values()
            .map(|entry| entry.0.clone())
            .collect())
    }
}

#[async_trait]
impl ProvidesCustomDomains for CanisterClient {
    async fn get_custom_domains(&self) -> Result<Vec<CustomDomain>, anyhow::Error> {
        Ok(self
            .cache
            .load()
            .values()
            .map(|entry| entry.1.clone())
            .collect())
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
        sync::Mutex,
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

    /// Reversible, observable stand-in for the real cipher: encryption prepends a marker,
    /// decryption strips it, so tests can tell whether data went through the cipher at all
    /// and in which direction.
    #[derive(Debug)]
    struct PrefixCipher;

    /// What [`PrefixCipher`] produces for `data`
    fn enc(data: &[u8]) -> Vec<u8> {
        [ENC, data].concat()
    }

    impl CiphersCertificates for PrefixCipher {
        fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CipherError> {
            Ok(enc(data))
        }

        fn decrypt(&self, encrypted_data: &[u8]) -> Result<Vec<u8>, CipherError> {
            encrypted_data
                .strip_prefix(ENC)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| CipherError::DecryptionFailed("missing marker".into()))
        }
    }

    /// Cipher that always fails, to exercise the error-mapping paths.
    #[derive(Debug)]
    struct FailingCipher;

    impl CiphersCertificates for FailingCipher {
        fn encrypt(&self, _: &[u8]) -> Result<Vec<u8>, CipherError> {
            Err(CipherError::EncryptionFailed("no key".into()))
        }

        fn decrypt(&self, _: &[u8]) -> Result<Vec<u8>, CipherError> {
            Err(CipherError::DecryptionFailed("no key".into()))
        }
    }

    // ---------------------------------------------------------------------------------------
    // Mock replica
    // ---------------------------------------------------------------------------------------

    /// What the mock replica answers for the next call of a given method.
    enum Reply {
        /// A successful reply carrying a Candid-encoded `Result<R, E>`
        Candid(Vec<u8>),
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
    }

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
            // The client reads nothing from the state tree but through certified queries
            EnvelopeContent::ReadState { .. } => {
                return (StatusCode::BAD_REQUEST, "read_state is not mocked").into_response();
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
        // Every change is downloaded at once, see `certified_downloads_of_changes_are_paced`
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
            enc_cert: enc(&[b"CERT-", suffix.as_bytes()].concat()),
            enc_priv_key: enc(&[b"KEY-", suffix.as_bytes()].concat()),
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
    // has_next_task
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
        assert_eq!(issued.enc_cert, enc(b"CERT"));
        assert_eq!(issued.enc_priv_key, enc(b"KEY"));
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

    // ---------------------------------------------------------------------------------------
    // Certified queries
    // ---------------------------------------------------------------------------------------

    use ic_custom_domains_canister_api::{
        ListedRegistration, RegistrationChange,
        certification::{
            CertifiedListing, change_hash, change_label, encode_tree, registration_hash,
        },
    };

    /// The certified registrations that a canister serves
    struct FakeCanister {
        records: Vec<RegisteredDomainApi>,
        listing: CertifiedListing,
        /// Its log of changes, in label order, if it keeps one
        log: Option<Vec<RegistrationChange>>,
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
                log: None,
                last_change,
                page_size: 2,
                certificate_age: Duration::ZERO,
                certificate_time: None,
                certified_canister: principal!(CANISTER_ID),
            }
        }

        /// A canister that keeps a log of changes, complete from `log_floor` on: with the
        /// `listed` registrations, at the version of their last change (which their certificate
        /// tells, see `logged_certs`), and the `removed` ones, at the version of their removal
        fn logged(
            listed: &[(&str, u64)],
            removed: &[(&str, u64)],
            last_change: u64,
            log_floor: u64,
        ) -> Self {
            let mut canister = Self::new(&[], last_change);

            canister.records = listed
                .iter()
                .map(|(d, v)| api_domain(d, &format!("{d}@{v}")))
                .collect();
            canister.records.sort_by(|a, b| a.domain.cmp(&b.domain));

            let mut log = listed
                .iter()
                .map(|&(domain, version)| {
                    let r = canister
                        .records
                        .iter()
                        .find(|r| r.domain == domain)
                        .unwrap();
                    RegistrationChange {
                        version,
                        domain: domain.to_string(),
                        registration: Some(ListedRegistration {
                            canister_id: r.canister_id,
                            enc_cert: r.enc_cert.clone(),
                            enc_priv_key: r.enc_priv_key.clone(),
                        }),
                    }
                })
                .chain(removed.iter().map(|&(domain, version)| RegistrationChange {
                    version,
                    domain: domain.to_string(),
                    registration: None,
                }))
                .collect::<Vec<_>>();
            log.sort_by_key(|c| change_label(c.version, &c.domain));

            canister.listing = CertifiedListing::with_log_floor(log_floor);
            for r in &canister.records {
                canister.listing.upsert(&r.domain, registration_hash(r));
            }
            for c in &log {
                canister
                    .listing
                    .insert_change(c.version, &c.domain, change_hash(c));
            }
            canister.log = Some(log);
            canister
        }

        /// The same canister, with its tree of registrations built in another order, as an
        /// upgrade rebuilds it: with other root hashes for the same registrations
        fn rebuilt(&self) -> Self {
            let log = self.log.clone().unwrap();
            let mut listing = CertifiedListing::with_log_floor(self.listing.log_floor().unwrap());
            for r in self.records.iter().rev() {
                listing.upsert(&r.domain, registration_hash(r));
            }
            for c in log.iter().rev() {
                listing.insert_change(c.version, &c.domain, change_hash(c));
            }

            let mut canister = Self::new(&[], self.last_change);
            canister.records = self.records.clone();
            canister.listing = listing;
            canister.log = Some(log);
            canister
        }

        fn root(&self) -> [u8; 32] {
            self.listing.root()
        }

        /// A page of its log of changes from `start`
        fn changes_page(&self, start: &ChangeKey) -> CertifiedChangesPage {
            let log = self.log.as_ref().expect("a canister with a log of changes");
            let start_label = change_label(start.version, &start.domain);
            let mut from = log
                .iter()
                .filter(|c| change_label(c.version, &c.domain) >= start_label);
            let items = from
                .by_ref()
                .take(self.page_size)
                .cloned()
                .collect::<Vec<_>>();
            let next_key = from.next().map(|c| ChangeKey {
                version: c.version,
                domain: c.domain.clone(),
            });

            let last_item = items.last().map(|c| change_label(c.version, &c.domain));
            let next = next_key
                .as_ref()
                .map(|k| change_label(k.version, &k.domain));
            let witness = self.listing.changes_witness(
                &start_label,
                last_item.as_deref(),
                next.as_deref(),
                self.last_change,
            );

            CertifiedChangesPage {
                items,
                next_key,
                last_change: self.last_change,
                certificate: self.certificate(),
                witness: encode_tree(&witness),
            }
        }

        /// Programs the mock to serve every page of its changes since `since`, in order
        fn program_changes(&self, mock: &Mock, since: u64) {
            let mut start = ChangeKey::after(since);
            loop {
                let page = self.changes_page(&start);
                let next = page.next_key.clone();
                mock.reply::<_, CertifiedListingError>("list_changes_certified", Ok(page));
                match next {
                    Some(next) => start = next,
                    None => return,
                }
            }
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
        client
            .cache
            .load()
            .values()
            .map(|entry| entry.0.clone())
            .collect()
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

    /// The certificates of `FakeCanister::logged` registrations
    fn logged_certs(listed: &[(&str, u64)]) -> Vec<Pem> {
        let mut listed = listed.to_vec();
        listed.sort_unstable();
        listed
            .iter()
            .map(|(d, v)| Pem(format!("CERT-{d}@{v}KEY-{d}@{v}").into_bytes()))
            .collect()
    }

    /// Methods called from the `from`-th call on
    fn methods_since(mock: &Mock, from: usize) -> Vec<String> {
        mock.methods().split_off(from)
    }

    /// A client that read `canister` with certified queries
    async fn certified_client(mock: &Mock, canister: &FakeCanister) -> CanisterClient {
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
                "get_certified_listing_state",
                "list_certificates_page_certified",
                "list_certificates_page_certified"
            ]
        );
        assert!(!state.calls.iter().any(|x| x.update), "must be queries");

        // Full pages are requested, each from the previous one's next key
        let input = state.arg::<ListCertificatesPageInput>(2);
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
    }

    #[tokio::test]
    async fn certified_refresh_converts_the_registrations() {
        let mock = Mock::start().await;
        let client = certified_client(&mock, &FakeCanister::new(&["a.example.com"], 555)).await;

        // The certificate cache holds the decrypted cert followed by the private key
        assert_eq!(
            client.get_certificates().await.unwrap(),
            vec![Pem(b"CERT-a.example.comKEY-a.example.com".to_vec())]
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
    }

    #[tokio::test]
    async fn a_failed_certified_refresh_leaves_the_caches_intact() {
        let mock = Mock::start().await;
        let client = certified_client(&mock, &FakeCanister::new(DOMAINS, 500)).await;

        // A changed state, whose pages aren't served
        let changed = FakeCanister::new(&DOMAINS[..1], 501);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("unable to fetch certified registrations"),
            "unexpected error: {err:#}"
        );

        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);
    }

    #[tokio::test]
    async fn certified_refresh_propagates_decryption_failures() {
        let mock = Mock::start().await;
        FakeCanister::new(DOMAINS, 500).program(&mock);

        let client = mock.client(Arc::new(FailingCipher));
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("Failed to decrypt data"),
            "unexpected error: {err:#}"
        );
        assert!(cached_certs(&client).is_empty());
    }

    #[tokio::test]
    async fn certified_refresh_rejects_a_malformed_domain() {
        let mock = Mock::start().await;
        // Certified as it is: the canister stored it
        FakeCanister::new(&[BAD_DOMAIN], 500).program(&mock);

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("Failed to convert RegisteredDomain"),
            "unexpected error: {err:#}"
        );
        assert!(cached_certs(&client).is_empty());
    }

    #[tokio::test]
    async fn certified_registrations_are_those_of_a_verified_state() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);
        canister.program(&mock);

        let client = mock.client(Arc::new(PrefixCipher));
        let registrations = client.certified_registrations().await.unwrap();
        assert_eq!(
            registrations
                .iter()
                .map(|r| r.domain.to_string())
                .collect::<Vec<_>>(),
            DOMAINS
        );
        // The state is probed first, and the caches aren't touched
        assert_eq!(
            mock.methods(),
            [
                "get_certified_listing_state",
                "list_certificates_page_certified",
                "list_certificates_page_certified"
            ]
        );
        assert!(cached_certs(&client).is_empty());
        assert_eq!(client.floor().last_change, 500);

        // Not from a state older than one verified before (as replicas replaying it serve, with
        // older certificates)
        let mut older = FakeCanister::new(DOMAINS, 400);
        older.certificate_time = Some(now_ns() - 5_000_000_000);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(older.state()));
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<_, CertifiedListingError>(
                "list_certificates_page_certified",
                Ok(older.page(None)),
            );
        }
        let err = client.certified_registrations().await.unwrap_err();
        assert!(format!("{err:#}").contains("older than 500"), "{err:#}");
    }

    /// A newer state that `certified_registrations` verified is downloaded by the next refresh,
    /// though its probe then gets the older, cached state (from a replica lagging behind)
    #[tokio::test]
    async fn refreshes_download_a_newer_state_that_certified_registrations_verified() {
        let mock = Mock::start().await;
        let old = FakeCanister::new(DOMAINS, 500);
        let client = certified_client(&mock, &old).await;

        let new = FakeCanister::new(&DOMAINS[..2], 600);
        new.program(&mock);
        client.certified_registrations().await.unwrap();
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));

        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(old.state()));
        new.program_pages(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), certs_of(&DOMAINS[..2]));
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 600);
    }

    #[tokio::test]
    async fn certified_registrations_of_mixed_states_are_rejected() {
        let mock = Mock::start().await;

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

        let client = mock.client(Arc::new(PrefixCipher));
        let err = client.certified_registrations().await.unwrap_err();
        assert!(
            format!("{err:#}").contains("kept changing during the download"),
            "{err:#}"
        );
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
        let state = client.get_certified_state().await.unwrap().info;
        assert_eq!((state.last_change, state.root), (500, canister.root()));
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
        // Replayed states were certified before the newer ones
        let mut older = FakeCanister::new(&DOMAINS[..1], 500);
        older.certificate_time = Some(now_ns() - 5_000_000_000);
        let current = FakeCanister::new(DOMAINS, 600);
        let mut replayed = FakeCanister::new(DOMAINS, 600);
        replayed.certificate_time = Some(now_ns() - 5_000_000_000);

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
                Ok(replayed.page(None)),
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
    async fn a_restarted_download_takes_no_state_older_than_seen() {
        let mock = Mock::start().await;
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
        // Replayed pages were certified before the newer state's
        let mut replayed = FakeCanister::new(DOMAINS, 500);
        replayed.certificate_time = Some(now_ns() - 5_000_000_000);
        replayed.program_pages(&mock);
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
    async fn failed_certified_queries_are_retried() {
        let mock = Mock::start().await;
        let canister = FakeCanister::new(DOMAINS, 500);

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
        assert_eq!(cached_certs(&client), certs_of(DOMAINS));
        assert_eq!(count(&mock, "get_certified_listing_state"), 2);
    }

    #[tokio::test]
    async fn certified_downloads_are_bounded_by_registrations_not_pages() {
        let names = (0..=MAX_REGISTRATIONS)
            .map(|i| format!("d{i:05}.example.com"))
            .collect::<Vec<_>>();
        let names = names.iter().map(String::as_str).collect::<Vec<_>>();

        // Many small pages are fine (pages are cut by size too)
        let mut canister = FakeCanister::new(&names[..15], 500);
        canister.page_size = 2;
        let mock = Mock::start().await;
        let client = certified_client(&mock, &canister).await;
        assert_eq!(cached_certs(&client).len(), 15);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 8);

        // More registrations than `MAX_REGISTRATIONS` aren't
        let mut canister = FakeCanister::new(&names, 500);
        canister.page_size = 400;
        let mock = Mock::start().await;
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

    /// Changes are downloaded at most once per `min_download_interval`: every poll still finds
    /// and checks the change, only its download waits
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

    /// Registrations downloaded from several certified states (see `CertifiedDownload::root`)
    /// are downloaded again once the pacing allows it, as those of one state
    #[tokio::test]
    async fn mixed_certified_downloads_are_paced() {
        let mock = Mock::start().await;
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
        assert_eq!(client.floor().last_change, 501);
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);

        // Replicas that lag behind serve the older state, certified before the newer one
        let mut lagging = certified_at(500);
        lagging.certificate_time = Some(client.floor().seen_at - 1_000_000_000);

        // A page of the older state, which is refused, before one of the newer state
        mock.reply::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(lagging.page(None)),
        );
        new.program_pages(&mock);

        let mut downloads = vec![];
        for poll in 2..=7 {
            advance(&clock, POLL);
            mock.reply::<_, CertifiedListingError>(
                "get_certified_listing_state",
                Ok(lagging.state()),
            );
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

    /// Without pacing, every change is downloaded by the next poll
    #[tokio::test]
    async fn unpaced_downloads_follow_every_change() {
        let mock = Mock::start().await;
        let mut client = certified_client(&mock, &certified_at(500)).await;
        let clock = virtual_clock(&mut client, Duration::ZERO);
        let mut polls = PacedPolls {
            mock: &mock,
            client: &client,
            clock,
            pages: "list_certificates_page_certified",
            serve: serve_certified,
            last_change: 500,
            now: Duration::ZERO,
        };

        let downloads = polls.run(12, 1).await;
        assert_eq!(downloads, (1..=12).map(|i| POLL * i).collect::<Vec<_>>());
    }

    // ---------------------------------------------------------------------------------------
    // The log of changes
    // ---------------------------------------------------------------------------------------

    const A: &str = "a.example.com";
    const B: &str = "b.example.com";
    const C: &str = "c.example.com";
    const D: &str = "d.example.com";

    /// A client that read the registrations of a canister with a log of changes, at 500
    async fn logged_client(mock: &Mock) -> CanisterClient {
        let canister = FakeCanister::logged(&[(A, 400), (B, 450), (C, 500)], &[], 500, 100);
        let client = certified_client(mock, &canister).await;
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (C, 500)])
        );
        client
    }

    /// The canister of `logged_client` after a few changes, at 600
    fn changed_at_600() -> FakeCanister {
        FakeCanister::logged(&[(A, 400), (C, 600), (D, 600)], &[(B, 600)], 600, 100)
    }

    #[tokio::test]
    async fn changes_are_read_from_the_log() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;

        let changed = changed_at_600();
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        changed.program_changes(&mock, 500);
        let from = calls(&mock);
        client.refresh(false).await.unwrap();

        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (C, 600), (D, 600)])
        );
        let domains = client.get_custom_domains().await.unwrap();
        assert_eq!(
            domains
                .iter()
                .map(|d| d.name.to_string())
                .collect::<Vec<_>>(),
            [A, C, D]
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 600);
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&changed.root())
        );

        // The changes since 500 only, in two pages
        assert_eq!(
            methods_since(&mock, from),
            [
                "get_certified_listing_state",
                "list_changes_certified",
                "list_changes_certified"
            ]
        );
        let state = mock.state();
        let first = state.arg::<ListChangesInput>(from + 1);
        assert_eq!(first.start, ChangeKey::after(500));
        assert_eq!(first.limit, Some(MAX_PAGE_LIMIT));
        assert!(!state.calls.iter().any(|x| x.update), "must be queries");

        // The changes since are read from there on
        let later = FakeCanister::logged(&[(A, 400), (C, 600)], &[(B, 600), (D, 700)], 700, 100);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(later.state()));
        later.program_changes(&mock, 600);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), logged_certs(&[(A, 400), (C, 600)]));
        assert_eq!(count(&mock, "list_certificates_page_certified"), 2);
    }

    #[tokio::test]
    async fn changes_that_the_log_dropped_are_downloaded_in_full() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;

        // The log holds the changes since 550 only: those since 500 can't be read from it
        let changed = FakeCanister::logged(&[(A, 400), (C, 600), (D, 600)], &[], 600, 550);
        changed.program(&mock);
        let from = calls(&mock);
        client.refresh(false).await.unwrap();

        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (C, 600), (D, 600)])
        );
        assert_eq!(count(&mock, "list_changes_certified"), 0);
        assert_eq!(
            downloads_since(&mock, "list_certificates_page_certified", from),
            1
        );
    }

    #[tokio::test]
    async fn the_log_floor_is_checked_on_every_page() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;

        // The log drops the changes the download started from while it runs
        let changed = changed_at_600();
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        let first = changed.changes_page(&ChangeKey::after(500));
        let next = first.next_key.clone().unwrap();
        mock.reply::<_, CertifiedListingError>("list_changes_certified", Ok(first));
        let mut pruned = FakeCanister::logged(&[(A, 400), (C, 600), (D, 600)], &[], 600, 600);
        pruned.last_change = 600;
        mock.reply::<_, CertifiedListingError>(
            "list_changes_certified",
            Ok(pruned.changes_page(&next)),
        );
        pruned.program_pages(&mock);
        let from = calls(&mock);
        client.refresh(false).await.unwrap();

        // Not retried: all registrations are downloaded instead
        assert_eq!(count(&mock, "list_changes_certified"), 2);
        assert_eq!(
            downloads_since(&mock, "list_certificates_page_certified", from),
            1
        );
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (C, 600), (D, 600)])
        );
    }

    #[tokio::test]
    async fn forged_pages_of_changes_are_retried_and_never_cached() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;

        // The first page comes from a replica that dropped the removal, its retry doesn't
        let changed = changed_at_600();
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        let mut forged = changed.changes_page(&ChangeKey::after(500));
        forged.items.remove(0);
        mock.reply::<_, CertifiedListingError>("list_changes_certified", Ok(forged));
        changed.program_changes(&mock, 500);
        client.refresh(false).await.unwrap();
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (C, 600), (D, 600)])
        );
        assert_eq!(count(&mock, "list_changes_certified"), 3);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 2);

        // Only forged pages: no change is taken, and all registrations are downloaded instead
        let later = FakeCanister::logged(&[(A, 400), (C, 600)], &[(B, 600), (D, 700)], 700, 100);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(later.state()));
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            let mut forged = later.changes_page(&ChangeKey::after(600));
            // A removal passed off as a registration
            forged.items[0].registration = Some(ListedRegistration {
                canister_id: principal!(CANISTER_ID),
                enc_cert: enc(b"CERT-x"),
                enc_priv_key: enc(b"KEY-x"),
            });
            mock.reply::<_, CertifiedListingError>("list_changes_certified", Ok(forged));
        }
        later.program_pages(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), logged_certs(&[(A, 400), (C, 600)]));
        assert_eq!(count(&mock, "list_certificates_page_certified"), 3);
    }

    #[tokio::test]
    async fn changes_made_during_the_download_are_read_from_later_pages() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;

        // One change per page. After the first page, C changes again: it moves to the end of the
        // log, past the pages read already.
        let mut at_600 = changed_at_600();
        at_600.page_size = 1;
        let mut at_601 =
            FakeCanister::logged(&[(A, 400), (C, 601), (D, 600)], &[(B, 600)], 601, 100);
        at_601.page_size = 1;

        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(at_600.state()));
        let first = at_600.changes_page(&ChangeKey::after(500));
        assert_eq!(first.items[0].domain, B);
        let mut next = first.next_key.clone().unwrap();
        mock.reply::<_, CertifiedListingError>("list_changes_certified", Ok(first));
        loop {
            let page = at_601.changes_page(&next);
            let following = page.next_key.clone();
            mock.reply::<_, CertifiedListingError>("list_changes_certified", Ok(page));
            match following {
                Some(n) => next = n,
                None => break,
            }
        }

        client.refresh(false).await.unwrap();
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (C, 601), (D, 600)])
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 601);
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&at_601.root())
        );
        assert_eq!(count(&mock, "list_certificates_page_certified"), 2);
    }

    #[tokio::test]
    async fn an_upgrade_that_changed_nothing_reads_no_change() {
        let mock = Mock::start().await;
        // Enough registrations for the shape of the tree to depend on its history
        let names = (0..8)
            .map(|i| format!("d{i}.example.com"))
            .collect::<Vec<_>>();
        let listed = names.iter().map(|n| (n.as_str(), 500)).collect::<Vec<_>>();
        let canister = FakeCanister::logged(&listed, &[], 500, 100);
        let client = certified_client(&mock, &canister).await;

        // Its tree is built anew: the same registrations and last change time, another root
        let upgraded = canister.rebuilt();
        assert_ne!(upgraded.root(), canister.root());
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(upgraded.state()));
        upgraded.program_changes(&mock, 500);
        let from = calls(&mock);
        client.refresh(false).await.unwrap();

        assert_eq!(
            methods_since(&mock, from),
            ["get_certified_listing_state", "list_changes_certified"]
        );
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&upgraded.root())
        );
        assert_eq!(cached_certs(&client), logged_certs(&listed));

        // Unchanged since
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(upgraded.state()));
        let from = calls(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(methods_since(&mock, from), ["get_certified_listing_state"]);
    }

    #[tokio::test]
    async fn canisters_without_a_log_are_read_in_full() {
        let mock = Mock::start().await;
        let client = certified_client(&mock, &FakeCanister::new(DOMAINS, 500)).await;

        let changed = FakeCanister::new(&DOMAINS[..2], 600);
        changed.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), certs_of(&DOMAINS[..2]));
        assert_eq!(count(&mock, "list_changes_certified"), 0);
    }

    #[tokio::test]
    async fn changes_that_fail_to_read_are_downloaded_in_full() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;

        let changed = changed_at_600();
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<CertifiedChangesPage, _>(
                "list_changes_certified",
                Err(CertifiedListingError::InternalError("failed".into())),
            );
        }
        changed.program_pages(&mock);
        client.refresh(false).await.unwrap();

        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (C, 600), (D, 600)])
        );
        assert_eq!(count(&mock, "list_certificates_page_certified"), 4);

        // The next changes are read from the log again
        let later = FakeCanister::logged(&[(A, 400), (C, 600)], &[(B, 600), (D, 700)], 700, 100);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(later.state()));
        later.program_changes(&mock, 600);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), logged_certs(&[(A, 400), (C, 600)]));
        assert_eq!(count(&mock, "list_certificates_page_certified"), 4);
    }

    #[tokio::test]
    async fn a_last_change_set_back_is_read_in_full_after_lagging_replicas_are_not() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;
        let floor = client.floor();
        assert_eq!(floor.last_change, 500);

        // A replica that lags behind serves an older state, certified before the newer one
        let mut lagging = FakeCanister::logged(&[(A, 400), (B, 450)], &[], 450, 100);
        lagging.certificate_time = Some(floor.seen_at - 1_000_000_000);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(lagging.state()));
        client.refresh(false).await.unwrap();

        // ... which doesn't keep the changes since from being read from the log
        let changed = changed_at_600();
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        changed.program_changes(&mock, 500);
        client.refresh(false).await.unwrap();
        assert_eq!(count(&mock, "list_changes_certified"), 2);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 2);

        // The canister's last change time went back (e.g. a snapshot was loaded): an older
        // state certified after the newer one
        let set_back = FakeCanister::logged(&[(A, 400), (B, 450)], &[], 450, 100);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(set_back.state()));
        client.refresh(false).await.unwrap();
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (C, 600), (D, 600)])
        );

        // Its changes since don't tell how it differs from the cached registrations: they are
        // all read again
        let later = FakeCanister::logged(&[(A, 400), (B, 450), (D, 700)], &[], 700, 100);
        later.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (D, 700)])
        );
        assert_eq!(count(&mock, "list_changes_certified"), 2);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 4);

        // And then from the log again
        let after = FakeCanister::logged(&[(A, 400), (B, 450)], &[(D, 800)], 800, 100);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(after.state()));
        after.program_changes(&mock, 700);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), logged_certs(&[(A, 400), (B, 450)]));
        assert_eq!(count(&mock, "list_changes_certified"), 3);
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

    /// A full download whose pages came from different states leaves the cache with some
    /// registrations of an older state: the next poll reads the changes since the oldest page's
    /// state, which brings it to the canister's
    #[tokio::test]
    async fn changes_since_a_mixed_download_repair_it() {
        let mock = Mock::start().await;

        // Every download sees a change between its pages (a z registration replaced by the next
        // one), and the last one sees B renewed as well, in a page already read
        let names = (0..4)
            .map(|i| format!("z{i}.example.com"))
            .collect::<Vec<_>>();
        let states = (0..4u64)
            .map(|i| {
                let version = 500 + i;
                let b = if i == 3 { 503 } else { 450 };
                let listed = [
                    (A, 400),
                    (B, b),
                    (C, 500),
                    (names[i as usize].as_str(), version),
                ];
                let removed = (0..i)
                    .map(|j| (names[j as usize].as_str(), 501 + j))
                    .collect::<Vec<_>>();
                FakeCanister::logged(&listed, &removed, version, 100)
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
                Ok(pair[1].page(Some(C))),
            );
        }

        let client = mock.client(Arc::new(PrefixCipher));
        client.refresh(false).await.unwrap();
        assert!(client.certified_root.load().is_none());
        // B of state 502, from the last download's first page
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (C, 500), (&names[3], 503)])
        );

        let last = &states[3];
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(last.state()));
        last.program_changes(&mock, 502);
        let from = calls(&mock);
        client.refresh(false).await.unwrap();

        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 503), (C, 500), (&names[3], 503)])
        );
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&last.root())
        );
        assert_eq!(
            mock.state().arg::<ListChangesInput>(from + 1).start,
            ChangeKey::after(502)
        );
        assert_eq!(count(&mock, "list_certificates_page_certified"), 6);
    }

    /// A read of the changes that verified a newer state than the poll's, and then failed, falls
    /// back to a full download of no older state
    #[tokio::test]
    async fn a_full_download_after_failed_changes_takes_no_older_state() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;

        // The poll finds 600, the first page of changes verifies 700, the next one fails. The
        // pages of 600 that replicas serve later were certified before 700.
        let mut at_600 = changed_at_600();
        at_600.certificate_time = Some(now_ns() - 5_000_000_000);
        let at_700 = FakeCanister::logged(&[(A, 400), (C, 600)], &[(B, 600), (D, 700)], 700, 100);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(at_600.state()));
        let first = at_700.changes_page(&ChangeKey::after(500));
        assert!(first.next_key.is_some());
        mock.reply::<_, CertifiedListingError>("list_changes_certified", Ok(first));
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<CertifiedChangesPage, _>(
                "list_changes_certified",
                Err(CertifiedListingError::InternalError("failed".into())),
            );
        }

        // The pages of 600 are older than a verified state now: none is taken
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<_, CertifiedListingError>(
                "list_certificates_page_certified",
                Ok(at_600.page(None)),
            );
        }
        let err = client.refresh(false).await.unwrap_err();
        assert!(format!("{err:#}").contains("older than 700"), "{err:#}");
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (C, 500)])
        );

        at_700.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), logged_certs(&[(A, 400), (C, 600)]));
    }

    /// After the canister's last change time went back, a replica may replay a state of the
    /// history before (while the agent takes its certificate), newer than the cached one: it's
    /// rejected, so that it can't pass for the full download that a set-back state calls for
    #[tokio::test]
    async fn the_history_before_a_set_back_is_never_taken() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;
        let seen_at = client.floor().seen_at;

        // Set back, certified after the cached state was
        let set_back = FakeCanister::logged(&[(A, 400), (B, 450)], &[], 450, 100);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(set_back.state()));
        client.refresh(false).await.unwrap();

        // A state of before, certified before that
        let mut replayed = changed_at_600();
        replayed.certificate_time = Some(seen_at + 1);
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<_, CertifiedListingError>(
                "get_certified_listing_state",
                Ok(replayed.state()),
            );
        }
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("a replay of its history before"),
            "{err:#}"
        );
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (C, 500)])
        );

        // The canister's state since is read in full
        let after = FakeCanister::logged(&[(A, 400), (D, 700)], &[(B, 700)], 700, 100);
        after.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), logged_certs(&[(A, 400), (D, 700)]));
        assert_eq!(count(&mock, "list_changes_certified"), 0);
    }

    /// Valid pages of changes of an older state than the probe's, or than a page before, are
    /// retried, and the changes still end at the newest state
    #[tokio::test]
    async fn pages_of_changes_of_older_states_are_retried() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;

        // Certified in the order of their states, as replicas replaying older states serve them
        let at = now_ns();
        let mut at_550 = FakeCanister::logged(&[(A, 400), (B, 450), (C, 550)], &[], 550, 100);
        at_550.certificate_time = Some(at - 1_000_000_000);
        let mut at_600 = changed_at_600();
        at_600.certificate_time = Some(at);
        let mut at_610 =
            FakeCanister::logged(&[(A, 400), (C, 600), (D, 610)], &[(B, 600)], 610, 100);
        at_610.certificate_time = Some(at + 1_000_000_000);

        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(at_600.state()));
        // Older than the probe
        mock.reply::<_, CertifiedListingError>(
            "list_changes_certified",
            Ok(at_550.changes_page(&ChangeKey::after(500))),
        );
        let first = at_610.changes_page(&ChangeKey::after(500));
        let next = first.next_key.clone().unwrap();
        mock.reply::<_, CertifiedListingError>("list_changes_certified", Ok(first));
        // Older than the page before
        mock.reply::<_, CertifiedListingError>(
            "list_changes_certified",
            Ok(at_600.changes_page(&next)),
        );
        mock.reply::<_, CertifiedListingError>(
            "list_changes_certified",
            Ok(at_610.changes_page(&next)),
        );

        client.refresh(false).await.unwrap();
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (C, 600), (D, 610)])
        );
        assert_eq!(
            client.certified_root.load_full().as_deref(),
            Some(&at_610.root())
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 610);
        assert_eq!(count(&mock, "list_changes_certified"), 4);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 2);
    }

    /// A page of changes may show the canister's last change time going back, though the probe
    /// didn't: the changes read are discarded, as they don't tell how the canister's
    /// registrations differ from the cached ones, and all of them are read instead
    #[tokio::test]
    async fn a_set_back_shown_by_a_page_of_changes_calls_for_a_full_download() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;
        let at = now_ns();

        // A probe of 600, then a page of 450 certified after it: C, registered at 500, isn't
        // registered anymore, and no tombstone tells it
        let mut at_600 = changed_at_600();
        at_600.certificate_time = Some(at);
        let mut set_back = FakeCanister::logged(&[(A, 400), (B, 450)], &[], 450, 100);
        set_back.certificate_time = Some(at + 1_000_000_000);
        let mut at_700 = FakeCanister::logged(&[(A, 400), (B, 450), (D, 700)], &[], 700, 100);
        at_700.certificate_time = Some(at + 2_000_000_000);

        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(at_600.state()));
        mock.reply::<_, CertifiedListingError>(
            "list_changes_certified",
            Ok(set_back.changes_page(&ChangeKey::after(500))),
        );
        at_700.program_pages(&mock);
        client.refresh(false).await.unwrap();

        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (D, 700)])
        );
        assert_eq!(count(&mock, "list_changes_certified"), 1);
        assert!(!client.full_download_required.load(Ordering::SeqCst));
    }

    /// A page of a full download may show the canister's last change time going back, though
    /// the probe didn't: the download ends without a retry and leaves the caches as they are,
    /// and the next download reads all registrations again
    #[tokio::test]
    async fn a_set_back_shown_by_a_page_of_a_full_download_ends_it() {
        let mock = Mock::start().await;
        let mut client = logged_client(&mock).await;
        client.certified_resync_interval = Duration::ZERO;
        let at = now_ns();

        // A forced refresh probes 600, then gets a page of 450 certified after it
        let mut at_600 = changed_at_600();
        at_600.certificate_time = Some(at);
        let mut set_back = FakeCanister::logged(&[(A, 400), (B, 450)], &[], 450, 100);
        set_back.certificate_time = Some(at + 1_000_000_000);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(at_600.state()));
        mock.reply::<_, CertifiedListingError>(
            "list_certificates_page_certified",
            Ok(set_back.page(None)),
        );
        let from = calls(&mock);
        let err = client.refresh(true).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("went back from 600 to 450"),
            "{err:#}"
        );

        // Not retried, and nothing cached
        assert_eq!(
            methods_since(&mock, from),
            [
                "get_certified_listing_state",
                "list_certificates_page_certified"
            ]
        );
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (C, 500)])
        );
        assert!(client.full_download_required.load(Ordering::SeqCst));

        // The next poll reads all registrations, though the log would hold the changes since
        let mut at_700 = FakeCanister::logged(&[(A, 400), (B, 450), (D, 700)], &[], 700, 100);
        at_700.certificate_time = Some(at + 2_000_000_000);
        at_700.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (D, 700)])
        );
        assert_eq!(count(&mock, "list_changes_certified"), 0);
        assert!(!client.full_download_required.load(Ordering::SeqCst));
    }

    /// A verified certificate that shows the canister's last change time going back shows it
    /// whatever else its reply holds: the set-back is noted also if the reply fails other checks,
    /// in the probe, in a page of changes, and in a page of a full download
    #[tokio::test]
    async fn a_set_back_is_noted_from_replies_that_fail_other_checks() {
        let at = now_ns();
        let set_back_at = at + 1_000_000_000;
        let canisters = || {
            let mut at_600 = changed_at_600();
            at_600.certificate_time = Some(at);
            let mut set_back = FakeCanister::logged(&[(A, 400), (B, 450)], &[], 450, 100);
            set_back.certificate_time = Some(set_back_at);
            (at_600, set_back)
        };

        // A probe that replies another last change time than its witness certifies
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;
        let (_, set_back) = canisters();
        let mut state = set_back.state();
        state.last_change = 500;
        for _ in 0..CERTIFIED_QUERY_ATTEMPTS {
            mock.reply::<_, CertifiedListingError>(
                "get_certified_listing_state",
                Ok(state.clone()),
            );
        }
        client.refresh(false).await.unwrap_err();
        assert!(client.full_download_required.load(Ordering::SeqCst));
        assert_eq!(client.set_back_at.load(Ordering::SeqCst), set_back_at);

        // A page of changes with a forged removal: not retried, and all registrations are read
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;
        let (at_600, set_back) = canisters();
        let mut page = set_back.changes_page(&ChangeKey::after(500));
        page.items.push(RegistrationChange {
            version: 501,
            domain: "forged.example.com".into(),
            registration: None,
        });
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(at_600.state()));
        mock.reply::<_, CertifiedListingError>("list_changes_certified", Ok(page));
        let mut at_700 = FakeCanister::logged(&[(A, 400), (B, 450), (D, 700)], &[], 700, 100);
        at_700.certificate_time = Some(at + 2_000_000_000);
        at_700.program_pages(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(count(&mock, "list_changes_certified"), 1);
        assert_eq!(client.set_back_at.load(Ordering::SeqCst), set_back_at);
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (D, 700)])
        );

        // A page of a full download that misses a registration: not retried, nothing cached
        let mock = Mock::start().await;
        let mut client = logged_client(&mock).await;
        client.certified_resync_interval = Duration::ZERO;
        let (at_600, set_back) = canisters();
        let mut page = set_back.page(None);
        page.items.pop();
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(at_600.state()));
        mock.reply::<_, CertifiedListingError>("list_certificates_page_certified", Ok(page));
        let from = calls(&mock);
        let err = client.refresh(true).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("went back from 600 to 450"),
            "{err:#}"
        );
        assert_eq!(
            methods_since(&mock, from),
            [
                "get_certified_listing_state",
                "list_certificates_page_certified"
            ]
        );
        assert!(client.full_download_required.load(Ordering::SeqCst));
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (C, 500)])
        );
    }

    /// After the canister's last change time went back and its registrations were read again
    /// at the version cached before, a replica lagging behind in the history since is taken for
    /// what it is, not for another set-back
    #[tokio::test]
    async fn a_lagging_replica_after_recovering_from_a_set_back_is_no_set_back() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;
        let at = now_ns();

        // Set back to 450, then read again at 500 (another history)
        let mut set_back = FakeCanister::logged(&[(A, 400), (B, 450)], &[], 450, 100);
        set_back.certificate_time = Some(at + 1_000_000_000);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(set_back.state()));
        client.refresh(false).await.unwrap();
        assert!(client.full_download_required.load(Ordering::SeqCst));

        let mut recovered = FakeCanister::logged(&[(A, 400), (B, 450), (D, 500)], &[], 500, 100);
        recovered.certificate_time = Some(at + 3_000_000_000);
        recovered.program(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (D, 500)])
        );
        assert!(!client.full_download_required.load(Ordering::SeqCst));

        // A replica lagging behind in the history since, certified before the recovered state
        let mut lagging = FakeCanister::logged(&[(A, 400), (B, 450), (D, 480)], &[], 480, 100);
        lagging.certificate_time = Some(at + 2_000_000_000);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(lagging.state()));
        client.refresh(false).await.unwrap();
        assert!(!client.full_download_required.load(Ordering::SeqCst));

        // The next change is read from the log
        let mut changed = FakeCanister::logged(&[(A, 400), (B, 450), (D, 600)], &[], 600, 100);
        changed.certificate_time = Some(at + 4_000_000_000);
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        changed.program_changes(&mock, 500);
        client.refresh(false).await.unwrap();
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (D, 600)])
        );
        assert_eq!(count(&mock, "list_changes_certified"), 1);
    }

    /// The changes read at once are bounded (`MAX_MIXED_STATE_REGISTRATIONS`): more aren't
    /// applied at all, and all registrations are downloaded instead
    #[tokio::test]
    async fn too_many_changes_are_downloaded_in_full() {
        let mock = Mock::start().await;
        let client = logged_client(&mock).await;

        // More changes since 500 than are read: an addition and many removals
        let names = (0..MAX_MIXED_STATE_REGISTRATIONS)
            .map(|i| format!("gone{i}.example.com"))
            .collect::<Vec<_>>();
        let removed = names.iter().map(|n| (n.as_str(), 600)).collect::<Vec<_>>();
        let listed = [(A, 400), (B, 450), (C, 500), (D, 600)];
        let mut changed = FakeCanister::logged(&listed, &removed, 600, 100);
        changed.page_size = MAX_PAGE_LIMIT as usize;

        // Without a full download to fall back to, the caches stay as they are
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        changed.program_changes(&mock, 500);
        let err = client.refresh(false).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("unable to fetch certified registrations"),
            "{err:#}"
        );
        assert_eq!(
            cached_certs(&client),
            logged_certs(&[(A, 400), (B, 450), (C, 500)])
        );
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 500);

        // With one, the canister's registrations are taken
        mock.reply::<_, CertifiedListingError>("get_certified_listing_state", Ok(changed.state()));
        changed.program_changes(&mock, 500);
        changed.program_pages(&mock);
        client.refresh(false).await.unwrap();
        assert_eq!(cached_certs(&client), logged_certs(&listed));
        assert_eq!(client.last_change_time.load(Ordering::SeqCst), 600);
    }

    /// Changes read from the log aren't paced like full downloads (see `change_download_due`)
    #[tokio::test]
    async fn changes_read_from_the_log_are_not_paced() {
        let mock = Mock::start().await;
        let mut client = logged_client(&mock).await;
        let clock = virtual_clock(&mut client, PACING);

        let mut listed = vec![(A, 400), (B, 450), (C, 500)];
        let names = (0..6)
            .map(|i| format!("n{i}.example.com"))
            .collect::<Vec<_>>();
        for (i, name) in names.iter().enumerate() {
            advance(&clock, POLL);
            let version = 501 + i as u64;
            listed.push((name.as_str(), version));
            let canister = FakeCanister::logged(&listed, &[], version, 100);
            mock.reply::<_, CertifiedListingError>(
                "get_certified_listing_state",
                Ok(canister.state()),
            );
            canister.program_changes(&mock, version - 1);
            client.refresh(false).await.unwrap();
            assert_eq!(cached_certs(&client), logged_certs(&listed));
        }
        assert_eq!(count(&mock, "list_changes_certified"), 6);
        assert_eq!(count(&mock, "list_certificates_page_certified"), 2);
    }
}

use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap},
    hash::Hash,
    ops::Bound as RangeBound,
    time::Duration,
};

use candid::Principal;
use ic_custom_domains_canister_api::{
    CERT_EXPIRATION_ALERT_THRESHOLD, CERTIFICATE_VALIDITY_FRACTION, CertificatesPage,
    CertifiedCertificatesPage, CertifiedChangesPage, CertifiedListingError, CertifiedListingState,
    ChangeKey, DEFAULT_PAGE_LIMIT, DomainEntry as DomainEntryApi, DomainStatus, DomainsPage,
    EXPIRED_DOMAIN_EXPIRATION_TIME, FetchTaskResult, GetCertifiedListingStateResult,
    GetDomainEntryResult, GetDomainStatusResult, GetLastChangeTimeResult, HasNextTaskResult,
    InputTask, ListCertificatesPageCertifiedResult, ListCertificatesPageInput,
    ListCertificatesPageResult, ListChangesCertifiedResult, ListChangesInput, ListDomainsPageInput,
    ListDomainsPageResult, ListedDomainEntry, ListedRegistration, MAX_CERTIFICATE_BYTES,
    MAX_DOMAIN_LEN, MAX_PAGE_LIMIT, MAX_TASK_FAILURES, MAX_TASK_RETRY_DELAY, MIN_TASK_RETRY_DELAY,
    RegisteredDomain, RegistrationChange, RegistrationStatus, ScheduledTask, SubmitTaskError,
    SubmitTaskResult, TASK_TIMEOUT, TaskFailReason, TaskKind, TaskOutcome, TaskOutput, TaskResult,
    TryAddTaskError, TryAddTaskResult, UNREGISTERED_DOMAIN_EXPIRATION_TIME,
    certification::{
        BUILDING_CERTIFIED_DATA, CertifiedListing, change_label, encode_tree, leaf_hash,
        tombstone_hash,
    },
};
use ic_http_types::{HttpResponse, HttpResponseBuilder};
use ic_stable_structures::{
    DefaultMemoryImpl, StableBTreeMap, StableCell, Storable,
    memory_manager::{MemoryManager, VirtualMemory},
    storable::Bound,
};
use serde::{Deserialize, Serialize};
use serde_cbor_2::{from_slice, to_vec};
use strum::{EnumIter, IntoEnumIterator, IntoStaticStr};

use crate::{
    metrics::{
        FAILURE_STATUS, FETCH_NEXT_TASK_FUNC, METRICS, SUBMIT_TASK_RESULT_FUNC, SUCCESS_STATUS,
        TRY_ADD_TASK_FUNC,
    },
    order_budget::{HeldBack, OrderBudget},
    registry::{Registrant, Registry},
    storage::{
        CERTIFICATES_MEMORY_ID, CHANGES_WATERMARK_MEMORY_ID, DOMAINS_MEMORY_ID,
        LAST_CHANGE_MEMORY_ID, LISTING_MEMORY_ID, LISTING_VERSION_MEMORY_ID,
        LISTING_WATERMARK_MEMORY_ID, LOG_FLOOR_MEMORY_ID, MAX_STORED_DOMAINS,
        PUBLISHED_LAST_CHANGE_MEMORY_ID, STATE, TOMBSTONES_MEMORY_ID,
    },
    task_index::{
        CLASSES, GroupTasks, Name, OrderNeed, Schedule, TaskIndex, TaskSchedule, classes,
    },
};

/// Timestamp representing seconds in UTC since the UNIX epoch (January 1, 1970).
pub type UtcTimestamp = u64;

/// Maximum number of domain names returned by `/expired_domains`.
pub const MAX_EXPIRING_DOMAINS_LISTED: usize = 1_000;

/// Maximum size in bytes of the `/expired_domains` body (names plus newline separators).
/// The canister does not limit stored name lengths, so the count cap alone does not bound it.
pub const MAX_EXPIRING_DOMAINS_BYTES: usize = 256 * 1024;

/// Maximum number of domain entries read by one query call. A query execution is limited to
/// 5B instructions, while reading an entry costs up to ~30k of them (measured for long names
/// and failure reasons), so a query could not scan a registry of `MAX_STORED_DOMAINS` entries.
/// This keeps the scans of queries below ~1.5B instructions.
pub const MAX_QUERY_SCANNED_ENTRIES: u64 = 50_000;

/// Instructions a query may use before it stops reading registry entries, well below its 5B
/// limit. Entries stored before failure reasons were bounded can be far costlier to read than
/// `MAX_QUERY_SCANNED_ENTRIES` assumes, until `cleanup_stale_domains` has shortened them all.
const QUERY_SCAN_INSTRUCTION_BUDGET: u64 = 2_500_000_000;

/// Time after which `has_next_task` reports a task again while the timers seem to have stopped,
/// once an update call set them again (see `stalled_timers_rearmed_recently`)
const NO_TASK_RECHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Instructions that `fetch_next_task` may use for each step of bringing the index of the tasks
/// up to date: evaluating changes (see `TaskIndex::refresh`), creating renewals, and placing
/// groups in the queue (see `GroupQueue::update`). Together, they stay well within the instruction
/// limit of an update call however many entries changed at once (e.g. all of them after an
/// upgrade, which indexes them anew): the next calls continue.
pub const TASK_INDEX_REFRESH_INSTRUCTIONS: u64 = 8_000_000_000;

/// Interval of the refresh of the stats and of the list of domains nearing expiration that
/// `http_request` serves (it doesn't scan the registry, as anyone may query it). The most
/// frequent of the periodic timers, which are always pending: it also shows that timers run
/// (see `CanisterState::timers_stalled`).
pub const DOMAIN_STATS_REFRESH_INTERVAL: Duration = Duration::from_mins(10);

/// Time after the last run of a timer when timers are taken to have stopped (see
/// `CanisterState::timers_stalled`): two intervals of the most frequent periodic one
const TIMERS_STALLED_AFTER: Duration =
    Duration::from_secs(2 * DOMAIN_STATS_REFRESH_INTERVAL.as_secs());

/// Like `TIMERS_STALLED_AFTER`, while the certified tree is being built: its steps run back to
/// back, and the certified methods answer `NotReady` until it's complete
const LISTING_BUILD_STALLED_AFTER: Duration = Duration::from_mins(1);

/// Maximum length (in bytes) of the message of a stored task failure reason
const MAX_FAILURE_REASON_LEN: usize = 512;

/// Maximum number of entries rewritten per cleanup run, to drop their exhausted tasks or shorten
/// their oversized failure reasons (the next run of the sweep resumes)
const MAX_UPDATED_ENTRIES_PER_CLEANUP: usize = 1000;

/// Maximum number of stale entries removed per cleanup run, so that a run's cost does not
/// depend on how many entries expired at once (the next run of the sweep resumes)
const MAX_REMOVED_ENTRIES_PER_CLEANUP: usize = 5_000;

/// Maximum number of entries scanned per cleanup run (the next run of the sweep resumes)
const MAX_SCANNED_ENTRIES_PER_CLEANUP: usize = 100_000;

/// Most registrations without a certificate (see `Registrant::of_unissued`) that may be held
/// under one registrable domain. `try_add_task` refuses new ones above it, however many names or
/// client addresses their registrant uses, so that none can hold a large share of the registry
/// (see `MAX_STORED_DOMAINS`) or of the pending tasks. Well above what the CA issues for one
/// registrable domain within a week (50).
const MAX_UNISSUED_PER_DOMAIN: u32 = 100;

/// Like `MAX_UNISSUED_PER_DOMAIN`, for one canister. Higher, as a canister may serve the domains
/// of many registrants (e.g. a hosting service), each with their own registrable domain. Only
/// registrations attributed to a canister count (see `Registrant`): those submitted by clients
/// that don't send the validated canister (gateways from before it existed) are only bound by
/// `MAX_UNISSUED_PER_DOMAIN`, so this bound holds once every gateway sends it.
const MAX_UNISSUED_PER_CANISTER: u32 = 1_000;

/// Retry delay of an `Issue`/`Renew` task after its first order that failed at the CA. It
/// doubles with every further one, up to `MAX_ORDER_RETRY_DELAY`, so that names that the CA
/// refuses (e.g. as their CAA records exclude it) aren't ordered again on the schedule of other
/// failures. Let's Encrypt allows 5 failed authorizations per name and account every hour.
const ORDER_RETRY_DELAY: Duration = Duration::from_mins(10);

/// Upper bound of the retry delay of a task after orders that failed at the CA. A renewal is
/// never given up on, and it is tried at least this often.
const MAX_ORDER_RETRY_DELAY: Duration = Duration::from_hours(6);

/// Number of orders failed at the CA after which a task of a domain that never had a
/// certificate is given up on, like after `MAX_TASK_FAILURES` other failures. Its registrant
/// may submit it again, which its order budget bounds (see `OrderBudget`).
const MAX_ORDER_FAILURES: u32 = 5;

/// Most tasks that one call of `fetch_next_task` holds back for their registrants' order budgets
/// (see `OrderBudget::hold_back`), each of which it stores: if it reaches this many, it
/// dispatches a task of the other kind than the last one it held back (renewal-critical or not,
/// see `MAX_CONSECUTIVE_RENEWAL_DISPATCHES`) if one is waiting, or else none, and the next calls
/// go on. So tasks of one kind that are held back, however many, don't keep the other kind
/// waiting.
/// Each task is held back until a time of its own, so this only bounds the calls right after many
/// tasks of exhausted budgets became due.
const MAX_HELD_BACK_PER_FETCH: usize = 100;

/// Longest time that a task is held back after the CA rate-limited its names (e.g. the 34 hours
/// after which Let's Encrypt allows another certificate for the same names), whatever retry
/// time it gave
const MAX_RATE_LIMIT_DEFERRAL: Duration = Duration::from_hours(48);

/// Time that a registration of a domain that never had a certificate is kept after the retry time
/// that the CA rate-limited its names until (or the end of its back-off, if later), if that's
/// after it would expire, so that its task is tried again then (see `registration_expires_at`)
const RATE_LIMITED_RETRY_WINDOW: Duration = Duration::from_hours(1);

/// Minimum time after a change of a domain's canister mapping before another `Update` task is
/// accepted for it. Each change advances `last_change`, which makes every consumer re-download
/// the whole registry, so the rate at which a single domain can cause that is bounded.
const MIN_CANISTER_UPDATE_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// The party a task is attributed to, so that tasks are dispatched fairly between parties.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum TaskGroup {
    /// Tasks of domains pointing to the same canister
    Canister(Principal),
    /// Tasks of domains whose canister isn't known (entries predating `validated_canister_id`,
    /// or submitted without it). They share a single group, as giving each its own turn would
    /// let any number of them take turns ahead of every canister's tasks.
    Unattributed,
}

/// Groups tasks by the canister their domain points to, which one registrant controls. A
/// submitted `Issue`/`Update` belongs to the canister it was validated against at submission,
/// other tasks (renewals, deletions) to the one confirmed by the last successful task.
pub(crate) fn task_group(entry: &DomainEntry) -> TaskGroup {
    let canister_id = match entry.task {
        Some(TaskKind::Issue | TaskKind::Update) => {
            entry.validated_canister_id.or(entry.canister_id)
        }
        _ => entry.canister_id.or(entry.validated_canister_id),
    };

    match canister_id {
        Some(canister_id) => TaskGroup::Canister(canister_id),
        None => TaskGroup::Unattributed,
    }
}

/// Round-robin queues of the task groups waiting for a dispatch, one for each class of tasks (see
/// `task_index::class`): renewal-critical ones (see `renewal_critical`) and the others, which
/// take turns (see `MAX_CONSECUTIVE_RENEWAL_DISPATCHES`), by what they order at the CA, which
/// the order budget may not allow at the time (see `OrderBudget::allowed`). A group joins the
/// back of a class's queue when one of its tasks of that class is queued, goes to its back again
/// after each turn in that class if it has other tasks of it waiting, and leaves it otherwise. A
/// group's places in the queues are independent: with a single place, a turn in one class would
/// send its tasks of the others to the back as well, and as the classes alternate (or the order
/// budget allows one now and then), groups with tasks of several could get turns in only one of
/// them. Kept apart from the domain entries, so that removing or retargeting an entry doesn't
/// change its group's place. It is not kept across upgrades, which only resets the order.
#[derive(Debug, Default)]
pub struct GroupQueue {
    /// Sequence number of the last group to join a queue
    last_seq: u64,
    /// The sequence number each waiting group last joined the queue of a class with (its place
    /// in it), by class and group
    groups: HashMap<(usize, TaskGroup), u64>,
    /// The groups in the queue of each class, by place
    by_class: [BTreeSet<(u64, TaskGroup)>; CLASSES],
    /// Groups now waiting in a class that `update` didn't place in its queue yet, by their
    /// oldest task of the class, the class, and group: they join the back of the queue in this
    /// order
    joining: BTreeSet<((UtcTimestamp, Name), usize, TaskGroup)>,
    /// The oldest task of the class of each group in `joining`, by class and group
    joining_oldest: HashMap<(usize, TaskGroup), (UtcTimestamp, Name)>,
}

impl GroupQueue {
    /// Updates the places of the groups whose waiting tasks in `index` changed (see
    /// `TaskIndex::pop_touched_group`): groups no longer waiting in a class leave its queue,
    /// and groups now waiting in a class join its back, in the order their oldest tasks of the
    /// class were queued. Stops once the instruction counter reaches `instruction_limit`: the
    /// groups it didn't take from `index`, and those found joining that it didn't place yet,
    /// are left for the next call.
    fn update(&mut self, index: &mut TaskIndex, instruction_limit: u64) {
        while instructions_used() < instruction_limit
            && let Some(group) = index.pop_touched_group()
        {
            let tasks = index.waiting(&group);
            for class in 0..CLASSES {
                let oldest = self.update_group(class, &group, tasks);
                self.set_joining(class, &group, oldest);
            }
        }

        while instructions_used() < instruction_limit
            && let Some((_, class, group)) = self.joining.pop_first()
        {
            self.joining_oldest.remove(&(class, group.clone()));
            // Its tasks may have changed since it was found joining, if a later call has yet to
            // update it
            if index
                .waiting(&group)
                .is_some_and(|tasks| !tasks.by_class[class].is_empty())
            {
                self.join(class, group);
            }
        }
    }

    /// Makes `group` join the queue of `class` in the order of its oldest task of the class
    /// `oldest`, or not (`None`)
    fn set_joining(
        &mut self,
        class: usize,
        group: &TaskGroup,
        oldest: Option<(UtcTimestamp, Name)>,
    ) {
        if let Some(previous) = self.joining_oldest.remove(&(class, group.clone())) {
            self.joining.remove(&(previous, class, group.clone()));
        }
        if let Some(oldest) = oldest {
            self.joining_oldest
                .insert((class, group.clone()), oldest.clone());
            self.joining.insert((oldest, class, group.clone()));
        }
    }

    /// Updates the place of `group` in the queue of `class` as its waiting `tasks` tell: it
    /// leaves the queue if it has none of the class. Returns its oldest task of the class if it
    /// has some and isn't in the queue, for the caller to place it at the back.
    fn update_group(
        &mut self,
        class: usize,
        group: &TaskGroup,
        tasks: Option<&GroupTasks>,
    ) -> Option<(UtcTimestamp, Name)> {
        let oldest = tasks.and_then(|tasks| tasks.by_class[class].first());
        match (self.groups.contains_key(&(class, group.clone())), oldest) {
            (true, None) => self.remove(class, group),
            (false, Some(oldest)) => return Some(oldest.clone()),
            (true, Some(_)) | (false, None) => {}
        }
        None
    }

    /// Places `group` at the back of the queue of `class`
    fn join(&mut self, class: usize, group: TaskGroup) {
        self.last_seq += 1;
        let seq = self.last_seq;
        self.by_class[class].insert((seq, group.clone()));
        self.groups.insert((class, group), seq);
    }

    /// Moves `group` to the back of the queue of `class`
    fn requeue(&mut self, class: usize, group: &TaskGroup) {
        if let Some(seq) = self.groups.get_mut(&(class, group.clone())) {
            self.last_seq += 1;
            let old = std::mem::replace(seq, self.last_seq);
            let queue = &mut self.by_class[class];
            queue.remove(&(old, group.clone()));
            queue.insert((self.last_seq, group.clone()));
        }
    }

    /// Removes `group` from the queue of `class`
    fn remove(&mut self, class: usize, group: &TaskGroup) {
        if let Some(seq) = self.groups.remove(&(class, group.clone())) {
            self.by_class[class].remove(&(seq, group.clone()));
        }
    }

    /// Whether a group waits in the queue of one of the `classes`
    fn has_waiting(&self, mut classes: impl Iterator<Item = usize>) -> bool {
        classes.any(|class| !self.by_class[class].is_empty())
    }

    /// The group first in the queue of one of the `classes` (the one that got its place there
    /// first), with its place and the class
    fn first(&self, classes: impl Iterator<Item = usize>) -> Option<(u64, TaskGroup, usize)> {
        classes
            .filter_map(|class| {
                let (place, group) = self.by_class[class].first()?;
                Some((*place, group.clone(), class))
            })
            .min_by_key(|(place, _, _)| *place)
    }
}

/// Most renewal-critical tasks (see `renewal_critical`) dispatched in a row while other tasks
/// are waiting. Either kind gets a share of the dispatches however many of the other are
/// pending: at least two thirds go to renewal-critical tasks, and a third to the others.
const MAX_CONSECUTIVE_RENEWAL_DISPATCHES: u32 = 2;

/// Period of time during which `fetch_next_task` dispatched tasks without a break, i.e. with
/// less than `TASK_TIMEOUT` between two dispatches and without finding none to dispatch. As
/// long as it lasts, a pending registration that never got a turn lost every one of them to
/// other tasks (see `registration_starved`). Kept on the heap only, so an upgrade ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchPeriod {
    /// Time of the first dispatch of the period
    pub since: UtcTimestamp,
    /// Time of the last dispatch of the period
    pub last: UtcTimestamp,
}

impl DispatchPeriod {
    /// Whether the period lasts at `now`: a task was dispatched less than `TASK_TIMEOUT` ago
    pub(crate) fn ongoing(&self, now: UtcTimestamp) -> bool {
        now < self.last.saturating_add(TASK_TIMEOUT.as_secs())
    }

    /// Whether a registration that expired at `expires_at` and never got a turn was starved at
    /// `now` (see `registration_starved`): the period lasts, and started before it expired
    pub(crate) fn starved(&self, expires_at: UtcTimestamp, now: UtcTimestamp) -> bool {
        self.ongoing(now) && self.since < expires_at
    }
}

/// Replaces the task of `entry` by a renewal created at `now`. It starts with a fresh retry
/// budget and back-off, so failures of earlier tasks can't delay it.
fn start_renewal(entry: &mut DomainEntry, now: UtcTimestamp) {
    entry.task = Some(TaskKind::Renew);
    entry.task_created_at = Some(now);
    // Not taken until dispatched (the replaced task's lease may have expired)
    entry.taken_at = None;
    entry.last_fail_time = None;
    entry.failures_count = 0;
    entry.last_failure_reason = None;
    entry.rate_limit_failures_count = 0;
    entry.order_failures_count = 0;
    entry.deferred_until = None;
}

/// A task still taken had its lease expire without a result (e.g. the worker failed before
/// running it), and is scheduled as if it failed then: the attempt counts toward the renewal
/// priority budget (even before a renewal is due) and the task is requeued in FIFO order. This
/// is only stored when the task is dispatched, starting a new lease, so each attempt is counted
/// once.
fn requeue_expired_lease(entry: &mut DomainEntry, now: UtcTimestamp) {
    if let Some(taken_at) = entry.taken_at {
        if entry.task == Some(TaskKind::Renew) || renewal_critical(entry, now) {
            entry.failures_count = entry.failures_count.saturating_add(1);
        }
        entry.task_created_at = Some(taken_at.saturating_add(TASK_TIMEOUT.as_secs()));
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainEntry {
    /// Current task being processed for the domain, if any
    pub task: Option<TaskKind>,
    /// Timestamp when the task failed last time, if any
    pub last_fail_time: Option<UtcTimestamp>,
    /// Reason for the last failure, if any
    pub last_failure_reason: Option<TaskFailReason>,
    /// Number of consecutive failures for the current task (excluding rate limit failures)
    pub failures_count: u32,
    /// Number of rate limit failures for the current task
    pub rate_limit_failures_count: u32,
    /// Canister ID associated with the domain. Normally only confirmed once a task
    /// actually succeeds, but when `bypass_validation` is set it is also written
    /// at submission time, since `fetch_next_task` needs it *before* the task runs
    /// in order to tell the worker to trust it.
    pub canister_id: Option<Principal>,
    /// Timestamp when the domain entry was created (only reset when `Issue` is
    /// resubmitted for an entry that never got a certificate, or first dispatched after it
    /// was starved, see `registration_starved`)
    pub created_at: UtcTimestamp,
    /// Timestamp when the current task was taken by a worker
    pub taken_at: Option<UtcTimestamp>,
    /// Timestamp when the current task was created
    pub task_created_at: Option<UtcTimestamp>,
    /// Certificate validity period start (as UNIX timestamp)
    pub not_before: Option<UtcTimestamp>,
    /// Certificate validity period end (as UNIX timestamp)
    pub not_after: Option<UtcTimestamp>,
    /// Whether to also issue a `*.domain` wildcard SAN in the certificate.
    /// `#[serde(default)]` keeps existing stable-storage entries deserializable
    /// after upgrade (they predate this field and default to `false`).
    #[serde(default)]
    pub wildcard: bool,
    /// Whether validation should always be bypassed for this domain: `canister_id` is
    /// trusted instead of being derived from DNS TXT record.
    /// It can be enabled only once at domain creation time, and can only be revoked
    /// by deleting and re-creating the domain.
    /// `#[serde(default)]` keeps existing stable-storage entries deserializable
    /// after upgrade (they predate this field and default to `false`).
    #[serde(default)]
    pub bypass_validation: bool,
    /// Retry state of the renewal that the current `Delete` task replaced, if any. If the
    /// `Delete` fails, the renewal is restored with it, so it keeps its back-off and priority.
    #[serde(default)]
    pub replaced_renewal: Option<RetryState>,
    /// ID of the last task dispatched for the domain, or 0 if none was since IDs are tracked
    /// (a task taken before then has its `taken_at` timestamp as ID). IDs are kept strictly
    /// increasing and above their dispatch time, so a retried result of an earlier attempt
    /// (timestamp-based ones included) can never be taken for a later one's.
    #[serde(default)]
    pub last_task_id: u64,
    /// Timestamp of the last change of `canister_id` of the registered domain, if any
    /// (see `MIN_CANISTER_UPDATE_INTERVAL`)
    #[serde(default)]
    pub canister_changed_at: Option<UtcTimestamp>,
    /// Canister the domain was last validated to point to when a task was submitted for it
    /// (see `InputTask::validated_canister_id`). Used to group tasks by canister (see
    /// `task_group`), to bound the registrations without a certificate per canister (see
    /// `Registrant::of_unissued`), and to tell an `Update` the same as the pending one (see
    /// `same_update`).
    #[serde(default)]
    pub validated_canister_id: Option<Principal>,
    /// Number of failures of the current task (counted in `failures_count` or
    /// `rate_limit_failures_count` too) whose attempt created an order at the CA, as the worker
    /// reported (see `ORDER_RETRY_DELAY` and `MAX_ORDER_FAILURES`). Only stored if not zero, so
    /// that other entries are stored as before.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub order_failures_count: u32,
    /// The current `Issue`/`Renew` task is not dispatched before this time: when it was due,
    /// its registrant had no budget left for orders (see `OrderBudget`), or the CA rate-limited
    /// its names until then. Only stored if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_until: Option<UtcTimestamp>,
}

const fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Failure history and scheduling priority of a task
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryState {
    pub task_created_at: Option<UtcTimestamp>,
    pub last_fail_time: Option<UtcTimestamp>,
    pub last_failure_reason: Option<TaskFailReason>,
    pub failures_count: u32,
    pub rate_limit_failures_count: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub order_failures_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_until: Option<UtcTimestamp>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateEntry {
    /// PEM-encoded certificate data (encrypted)
    pub enc_cert: Vec<u8>,
    /// PEM-encoded private key data (encrypted)
    pub enc_priv_key: Vec<u8>,
}

impl Storable for CertificateEntry {
    const BOUND: Bound = Bound::Unbounded;

    fn to_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        Cow::Owned(to_vec(&self).expect("CertificateEntry serialization failed"))
    }

    fn into_bytes(self) -> Vec<u8> {
        to_vec(&self).expect("CertificateEntry serialization failed")
    }

    fn from_bytes(bytes: std::borrow::Cow<[u8]>) -> Self {
        from_slice(&bytes).expect("CertificateEntry deserialization failed")
    }
}

/// Version of the format of the stored `listing` (of its leaf hashes). A canister that finds an
/// older one (0: none is complete) computes it from the registry after an upgrade.
pub const LISTING_VERSION: u32 = 1;

/// A listed registration, as certified (see `ic_custom_domains_canister_api::certification`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListingEntry {
    /// Leaf hash of the registration in the certified tree
    pub leaf: [u8; 32],
    /// `last_change` of the change that left the registration in this state
    pub version: UtcTimestamp,
}

const LISTING_ENTRY_SIZE: u32 = 40;

impl Storable for ListingEntry {
    const BOUND: Bound = Bound::Bounded {
        max_size: LISTING_ENTRY_SIZE,
        is_fixed_size: true,
    };

    fn to_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        Cow::Owned(self.into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(LISTING_ENTRY_SIZE as usize);
        bytes.extend_from_slice(&self.leaf);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes
    }

    fn from_bytes(bytes: std::borrow::Cow<[u8]>) -> Self {
        let (leaf, version) = bytes.split_at(32);
        Self {
            leaf: leaf.try_into().expect("ListingEntry has a 32-byte leaf"),
            version: UtcTimestamp::from_be_bytes(
                version
                    .try_into()
                    .expect("ListingEntry has an 8-byte version"),
            ),
        }
    }
}

/// A registration removed from the listing, as the log of changes keeps it (see
/// `CanisterState::tombstones`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tombstone {
    /// `last_change` of the removal: its place in the log of changes
    pub version: UtcTimestamp,
    /// When it was removed: it's kept `TOMBSTONE_RETENTION` from then on. Versions may run
    /// ahead of the time, by changes that come faster than one per second (see `record_change`).
    pub removed_at: UtcTimestamp,
}

const TOMBSTONE_SIZE: u32 = 16;

impl Storable for Tombstone {
    const BOUND: Bound = Bound::Bounded {
        max_size: TOMBSTONE_SIZE,
        is_fixed_size: true,
    };

    fn to_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        Cow::Owned(self.into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        [self.version, self.removed_at]
            .iter()
            .flat_map(|v| v.to_be_bytes())
            .collect()
    }

    fn from_bytes(bytes: std::borrow::Cow<[u8]>) -> Self {
        let (fields, _) = bytes.as_chunks::<8>();
        Self {
            version: UtcTimestamp::from_be_bytes(fields[0]),
            removed_at: UtcTimestamp::from_be_bytes(fields[1]),
        }
    }
}

/// The registry as `pre_upgrade` left it, from which `CanisterState::start_listing_build`
/// finds out whether the stored listing still reflects the registry after the upgrade
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListingWatermark {
    /// Canister version in `pre_upgrade`. The upgrade increments it once, and so does every
    /// other upgrade and every message execution (but a non-replicated query) in between.
    pub canister_version: u64,
    pub last_change: UtcTimestamp,
    /// Number of `domains`
    pub domains: u64,
    /// Number of `certificates`
    pub certificates: u64,
}

const LISTING_WATERMARK_SIZE: u32 = 32;

impl Storable for ListingWatermark {
    const BOUND: Bound = Bound::Bounded {
        max_size: LISTING_WATERMARK_SIZE,
        is_fixed_size: true,
    };

    fn to_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        Cow::Owned(self.into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        [
            self.canister_version,
            self.last_change,
            self.domains,
            self.certificates,
        ]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect()
    }

    fn from_bytes(bytes: std::borrow::Cow<[u8]>) -> Self {
        let (fields, _) = bytes.as_chunks::<8>();
        let field = |i: usize| u64::from_be_bytes(fields[i]);

        Self {
            canister_version: field(0),
            last_change: field(1),
            domains: field(2),
            certificates: field(3),
        }
    }
}

/// How long the log of changes keeps the removal of a registration from the listing (its
/// tombstone, see `CanisterState::tombstones`), from the time of the removal. A client that last read the
/// registrations before the oldest removal the log still holds downloads them all again (see
/// `CanisterState::log_floor`).
pub const TOMBSTONE_RETENTION: Duration = Duration::from_hours(7 * 24);

/// Most tombstones the log of changes keeps: the oldest ones beyond are dropped, like those
/// older than `TOMBSTONE_RETENTION`, after each cleanup sweep (which may add many). In between,
/// removals may add more.
#[cfg(not(test))]
pub const MAX_TOMBSTONES: u64 = 100_000;
#[cfg(test)]
pub const MAX_TOMBSTONES: u64 = 4;

/// Most tombstones dropped by one message (see `CanisterState::prune_tombstones`): the drops
/// continue in new messages until none is due
#[cfg(not(test))]
pub const MAX_PRUNED_TOMBSTONES: usize = 5_000;
#[cfg(test)]
pub const MAX_PRUNED_TOMBSTONES: usize = 2;

/// Bytes that a change in a page of `list_changes_certified` takes besides those that
/// `certified_record_size` counts: its version, in the change and in its label in the witness
const CHANGE_VERSION_OVERHEAD: usize = 2 * 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListingBuildMode {
    /// Computes the listing from the registry, for a stored listing of an older version (or
    /// none, see `CanisterState::start_listing_build`)
    Migrate,
    /// Rebuilds the certified tree (kept on the heap) from the stored listing
    Rebuild,
}

/// What a listing build walks, in order
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListingBuildPhase {
    /// The registry (`Migrate`) or the stored listing (`Rebuild`): it fills the certified tree
    /// of the listed registrations, and their entries in the log of changes
    Listing,
    /// The tombstones: it adds them to the log of changes
    Tombstones,
}

/// Progress of building the certified tree after an install or an upgrade. Until it ends,
/// the certified methods answer `NotReady`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingBuild {
    pub mode: ListingBuildMode,
    pub phase: ListingBuildPhase,
    /// Next key to process in this phase: every key before it is processed
    pub cursor: Option<String>,
}

impl ListingBuild {
    const fn start(mode: ListingBuildMode) -> Self {
        Self {
            mode,
            phase: ListingBuildPhase::Listing,
            cursor: None,
        }
    }

    /// Whether the build processed `key` in `phase`
    fn passed(&self, phase: ListingBuildPhase, key: &str) -> bool {
        match (self.phase, phase) {
            (ListingBuildPhase::Tombstones, ListingBuildPhase::Listing) => true,
            (ListingBuildPhase::Listing, ListingBuildPhase::Tombstones) => false,
            _ => self.cursor.as_deref().is_some_and(|cursor| key < cursor),
        }
    }
}

/// Maximum size of the registrations in a page of `list_certificates_page_certified` or
/// `list_certificates_page` (unless its only registration is larger), as
/// `certified_record_size` counts them. That's well within the 2 MiB that the reply to an update
/// call may take (`list_certificates_page` may be called as one), and the 3 MiB of a query's,
/// as the rest of a page (the data certificate, the witness's two boundary labels, which are
/// names of at most `MAX_DOMAIN_LEN` bytes, and its pruned hashes) takes a few KB. Any
/// registration accepted since `MAX_CERTIFICATE_BYTES` is enforced fits in a page. One accepted
/// before may not: then it takes a page alone, which still fits in a reply, unless the
/// registration is too large for one: then it isn't listed (see `MAX_LISTED_RECORD_BYTES`), or
/// left out of the pages of update calls (see `MAX_UPDATE_PAGE_RECORD_BYTES`).
const MAX_PAGE_BYTES: usize = 1_500_000;

/// Largest registration (see `certified_record_size`) that's listed: one that takes a page alone
/// must still fit in a query reply (at most 3 MiB), with the data certificate and the witness.
/// A larger one can only have been stored before `MAX_CERTIFICATE_BYTES` was enforced, and not
/// with an ingress message (at most 2 MiB): by an authorized canister on the same subnet, whose
/// calls may carry up to 10 MiB. No query could return it, so listing it would make every full
/// download fail. It stays registered, unlisted, until its renewal replaces its certificate
/// with one within `MAX_CERTIFICATE_BYTES` (its tasks leave the certificate out, see
/// `fetch_next_task`).
const MAX_LISTED_RECORD_BYTES: usize = 3 * 1024 * 1024 - 128 * 1024;

/// Largest registration (its certificate, key and name) in a page of `list_certificates_page`
/// called as an update: alone in a page, it must still fit in the reply (at most 2 MiB, against
/// 3 MiB for a query), with `PLAIN_PAGE_OVERHEAD`. A larger one is listed, but left out of
/// such pages: only queries return it. It can't have come with an ingress message either: one
/// of at most 2 MiB also holds the task result's other fields and Candid framing (over 200
/// bytes) and the message's envelope (its signature, public key, sender and CBOR framing: over
/// 200 bytes too), more than `PLAIN_PAGE_OVERHEAD`.
const MAX_UPDATE_PAGE_RECORD_BYTES: usize = 2 * 1024 * 1024 - PLAIN_PAGE_OVERHEAD;

/// Bytes that a page of `list_certificates_page` with a single registration takes besides the
/// registration's certificate, key and name, at most: the Candid framing, its canister ID and
/// the page's next key (a name of at most `MAX_DOMAIN_LEN` bytes). See
/// `test_update_pages_fit_in_an_update_reply`.
const PLAIN_PAGE_OVERHEAD: usize = 400;

/// Bytes that a registration takes in a certified page besides its name, certificate and key:
/// its canister ID (up to 29 bytes), its leaf in the witness (a 32-byte hash) and the Candid
/// and CBOR framing of both
const CERTIFIED_RECORD_OVERHEAD: usize = 128;

/// Size of a registration in a certified page: its certificate and key, its name twice (it's
/// also a label of the witness) and `CERTIFIED_RECORD_OVERHEAD`
const fn certified_record_size(domain_len: usize, enc_cert_len: usize, key_len: usize) -> usize {
    enc_cert_len + key_len + 2 * domain_len + CERTIFIED_RECORD_OVERHEAD
}

// Any registration accepted since `MAX_CERTIFICATE_BYTES` is enforced fits in a page (of
// either listing), and in the pages of update calls too
const _: () = assert!(
    certified_record_size(MAX_DOMAIN_LEN, MAX_CERTIFICATE_BYTES, 0) <= MAX_PAGE_BYTES
        && MAX_CERTIFICATE_BYTES + MAX_DOMAIN_LEN <= MAX_UPDATE_PAGE_RECORD_BYTES
);

#[derive(Debug, Clone, Eq, PartialEq, Hash, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum TaskStatus {
    /// Task is pending and has not been taken by any worker yet
    Pending(TaskKind),
    /// Task is currently being processed by a worker
    InProgress(TaskKind),
}

impl TaskStatus {
    pub fn as_str_pair(&self) -> (&'static str, &'static str) {
        match self {
            TaskStatus::Pending(kind) => (self.into(), kind.into()),
            TaskStatus::InProgress(kind) => (self.into(), kind.into()),
        }
    }
}

/// Simplified registration status labels for metrics and stats
#[derive(Debug, Clone, Eq, PartialEq, Hash, EnumIter, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum RegistrationStatusLabel {
    Registering,
    Registered,
    Expired,
    Failed,
}

impl From<RegistrationStatus> for RegistrationStatusLabel {
    fn from(value: RegistrationStatus) -> Self {
        match value {
            RegistrationStatus::Registering => RegistrationStatusLabel::Registering,
            RegistrationStatus::Registered => RegistrationStatusLabel::Registered,
            RegistrationStatus::Expired => RegistrationStatusLabel::Expired,
            RegistrationStatus::Failed(_) => RegistrationStatusLabel::Failed,
        }
    }
}

/// Statistics about the domains and tasks
pub struct Stats {
    /// Registration statuses and their counts
    pub registrations: HashMap<RegistrationStatusLabel, u32>,
    /// Task statuses and their counts
    pub tasks: HashMap<TaskStatus, u32>,
    /// Number of domains with certificates nearing expiration
    pub domains_nearing_expiration: u32,
}

impl DomainEntry {
    pub fn new(task: Option<TaskKind>, created_at: UtcTimestamp) -> Self {
        Self {
            task,
            created_at,
            ..Default::default()
        }
    }

    /// Shortens the messages of the stored failure reasons to keep the entry size bounded.
    /// Returns whether any was shortened.
    fn bound_failure_reasons(&mut self) -> bool {
        let renewal_reason = self.replaced_renewal.as_mut();
        let reasons = [
            Some(&mut self.last_failure_reason),
            renewal_reason.map(|r| &mut r.last_failure_reason),
        ];

        let mut bounded = false;
        for reason in reasons.into_iter().flatten() {
            if let Some(TaskFailReason::ValidationFailed(msg) | TaskFailReason::GenericFailure(msg)) =
                reason
                && msg.len() > MAX_FAILURE_REASON_LEN
            {
                msg.truncate(msg.floor_char_boundary(MAX_FAILURE_REASON_LEN));
                msg.shrink_to_fit();
                bounded = true;
            }
        }
        bounded
    }

    /// Copy of the last failure reason with its message bounded, as entries stored before
    /// the bound applied (and not shortened by the cleanup yet) may hold longer ones
    fn bounded_failure_reason(&self) -> Option<TaskFailReason> {
        let bound = |msg: &str| msg[..msg.floor_char_boundary(MAX_FAILURE_REASON_LEN)].to_string();

        self.last_failure_reason
            .as_ref()
            .map(|reason| match reason {
                TaskFailReason::ValidationFailed(msg) => {
                    TaskFailReason::ValidationFailed(bound(msg))
                }
                TaskFailReason::GenericFailure(msg) => TaskFailReason::GenericFailure(bound(msg)),
                other => other.clone(),
            })
    }

    pub fn registration_status(&self, now: UtcTimestamp) -> RegistrationStatus {
        // `not_after` is only ever set together with the certificate (see
        // `submit_task_result`), so its presence is a reliable, cheap proxy for "certificate
        // issued" that avoids a `certificates` map lookup on this hot, per-entry path.
        if let Some(not_after) = self.not_after {
            if now >= not_after {
                return RegistrationStatus::Expired;
            }

            // A failing renewal must not look like a healthy registration to the owner
            if self.task == Some(TaskKind::Renew)
                && let Some(reason) = self.bounded_failure_reason()
            {
                return RegistrationStatus::Failed(reason.to_string());
            }

            RegistrationStatus::Registered
        } else if self.task == Some(TaskKind::Issue) {
            RegistrationStatus::Registering
        } else {
            RegistrationStatus::Failed(
                self.bounded_failure_reason()
                    .map_or("".to_string(), |err| err.to_string()),
            )
        }
    }

    pub fn task_status(&self) -> Option<TaskStatus> {
        if let Some(task) = &self.task {
            if self.taken_at.is_some() {
                return Some(TaskStatus::InProgress(*task));
            } else {
                return Some(TaskStatus::Pending(*task));
            }
        }

        None
    }

    /// Returns true if this entry's certificate is close to expire at time `now`,
    /// i.e. remaining validity < CERT_EXPIRATION_ALERT_THRESHOLD of total validity.
    /// Returns false if not_before or not_after is missing.
    pub fn is_nearing_expiration(&self, now: UtcTimestamp) -> bool {
        let Some((start, end)) = self.not_before.zip(self.not_after) else {
            return false;
        };

        let total = end.saturating_sub(start);
        let remaining = end.saturating_sub(now);

        // Multiply the threshold to avoid division and zero-checks
        (remaining as f64) < (total as f64 * CERT_EXPIRATION_ALERT_THRESHOLD)
    }
}

impl Storable for DomainEntry {
    const BOUND: Bound = Bound::Unbounded;

    fn to_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        Cow::Owned(to_vec(&self).expect("DomainEntry serialization failed"))
    }

    fn into_bytes(self) -> Vec<u8> {
        to_vec(&self).expect("DomainEntry serialization failed")
    }

    fn from_bytes(bytes: std::borrow::Cow<[u8]>) -> Self {
        from_slice(&bytes).expect("DomainEntry deserialization failed")
    }
}

pub struct CanisterState {
    pub domains: Registry,
    pub last_change: StableCell<UtcTimestamp, VirtualMemory<DefaultMemoryImpl>>,
    pub certificates: StableBTreeMap<String, CertificateEntry, VirtualMemory<DefaultMemoryImpl>>,
    /// The listed registrations (those that `list_certificates_page` returns) and their leaf
    /// hashes, from which the certified tree is rebuilt after an upgrade
    pub listing: StableBTreeMap<String, ListingEntry, VirtualMemory<DefaultMemoryImpl>>,
    /// Version of the format of `listing`, see `LISTING_VERSION`
    pub listing_version: StableCell<u32, VirtualMemory<DefaultMemoryImpl>>,
    /// The registry as the last `pre_upgrade` left it, see `start_listing_build`
    pub listing_watermark: StableCell<Option<ListingWatermark>, VirtualMemory<DefaultMemoryImpl>>,
    /// The highest `last_change` that a version maintaining the listing ever set (see
    /// `set_last_change`). Versions before certified queries don't know of it, so it survives
    /// them, even if `pre_upgrade` was skipped or they set `last_change` back.
    pub published_last_change: StableCell<UtcTimestamp, VirtualMemory<DefaultMemoryImpl>>,
    pub max_domains: u64,
    pub group_queue: GroupQueue,
    /// Number of renewal-critical tasks dispatched since the last other one (kept on the heap
    /// only), see `MAX_CONSECUTIVE_RENEWAL_DISPATCHES`
    pub consecutive_renewal_dispatches: u32,
    /// The ongoing period of dispatches, if any (kept on the heap only), see `DispatchPeriod`
    pub dispatching: Option<DispatchPeriod>,
    /// What the dispatched tasks may still order at the CA (kept on the heap only), see
    /// `OrderBudget`
    pub order_budget: OrderBudget,
    /// Time when a timer last ran, or `init`/`post_upgrade` set them, if ever (kept on the heap
    /// only: a loaded snapshot restores the one from before it was taken), see `timers_stalled`
    pub timers_ran_at: Option<UtcTimestamp>,
    /// Time when an update call last set the timers again while they seemed stopped, see
    /// `record_timers_rearmed` (kept on the heap only)
    pub stalled_timers_rearmed_at: Option<UtcTimestamp>,
    /// Time when a step of `listing_build` last ran, see `listing_build_stalled` (kept on the
    /// heap only)
    pub listing_build_ran_at: Option<UtcTimestamp>,
    /// The registrations removed from the listing that the log of changes keeps (see
    /// `TOMBSTONE_RETENTION`). A registration is either listed (in `listing`), or has a
    /// tombstone, or neither, never both.
    pub tombstones: StableBTreeMap<String, Tombstone, VirtualMemory<DefaultMemoryImpl>>,
    /// The version from which on the log of changes is complete: it holds every change of the
    /// listing at a later version. Raised as tombstones are dropped, and set to `last_change`
    /// when the tombstones can't be trusted (see `start_listing_build`).
    pub log_floor: StableCell<UtcTimestamp, VirtualMemory<DefaultMemoryImpl>>,
    /// Canister version in the last `pre_upgrade` of a version that keeps the tombstones: the
    /// next version trusts them only if no other version ran in between (see
    /// `start_listing_build`)
    pub changes_watermark: StableCell<Option<u64>, VirtualMemory<DefaultMemoryImpl>>,
    /// The certified tree of the listing, and the log of its changes (kept on the heap only)
    pub certified: CertifiedListing,
    /// The entries of the log of changes, by version (kept on the heap only), which
    /// `list_changes_certified` pages through: the log's tree can't be read from a key on
    pub change_index: BTreeSet<(UtcTimestamp, String)>,
    /// The tombstones by removal time, with their version (kept on the heap only), see
    /// `prune_tombstones`
    pub tombstone_index: BTreeSet<(UtcTimestamp, UtcTimestamp, String)>,
    /// Progress of building `certified`, `None` once it's complete
    pub listing_build: Option<ListingBuild>,
    /// Domains whose listing may have changed in the current call, see `flush_listing`, with
    /// their leaf hash before it if the stored listing doesn't tell it (see `listing_stored`)
    dirty: BTreeMap<String, Option<Option<[u8; 32]>>>,
}

impl CanisterState {
    pub fn new(memory_manager: &MemoryManager<DefaultMemoryImpl>) -> Self {
        let log_floor = StableCell::init(memory_manager.get(LOG_FLOOR_MEMORY_ID), 0);
        let floor = *log_floor.get();

        Self {
            domains: Registry::init(memory_manager.get(DOMAINS_MEMORY_ID)),
            last_change: StableCell::init(memory_manager.get(LAST_CHANGE_MEMORY_ID), 0),
            certificates: StableBTreeMap::init(memory_manager.get(CERTIFICATES_MEMORY_ID)),
            listing: StableBTreeMap::init(memory_manager.get(LISTING_MEMORY_ID)),
            listing_version: StableCell::init(memory_manager.get(LISTING_VERSION_MEMORY_ID), 0),
            listing_watermark: StableCell::init(
                memory_manager.get(LISTING_WATERMARK_MEMORY_ID),
                None,
            ),
            published_last_change: StableCell::init(
                memory_manager.get(PUBLISHED_LAST_CHANGE_MEMORY_ID),
                0,
            ),
            tombstones: StableBTreeMap::init(memory_manager.get(TOMBSTONES_MEMORY_ID)),
            log_floor,
            changes_watermark: StableCell::init(
                memory_manager.get(CHANGES_WATERMARK_MEMORY_ID),
                None,
            ),
            max_domains: MAX_STORED_DOMAINS,
            group_queue: GroupQueue::default(),
            consecutive_renewal_dispatches: 0,
            dispatching: None,
            order_budget: OrderBudget::default(),
            timers_ran_at: None,
            stalled_timers_rearmed_at: None,
            listing_build_ran_at: None,
            // Rebuilt by `start_listing_build`, which `init` and `post_upgrade` call
            certified: CertifiedListing::with_log_floor(floor),
            change_index: BTreeSet::new(),
            tombstone_index: BTreeSet::new(),
            // Computes the listing from the registry, as on a fresh install, unless
            // `start_listing_build` decides otherwise
            listing_build: Some(ListingBuild::start(ListingBuildMode::Migrate)),
            dirty: BTreeMap::new(),
        }
    }
    /// Returns true if a task may be waiting for a dispatch, as the index of the tasks tells
    /// (see `TaskIndex::may_have_task`), without reading the registry: one is waiting that may
    /// be dispatched now (see `OrderBudget::allowed`), or `fetch_next_task` has to evaluate
    /// changes that may make one wait.
    ///
    /// It also returns true while the timers seem to have stopped (see `timers_stalled`), so
    /// that the caller's `fetch_next_task`, an update call, sets them again (see
    /// `rearm_global_timer`): an idle canister gets no other update call. Once an update call
    /// did, not again until `NO_TASK_RECHECK_INTERVAL` later if no timer ran since: timers
    /// that fail every time would otherwise get a `fetch_next_task` on every poll of every
    /// worker.
    pub fn has_next_task(&self, now: UtcTimestamp) -> HasNextTaskResult {
        if self.timers_stalled(now) && !self.stalled_timers_rearmed_recently(now) {
            return Ok(true);
        }

        // Tasks that the order budget held back before the registry was loaded are let go by
        // `fetch_next_task`
        Ok(!self.domains.held_back_at_load.is_empty()
            || self.domains.tasks().may_have_task(
                now,
                self.dispatching.as_ref(),
                &self.order_budget.allowed(now),
            ))
    }

    /// Records that a timer ran, or that `init`/`post_upgrade` set the timers
    pub fn record_timers_ran(&mut self, now: UtcTimestamp) {
        self.timers_ran_at = Some(now);
    }

    /// Records that an update call set the timers again (see `rearm_global_timer`), which
    /// counts if they seemed to have stopped (see `has_next_task`)
    pub fn record_timers_rearmed(&mut self, now: UtcTimestamp) {
        if self.timers_stalled(now) {
            self.stalled_timers_rearmed_at = Some(now);
        }
    }

    /// Records that a step of the listing build ran
    pub fn record_listing_build_ran(&mut self, now: UtcTimestamp) {
        self.listing_build_ran_at = Some(now);
    }

    /// Whether the listing build seems to have stopped: no step ran for
    /// `LISTING_BUILD_STALLED_AFTER`, though its steps run back to back. One that traps
    /// schedules no next one, and the timer that ran it isn't run again.
    pub fn listing_build_stalled(&self, now: UtcTimestamp) -> bool {
        self.listing_build.is_some()
            && self.listing_build_ran_at.is_none_or(|ran_at| {
                now >= ran_at.saturating_add(LISTING_BUILD_STALLED_AFTER.as_secs())
            })
    }

    /// Whether an update call set the timers again while they seemed stopped, less than
    /// `NO_TASK_RECHECK_INTERVAL` ago, and no timer ran since
    fn stalled_timers_rearmed_recently(&self, now: UtcTimestamp) -> bool {
        self.stalled_timers_rearmed_at.is_some_and(|at| {
            self.timers_ran_at.is_none_or(|ran_at| at > ran_at)
                && now < at.saturating_add(NO_TASK_RECHECK_INTERVAL.as_secs())
        })
    }

    /// Whether the timers seem to have stopped: none ran for `TIMERS_STALLED_AFTER`, or for
    /// `LISTING_BUILD_STALLED_AFTER` while the certified tree is being built. Loading a
    /// snapshot into an uninstalled canister stops them until an update call sets them again
    /// (see `rearm_global_timer`). Never, if no timer was ever recorded.
    pub fn timers_stalled(&self, now: UtcTimestamp) -> bool {
        let Some(ran_at) = self.timers_ran_at else {
            return false;
        };

        let stalled_after = if self.listing_build.is_some() {
            LISTING_BUILD_STALLED_AFTER
        } else {
            TIMERS_STALLED_AFTER
        };
        now >= ran_at.saturating_add(stalled_after.as_secs())
    }

    pub fn fetch_next_task_with_metrics(&mut self, now: UtcTimestamp) -> FetchTaskResult {
        let result = self.fetch_next_task(now);

        // Update metrics based on result
        let (status, error, task_kind) = match &result {
            Ok(Some(task)) => (SUCCESS_STATUS, "", task.kind.into()),
            Ok(None) => (SUCCESS_STATUS, "", ""),
            Err(err) => (FAILURE_STATUS, err.into(), ""),
        };

        METRICS.with(|cell| {
            let metrics = cell.borrow();
            metrics
                .canister_api_calls
                .with_label_values(&[FETCH_NEXT_TASK_FUNC, status, task_kind, error])
                .inc();
        });

        result
    }

    pub fn fetch_next_task(&mut self, now: UtcTimestamp) -> FetchTaskResult {
        let result = self.fetch_next_task_inner(now);
        self.flush_listing(now);
        result
    }

    fn fetch_next_task_inner(&mut self, now: UtcTimestamp) -> FetchTaskResult {
        self.release_held_back_at_load(now);

        // Bring the waiting tasks up to date (see `TaskIndex`), creating the renewals that are
        // due (possibly replacing a failing task, see `next_pending_task`), each step within its
        // share of the instructions (see `TASK_INDEX_REFRESH_INSTRUCTIONS`)
        let limit = |steps| {
            instructions_used()
                .saturating_add(TASK_INDEX_REFRESH_INSTRUCTIONS.saturating_mul(steps))
        };
        let (refresh_limit, renewals_limit, queue_limit, discrepancies_limit) =
            (limit(1), limit(2), limit(3), limit(4));
        self.domains
            .tasks_mut()
            .refresh(now, self.dispatching.as_ref(), refresh_limit);
        // The renewals that this call doesn't get to create stay in the index for the next ones
        let mut renewed = false;
        while instructions_used() < renewals_limit
            && let Some(domain) = self.domains.tasks_mut().pop_renewal()
        {
            self.create_renewal(&domain, now);
            renewed = true;
        }
        if renewed {
            // Evaluates the renewals created. If the first step ran out of instructions, this
            // continues it, and may find more renewals due: the next call creates them.
            self.domains
                .tasks_mut()
                .refresh(now, self.dispatching.as_ref(), renewals_limit);
        }

        // The tasks starved during a period of dispatches that ended are evaluated again before
        // the next dispatch, which starts a new one (see `TaskIndex::abandons_starved`). The
        // next call continues if this one ran out of instructions.
        if self
            .domains
            .tasks()
            .abandons_starved(now, self.dispatching.as_ref())
        {
            return Ok(None);
        }

        // The tasks held back for their registrants' budgets, and whether the last one was
        // renewal-critical
        let (mut held_back, mut held_back_critical) = (0, false);
        loop {
            // Every discrepancy that `defer` handles below, and every task held back for its
            // registrant's budget, takes its share of the instructions
            if instructions_used() >= discrepancies_limit || held_back > MAX_HELD_BACK_PER_FETCH {
                return Ok(None);
            }

            // Groups no longer waiting in a class leave its queue, and groups now waiting join
            // its back
            self.group_queue
                .update(self.domains.tasks_mut(), queue_limit);

            // Renewal-critical tasks (see `renewal_critical`) and the others take turns (see
            // `MAX_CONSECUTIVE_RENEWAL_DISPATCHES`), so that neither can be starved by any
            // number of the other (e.g. renewals that their registrant makes fail, or new
            // registrations). Within each, schedule the oldest task of the group first in the
            // class's queue: groups take turns, so however many tasks one group (e.g. a
            // registrant's canister) has pending, the others' tasks don't wait behind them.
            // Only tasks whose orders the CA allows now are dispatched (see
            // `OrderBudget::allowed`), the others keep their places. Holding a task back isn't a
            // dispatch, so the kind whose turn it is keeps it, unless this call held back as many
            // as it may (see `MAX_HELD_BACK_PER_FETCH`): then the other kind than the one it held
            // back goes. That may be the kind whose turn it is already (e.g. as the last task
            // held back was the last of its kind waiting).
            let allowed = self.order_budget.allowed(now);
            let mut critical = self.group_queue.has_waiting(classes(true, &allowed))
                && (!self.group_queue.has_waiting(classes(false, &allowed))
                    || self.consecutive_renewal_dispatches < MAX_CONSECUTIVE_RENEWAL_DISPATCHES);
            if held_back == MAX_HELD_BACK_PER_FETCH && critical == held_back_critical {
                if !self.group_queue.has_waiting(classes(!critical, &allowed)) {
                    return Ok(None);
                }
                critical = !critical;
            }
            let Some((place, group, class)) = self.group_queue.first(classes(critical, &allowed))
            else {
                // No task is waiting (unless the index or the queue isn't up to date yet), so
                // none can be starved. Unless some wait for the CA to allow their orders (see
                // `OrderBudget::allowed`), as the workers would be busy with them otherwise.
                let gated = (0..CLASSES).any(|class| {
                    !allowed[class % OrderNeed::COUNT]
                        && !self.group_queue.by_class[class].is_empty()
                });
                if !gated
                    && self.domains.tasks().is_settled(now)
                    && self.group_queue.joining.is_empty()
                {
                    self.dispatching = None;
                }
                return Ok(None);
            };
            let tasks = self
                .domains
                .tasks()
                .waiting(&group)
                .map(|tasks| &tasks.by_class[class]);
            let pending = tasks.map_or(0, BTreeSet::len);
            let Some((_, domain)) = tasks.and_then(BTreeSet::first) else {
                // Its place wasn't updated yet (see `GroupQueue::update`): it has no task of
                // the class waiting
                debug_assert_eq!(
                    self.group_queue.groups.get(&(class, group.clone())),
                    Some(&place)
                );
                self.group_queue.remove(class, &group);
                continue;
            };
            let domain = domain.to_string();

            // The index mirrors `next_pending_task` (see `schedule_of`), so this only guards
            // against a discrepancy: the entry is evaluated again later. An entry without a
            // stored task is one too, even when `next_pending_task` finds none either: the index
            // holds tasks only of entries with one (`create_renewal` stores a renewal before it's
            // dispatched).
            let entry = self.domains.get(&domain);
            let Some(mut domain_entry) = entry.filter(|entry| {
                entry.task.is_some()
                    && next_pending_task(entry, now, self.dispatching.as_ref()) == entry.task
            }) else {
                #[cfg(target_family = "wasm")]
                ic_cdk::println!("the task index disagrees with the entry of {domain}");
                self.domains
                    .tasks_mut()
                    .defer(&domain, now.saturating_add(MIN_TASK_RETRY_DELAY.as_secs()));
                continue;
            };

            // After its turn, the group goes to the back of the class's queue if it has other
            // tasks of the class waiting, and leaves it otherwise
            let next_turn = |queue: &mut GroupQueue| {
                if pending > 1 {
                    queue.requeue(class, &group);
                } else {
                    queue.remove(class, &group);
                }
            };

            // A new certificate is only ordered within the budget of its registrant: otherwise
            // the task waits until the budget allows it (see `OrderBudget::hold_back`), and the
            // next one is dispatched. That was the group's turn, so that the tasks held back of
            // one group (e.g. a canister without budget) don't keep the others waiting.
            let need = order_need(&domain_entry);
            let registrant =
                (need == OrderNeed::New).then(|| Registrant::of_task(&domain, &domain_entry));
            if let Some(registrant) = &registrant
                && self.order_budget.next_order_at(registrant, now) > now
            {
                let until = self.order_budget.hold_back(
                    registrant,
                    &domain,
                    |until| registration_expires_if_held_back(&domain_entry, until),
                    now,
                );
                domain_entry.deferred_until = Some(until);
                self.put_domain(domain, domain_entry);
                next_turn(&mut self.group_queue);
                held_back += 1;
                held_back_critical = critical;
                continue;
            }
            // A registration dispatched after it expired was starved (see
            // `registration_starved`): its expiration window starts anew with its first attempt.
            // Not one kept for the retry time of a rate limit (see `registration_expires_at`),
            // which this tells before `deferred_until` is cleared.
            let starved = registration_starved(&domain_entry, now, self.dispatching.as_ref());
            self.order_budget.take(need, registrant.as_ref(), now);
            domain_entry.deferred_until = None;

            // Requeue its expired lease as it was when it was chosen
            requeue_expired_lease(&mut domain_entry, now);

            next_turn(&mut self.group_queue);

            self.record_dispatch(critical, now);
            if starved {
                domain_entry.created_at = now;
            }

            // Mark task as taken with a unique ID (several tasks of a domain may be
            // dispatched within the same second, see `last_task_id`) and update the value
            let task_id = now.max(domain_entry.last_task_id).saturating_add(1);
            domain_entry.taken_at = Some(now);
            domain_entry.last_task_id = task_id;
            self.put_domain(domain.clone(), domain_entry.clone());

            // The current certificate, for the worker to revoke once it's replaced. One
            // over `MAX_CERTIFICATE_BYTES` (stored before it was enforced, and not a real
            // certificate) is left out: one over 2 MiB would make the reply too large for
            // an update call, so every fetch would fail with this task first in line, and
            // the renewal that replaces it (see `MAX_LISTED_RECORD_BYTES`) never come.
            let enc_cert = self
                .certificates
                .get(&domain)
                .map(|cert| cert.enc_cert)
                .filter(|enc_cert| enc_cert.len() <= MAX_CERTIFICATE_BYTES);

            return Ok(Some(ScheduledTask::new(
                domain_entry.task.unwrap(),
                domain,
                task_id,
                enc_cert,
                Some(domain_entry.wildcard),
                // Only trust `canister_id` outright when this domain is flagged for
                // bypass -- applies uniformly to Issue, Update, and a
                // canister-generated Renew alike, since none of them re-derive this
                // decision themselves.
                domain_entry
                    .bypass_validation
                    .then_some(domain_entry.canister_id)
                    .flatten(),
            )));
        }
    }

    /// Replaces the task of `domain` (if any) by a renewal, as its certificate needs one (see
    /// `next_pending_task`). It starts with a fresh retry budget and back-off, so failures of
    /// earlier tasks can't delay it.
    fn create_renewal(&mut self, domain: &str, now: UtcTimestamp) {
        let domain = domain.to_string();
        let Some(mut entry) = self.domains.get(&domain) else {
            return;
        };

        // The index mirrors `next_pending_task` (see `schedule_of`), so this only guards against
        // a discrepancy: the entry is evaluated again later
        if entry.task == Some(TaskKind::Renew)
            || next_pending_task(&entry, now, self.dispatching.as_ref()) != Some(TaskKind::Renew)
        {
            #[cfg(target_family = "wasm")]
            ic_cdk::println!("the task index disagrees with the entry of {domain}");
            self.domains
                .tasks_mut()
                .defer(&domain, now.saturating_add(MIN_TASK_RETRY_DELAY.as_secs()));
            return;
        }

        start_renewal(&mut entry, now);
        self.put_domain(domain, entry);
    }

    /// Lets a task that the order budget of its registrant held back go at `at`, as an order was
    /// given back to the budget (see `OrderBudget::give_back`). Only if it's still held back
    /// as it was.
    fn release_held_back(&mut self, task: HeldBack, at: UtcTimestamp) {
        self.release_held_back_until(task.name, task.until, at);
    }

    /// Lets the task of `name` go at `at`, if the order budget of its registrant still holds it
    /// back until `until`
    fn release_held_back_until(&mut self, name: String, until: UtcTimestamp, at: UtcTimestamp) {
        let Some(mut entry) = self.domains.get(&name) else {
            return;
        };
        if entry.deferred_until != Some(until) || order_need(&entry) != OrderNeed::New {
            return;
        }
        entry.deferred_until = Some(at);
        self.put_domain(name, entry);
    }

    /// Lets go the tasks that the order budget held back before the registry was loaded (e.g.
    /// before an upgrade, see `Registry::held_back_at_load`), going through up to
    /// `MAX_HELD_BACK_PER_FETCH` of them, whose times came already or not. The budget is kept on
    /// the heap only, so it starts anew: it holds them back again when they get their turns, if
    /// it has no orders left for them.
    fn release_held_back_at_load(&mut self, now: UtcTimestamp) {
        for _ in 0..MAX_HELD_BACK_PER_FETCH {
            let Some((name, until)) = self.domains.held_back_at_load.pop_front() else {
                break;
            };
            if until > now {
                self.release_held_back_until(name, until, now);
            }
        }
    }

    /// Records a dispatch of a task, renewal-critical or not, at `now`
    fn record_dispatch(&mut self, critical: bool, now: UtcTimestamp) {
        self.consecutive_renewal_dispatches = if critical {
            self.consecutive_renewal_dispatches.saturating_add(1)
        } else {
            0
        };

        let since = match self.dispatching {
            Some(period) if period.ongoing(now) => period.since,
            _ => now,
        };
        self.dispatching = Some(DispatchPeriod { since, last: now });
    }

    /// Compute statistics about the domains and tasks, scanning the whole registry: only in
    /// replicated mode, whose instruction limit a full scan fits into (see
    /// `refresh_domain_stats`)
    pub fn compute_stats(&self, now: UtcTimestamp) -> Stats {
        let mut domains_nearing_expiration = 0;
        let mut registration_statuses: HashMap<_, _> = HashMap::new();
        let mut task_statuses: HashMap<_, _> = HashMap::new();

        // Initialize registration statuses to display all possible states
        for key in RegistrationStatusLabel::iter() {
            registration_statuses.insert(key, 0);
        }

        for entry in self.domains.iter() {
            let entry = entry.value();

            let reg_status: RegistrationStatusLabel = entry.registration_status(now).into();
            registration_statuses
                .entry(reg_status)
                .and_modify(|v| *v += 1)
                .or_insert(1);

            if let Some(task_status) = entry.task_status() {
                task_statuses
                    .entry(task_status)
                    .and_modify(|v| *v += 1)
                    .or_insert(1);
            }

            // Check how many domains are getting close to their certificate expiration
            if entry.is_nearing_expiration(now) {
                domains_nearing_expiration += 1;
            }
        }

        Stats {
            registrations: registration_statuses,
            tasks: task_statuses,
            domains_nearing_expiration,
        }
    }

    /// Returns the names of all domains whose certificate is close to expire
    /// (remaining validity < CERT_EXPIRATION_ALERT_THRESHOLD of total validity),
    /// capped at `MAX_EXPIRING_DOMAINS_LISTED` names and `MAX_EXPIRING_DOMAINS_BYTES` bytes
    /// (when joined with newlines) to keep the response size bounded. It scans the whole
    /// registry: only in replicated mode, whose instruction limit a full scan fits into (see
    /// `refresh_expiring_domains`).
    pub fn domains_nearing_expiration(&self, now: UtcTimestamp) -> Vec<String> {
        let mut bytes = 0;
        let mut result: Vec<String> = self
            .domains
            .iter()
            .filter(|entry| entry.value().is_nearing_expiration(now))
            .map(|entry| entry.key().clone())
            // A name that cannot fit even alone would otherwise stop the listing below.
            .filter(|name| name.len() <= MAX_EXPIRING_DOMAINS_BYTES)
            .take(MAX_EXPIRING_DOMAINS_LISTED)
            .take_while(|name| {
                // Count a '\n' after every name: the joined body has one fewer, so it is
                // `bytes - 1` long. This stays exact even when a name is empty.
                bytes += name.len() + 1;
                bytes <= MAX_EXPIRING_DOMAINS_BYTES + 1
            })
            .collect();

        result.sort();
        result
    }

    pub fn get_domain_status(&self, domain: String, now: UtcTimestamp) -> GetDomainStatusResult {
        let entry = match self.domains.get(&domain) {
            Some(entry) => entry,
            None => return Ok(None),
        };

        let status = entry.registration_status(now);

        let domain_status = DomainStatus {
            domain: domain.clone(),
            canister_id: entry.canister_id,
            status,
        };

        Ok(Some(domain_status))
    }

    pub fn get_domain_entry(&self, domain: String) -> GetDomainEntryResult {
        let entry = match self.domains.get(&domain) {
            Some(entry) => entry,
            None => return Ok(None),
        };

        let cert = self.certificates.get(&domain);
        Ok(Some(domain_entry_to_api(entry, cert)))
    }

    /// Removes unregistered domains that have been in the system for too long.
    /// Also drops pending tasks that ran out of retries without being dropped by
    /// `submit_task_result` (e.g. rate-limited more than `MAX_TASK_FAILURES` times before
    /// that cap applied to them), so the domain can be resubmitted or removed.
    /// A run scans from `start_key` (or the first entry) at most
    /// `MAX_SCANNED_ENTRIES_PER_CLEANUP` entries, removes at most
    /// `MAX_REMOVED_ENTRIES_PER_CLEANUP` of them and rewrites at most
    /// `MAX_UPDATED_ENTRIES_PER_CLEANUP` of them. Returns the key the next run of the sweep
    /// has to start from, or `None` once the sweep reached the end of the registry.
    pub fn cleanup_stale_domains(
        &mut self,
        now: UtcTimestamp,
        start_key: Option<String>,
    ) -> Option<String> {
        let mut domains_to_remove = Vec::new();
        let mut next_key = None;
        let mut domains_to_update = Vec::new();

        // Keep the order budgets of recent registrants only, as their number is unbounded
        if start_key.is_none() {
            self.order_budget.prune(now);
        }

        let domains_iter = match &start_key {
            Some(start_key) => self
                .domains
                .range((RangeBound::Included(start_key), RangeBound::Unbounded)),
            None => self.domains.range(..),
        };

        for (scanned, entry) in domains_iter.enumerate() {
            let domain = entry.key().clone();
            if scanned >= MAX_SCANNED_ENTRIES_PER_CLEANUP {
                next_key = Some(domain);
                break;
            }
            let mut domain_entry = entry.value();

            let task_exhausted = domain_entry.task.is_some()
                && domain_entry.taken_at.is_none()
                && retries_exhausted(&domain_entry);
            if task_exhausted {
                domain_entry.task = None;
            }

            // Remove domain if it stayed unregistered for more than UNREGISTERED_DOMAIN_EXPIRATION_TIME
            // This covers new registrations that fail to be completed
            // (`not_after` is only ever set alongside the certificate, so its absence
            // reliably means no certificate has been issued yet).
            // A pending task does not keep the entry alive (a backlog must not hold registry
            // slots indefinitely), only one that a worker is currently executing, or one that
            // never got a turn while workers were busy (see `registration_starved`).
            let unregistered_too_long =
                registration_abandoned(&domain_entry, now, self.dispatching.as_ref())
                    && !task_leased(&domain_entry, now);

            // Remove domain if certificate expired more than EXPIRED_DOMAIN_EXPIRATION_TIME ago
            // This covers renewal failures of the certificate
            let cert_expired_too_long_ago = domain_entry.not_after.is_some_and(|not_after| {
                not_after.saturating_add(EXPIRED_DOMAIN_EXPIRATION_TIME.as_secs()) <= now
            });

            if unregistered_too_long || cert_expired_too_long_ago {
                if domains_to_remove.len() >= MAX_REMOVED_ENTRIES_PER_CLEANUP {
                    next_key = Some(domain);
                    break;
                }
                domains_to_remove.push(domain);
                continue;
            }

            // Shorten failure reasons stored before they were bounded
            let reasons_bounded = domain_entry.bound_failure_reasons();

            if task_exhausted || reasons_bounded {
                if domains_to_update.len() >= MAX_UPDATED_ENTRIES_PER_CLEANUP {
                    next_key = Some(domain);
                    break;
                }
                domains_to_update.push((domain, domain_entry));
            }
        }

        for (domain, domain_entry) in domains_to_update {
            self.put_domain(domain, domain_entry);
        }

        // Remove expired/unregistered domains, along with any associated certificate
        // data so it doesn't linger orphaned in the certificates map.
        for domain in domains_to_remove {
            self.remove_domain(&domain);
            self.remove_certificate(&domain);
        }
        self.flush_listing(now);

        // Only a sweep that reached the end of the registry counts as a completed cleanup
        if next_key.is_none() {
            METRICS.with(|cell| {
                let metrics = cell.borrow();
                metrics.last_stale_domains_cleanup_time.set(now as i64);
            });
        }

        next_key
    }

    pub fn try_add_task_with_metrics(
        &mut self,
        task: InputTask,
        now: UtcTimestamp,
    ) -> TryAddTaskResult {
        let task_kind: &'static str = task.kind.into();
        let result = self.try_add_task(task, now);

        // Update metrics based on result
        let (status, error) = match &result {
            Ok(()) => (SUCCESS_STATUS, ""),
            Err(err) => (FAILURE_STATUS, err.into()),
        };

        METRICS.with(|cell| {
            let metrics = cell.borrow();
            metrics
                .canister_api_calls
                .with_label_values(&[TRY_ADD_TASK_FUNC, status, task_kind, error])
                .inc();
        });

        result
    }

    fn try_add_task(&mut self, task: InputTask, now: UtcTimestamp) -> TryAddTaskResult {
        let result = self.try_add_task_inner(task, now);
        self.flush_listing(now);
        result
    }

    fn try_add_task_inner(&mut self, task: InputTask, now: UtcTimestamp) -> TryAddTaskResult {
        let domain = task.domain;
        let mut domain_entry = match self.domains.get(&domain) {
            Some(mut entry) => {
                // The wildcard intent is only (re)set when issuing a certificate.
                // Update/Delete/Renew must preserve the stored value, otherwise a later
                // canister-generated Renew would drop the wildcard SAN.
                if task.kind == TaskKind::Issue {
                    entry.wildcard = task.wildcard.unwrap_or(false);
                }

                // The task of an expired registration is no longer dispatched (see
                // `next_pending_task`), so unless a worker is executing it, it is dropped
                // rather than blocking a resubmission until `cleanup_stale_domains` runs
                // (along with its expired lease, whose late result must not be taken for the
                // new task's). One that was starved (see `registration_starved`) is still
                // waiting for its turn, and a resubmission must not reset its place.
                if registration_abandoned(&entry, now, self.dispatching.as_ref())
                    && !task_leased(&entry, now)
                {
                    entry.task = None;
                    entry.taken_at = None;
                }

                // A registration retried after its `Issue` task ended gets a fresh
                // UNREGISTERED_DOMAIN_EXPIRATION_TIME window (see `cleanup_stale_domains`)
                if task.kind == TaskKind::Issue && entry.not_after.is_none() {
                    entry.created_at = now;
                }

                // Deletion validation only checks that the `_canister-id` TXT record is
                // absent, which a bypass-registered domain never needed, so it proves
                // nothing for it. Deleting one requires the bypass token instead, which
                // the submitter signals (as for `Issue`/`Update`) by setting `canister_id`.
                if task.kind == TaskKind::Delete
                    && entry.bypass_validation
                    && task.canister_id.is_none()
                {
                    return Err(TryAddTaskError::Unauthorized);
                }

                // A `Delete` of an expired registration would never be dispatched (nor replace
                // a starved `Issue` waiting for its turn), so the entry (which
                // `cleanup_stale_domains` removes anyway once it expired) is removed right away
                if task.kind == TaskKind::Delete
                    && registration_expired(&entry, now)
                    && !task_leased(&entry, now)
                {
                    self.remove_domain(&domain);
                    self.remove_certificate(&domain);
                    return Ok(());
                }

                // An `Update` that would leave the mapping of a registered domain without a
                // pending task as it is has nothing to do. Anyone may submit one for any
                // registered domain, so it's accepted without taking the domain's task slot or
                // a worker's time. With a task pending, which may still change the mapping or
                // remove the domain, it is handled as any other `Update`. So it is with a due
                // renewal, which the next dispatch creates (see `next_pending_task`).
                if task.kind == TaskKind::Update
                    && entry.task.is_none()
                    && entry.not_after.is_some()
                    && !renewal_due(&entry, now)
                    && update_keeps_mapping(&entry, task.canister_id, task.validated_canister_id)
                {
                    return Ok(());
                }

                // An `Update` that no worker is executing (queued, or backing off after
                // failures) may have been submitted by anyone, so it doesn't keep another
                // `Update` (unless the same, see below) or a `Delete` (whose validation is the
                // owner's doing) from replacing it. One from a client that doesn't send the
                // validated canister has no target to tell it apart, so it doesn't replace it.
                let replaces_update = entry.task == Some(TaskKind::Update)
                    && !task_leased(&entry, now)
                    && match task.kind {
                        TaskKind::Delete => true,
                        TaskKind::Update => {
                            task.canister_id.is_some() || task.validated_canister_id.is_some()
                        }
                        _ => false,
                    };

                // Prevent scheduling concurrent tasks for domain if:
                // - there is already a task for the domain that is not a renewal task, unless
                //   it is an `Update` that the task replaces (see above)
                // - there is a renewal task for the domain, unless it is a `Delete` (which only
                //   the owner can be authorized for) of a renewal not yet taken that is near
                //   expiry or backing off after a failure (see `renewal_backing_off`; if the
                //   `Delete` fails, the renewal is restored with its retry state, see
                //   `replaced_renewal`)
                // - a renewal is due but not yet created, and the task is an `Issue`/`Update`
                // Submissions must never replace or defer a renewal.
                if (entry.task.is_some() && entry.task != Some(TaskKind::Renew) && !replaces_update)
                    || (entry.task == Some(TaskKind::Renew)
                        && (task.kind != TaskKind::Delete
                            || !(entry.is_nearing_expiration(now)
                                || renewal_backing_off(&entry, now))
                            || entry.taken_at.is_some()))
                    || (matches!(task.kind, TaskKind::Issue | TaskKind::Update)
                        && next_pending_task(&entry, now, self.dispatching.as_ref())
                            == Some(TaskKind::Renew))
                {
                    return Err(TryAddTaskError::AnotherTaskInProgress(domain));
                }

                // An `Update` the same as the pending one (see `same_update`), which is still to
                // be attempted, has nothing to add. It's accepted without replacing it, which
                // would reset its place in the queue and its back-off. Not while an attempt of
                // it is outstanding, as its worker may have resolved another canister than the
                // one this submission was validated against: it's refused while the attempt is
                // leased, and replaces it once its lease expired, so its late result is
                // rejected. Nor once a due renewal is to replace it (refused above), as the
                // `Update` would then be dropped.
                if task.kind == TaskKind::Update
                    && entry.task == Some(TaskKind::Update)
                    && entry.taken_at.is_none()
                    && !retries_exhausted(&entry)
                    && same_update(&entry, task.canister_id, task.validated_canister_id)
                {
                    return Ok(());
                }

                // Prevent explicit certificate re-issuance (if the domain is not near expiration)
                // Note: to reissue certificate, submit `Renew` task instead
                // (`not_after` is only ever set alongside the certificate, so it's a
                // reliable, cheap proxy for "certificate issued" here)
                if task.kind == TaskKind::Issue
                    && entry.not_after.is_some()
                    && !entry.is_nearing_expiration(now)
                {
                    return Err(TryAddTaskError::CertificateAlreadyIssued(domain));
                }

                // Require an existing certificate for `Update` task, and for `Renew`: it orders
                // the certificate's names again, which the workers take for a renewal (exempt
                // from the CA's limits of new orders, see `order_need`). A registration that
                // never got one is submitted again with `Issue`.
                if matches!(task.kind, TaskKind::Update | TaskKind::Renew)
                    && entry.not_after.is_none()
                {
                    return Err(TryAddTaskError::MissingCertificateForUpdate(domain));
                }

                // Bound how often a domain's canister mapping can change
                if task.kind == TaskKind::Update
                    && entry.canister_changed_at.is_some_and(|changed_at| {
                        now < changed_at.saturating_add(MIN_CANISTER_UPDATE_INTERVAL.as_secs())
                    })
                {
                    return Err(TryAddTaskError::AnotherTaskInProgress(domain));
                }

                // Keep aside the retry state of a renewal replaced by a `Delete`
                entry.replaced_renewal =
                    (entry.task == Some(TaskKind::Renew)).then(|| RetryState {
                        task_created_at: entry.task_created_at,
                        last_fail_time: entry.last_fail_time,
                        last_failure_reason: entry.last_failure_reason.clone(),
                        failures_count: entry.failures_count,
                        rate_limit_failures_count: entry.rate_limit_failures_count,
                        order_failures_count: entry.order_failures_count,
                        deferred_until: entry.deferred_until,
                    });

                // An `Issue`/`Update` without one (from an older client) clears the validated
                // canister of a previous task, so it isn't grouped by a stale one
                if task.validated_canister_id.is_some()
                    || matches!(task.kind, TaskKind::Issue | TaskKind::Update)
                {
                    entry.validated_canister_id = task.validated_canister_id;
                }

                // A late result of a replaced `Update` whose lease expired must not be taken for
                // the new task's
                if replaces_update {
                    entry.taken_at = None;
                }

                // Set the task field
                entry.task = Some(task.kind);
                // Reset failure counts on task to make sure it gets retried if it was failing before
                // (its registrant's order budget isn't, see `OrderBudget`)
                entry.last_fail_time = None;
                entry.failures_count = 0;
                entry.last_failure_reason = None;
                entry.rate_limit_failures_count = 0;
                entry.order_failures_count = 0;
                entry.deferred_until = None;
                entry.task_created_at = Some(now);

                // Bypass, once granted, can only be revoked by deleting and
                // re-creating the domain. So only the bypass path may touch these
                // fields, and only to turn bypass on / retarget the canister_id; a
                // plain submission must leave both exactly as they are,
                // otherwise anyone without the token could downgrade a bypassed domain
                // back to full validation at will.
                if let (TaskKind::Issue | TaskKind::Update, Some(canister_id)) =
                    (task.kind, task.canister_id)
                {
                    entry.bypass_validation = true;
                    // Retargeting a registered domain changes what `list_certificates_page`
                    // returns right away (`flush_listing` records the change)
                    if entry.not_after.is_some() && entry.canister_id != Some(canister_id) {
                        entry.canister_changed_at = Some(now);
                    }
                    entry.canister_id = Some(canister_id);
                }

                entry
            }
            None => {
                // Only `Issue` task can create new domain entry
                if task.kind != TaskKind::Issue {
                    return Err(TryAddTaskError::DomainNotFound(domain));
                }

                // Names are bounded, and so are pages of certificates (see
                // `MAX_PAGE_BYTES`)
                if domain.len() > MAX_DOMAIN_LEN {
                    return Err(TryAddTaskError::InternalError(format!(
                        "Domain name longer than {MAX_DOMAIN_LEN} bytes"
                    )));
                }

                // The capacity limit only applies to new entries, so that existing domains
                // can still be updated or deleted when the registry is full
                if self.domains.len() >= self.max_domains {
                    return Err(TryAddTaskError::InternalError(
                        "Maximum domains count reached".to_string(),
                    ));
                }

                let mut entry = DomainEntry::new(Some(task.kind), now);
                entry.task_created_at = Some(now);
                entry.wildcard = task.wildcard.unwrap_or(false);
                entry.bypass_validation = task.canister_id.is_some();
                entry.canister_id = task.canister_id;
                entry.validated_canister_id = task.validated_canister_id;
                entry
            }
        };

        // Bound the registrations without a certificate that a registrant holds. A resubmission
        // holds the same one again, and a submission with the bypass token isn't bound.
        if task.kind == TaskKind::Issue
            && task.canister_id.is_none()
            && !self.admits_unissued(&domain, &domain_entry)
        {
            return Err(TryAddTaskError::AnotherTaskInProgress(domain));
        }

        // Upsert the domain entry
        domain_entry.bound_failure_reasons();
        self.put_domain(domain, domain_entry);

        Ok(())
    }

    /// Whether storing `entry` for `domain` keeps the registrations without a certificate of
    /// its registrant (see `Registrant::of_unissued`) within `MAX_UNISSUED_PER_DOMAIN` and
    /// `MAX_UNISSUED_PER_CANISTER`: only those that it adds to count
    fn admits_unissued(&self, domain: &String, entry: &DomainEntry) -> bool {
        let Some(registrant) = Registrant::of_unissued(domain, entry) else {
            return true;
        };
        let previous = self
            .domains
            .get(domain)
            .and_then(|previous| Registrant::of_unissued(domain, &previous));
        let (by_domain, by_canister) = self.domains.unissued_registrations(&registrant);

        (previous.is_some() || by_domain < MAX_UNISSUED_PER_DOMAIN)
            && (registrant.canister.is_none()
                || previous.is_some_and(|previous| previous.canister == registrant.canister)
                || by_canister < MAX_UNISSUED_PER_CANISTER)
    }

    pub fn submit_task_result_with_metrics(
        &mut self,
        task_result: TaskResult,
        now: UtcTimestamp,
    ) -> SubmitTaskResult {
        let task_kind: &'static str = task_result.task_kind.into();
        let result = self.submit_task_result(task_result.clone(), now);

        // Update metrics based on result
        let (status, error, task_kind) = match &result {
            Ok(()) => (SUCCESS_STATUS, "", task_kind),
            Err(err) => (FAILURE_STATUS, err.into(), task_kind),
        };

        METRICS.with(|cell| {
            let metrics = cell.borrow();

            metrics
                .canister_api_calls
                .with_label_values(&[SUBMIT_TASK_RESULT_FUNC, status, task_kind, error])
                .inc();

            if result.is_ok()
                && let TaskOutcome::Failure(error) = task_result.outcome
            {
                metrics
                    .task_failures
                    .with_label_values(&[task_kind, error.into()])
                    .inc();
            }
        });

        result
    }

    pub fn submit_task_result(
        &mut self,
        task_result: TaskResult,
        now: UtcTimestamp,
    ) -> SubmitTaskResult {
        let result = self.submit_task_result_inner(task_result, now);
        self.flush_listing(now);
        result
    }

    fn submit_task_result_inner(
        &mut self,
        task_result: TaskResult,
        now: UtcTimestamp,
    ) -> SubmitTaskResult {
        let domain = task_result.domain.clone();
        let task_id = task_result.task_id;

        let mut entry = self
            .domains
            .get(&domain)
            .ok_or_else(|| SubmitTaskError::DomainNotFound(domain.clone()))?;

        // Validate the result is for the current attempt (see `last_task_id`) of the current task
        let current_task_id = match entry.last_task_id {
            0 => entry.taken_at,
            id => entry.taken_at.and(Some(id)),
        };
        if current_task_id != Some(task_id) || entry.task != Some(task_result.task_kind) {
            return Err(SubmitTaskError::NonExistingTaskSubmitted(task_id));
        }

        // Certificates are bounded, and so are pages of certificates (see
        // `MAX_PAGE_BYTES`)
        if let TaskOutcome::Success(TaskOutput::Issue(output)) = &task_result.outcome
            && output.enc_cert.len() + output.enc_priv_key.len() > MAX_CERTIFICATE_BYTES
        {
            return Err(SubmitTaskError::InternalError(format!(
                "Certificate and key larger than {MAX_CERTIFICATE_BYTES} bytes"
            )));
        }

        // What the attempt took from the orders that the CA allows (see `OrderBudget`): it
        // created no order (as the worker tells, or as validation, which comes first, failed),
        // or it did (if unknown, as older workers don't tell, it may have), whatever rate limit
        // the CA answered with: one of the whole account may come after the order was created
        let need = order_need(&entry);
        let registrant = (need == OrderNeed::New).then(|| Registrant::of_task(&domain, &entry));
        let account_rate_limit = match (&task_result.outcome, &task_result.rate_limit) {
            (TaskOutcome::Failure(TaskFailReason::RateLimited), Some(limit))
                if limit.account_wide && need != OrderNeed::None =>
            {
                Some(limit.retry_at)
            }
            _ => None,
        };
        let order_spent = task_result.order_created != Some(false)
            && !matches!(
                task_result.outcome,
                TaskOutcome::Failure(TaskFailReason::ValidationFailed(_))
            );
        // An order that the CA failed: a worker tells that it created one only if the CA answered
        // it, not if a step on its side failed (see `TaskResult::order_created`)
        let order_failed = task_result.order_created == Some(true)
            && matches!(task_result.outcome, TaskOutcome::Failure(_));
        if !order_spent {
            for (task, at) in self.order_budget.give_back(need, registrant.as_ref(), now) {
                self.release_held_back(task, at);
            }
        }
        if let Some(registrant) = &registrant {
            match (&task_result.outcome, order_spent, order_failed) {
                (TaskOutcome::Success(_), true, _) => {
                    self.order_budget.record_success(registrant, now)
                }
                (TaskOutcome::Failure(_), _, true) => {
                    self.order_budget.record_failure(registrant, now)
                }
                _ => {}
            }
        }

        // Handle task result based on the outcome
        match task_result.outcome {
            TaskOutcome::Success(output) => {
                // Unset fields in case of task success
                entry.task = None;
                entry.taken_at = None;
                entry.last_failure_reason = None;
                entry.failures_count = 0;
                entry.last_fail_time = None;
                entry.rate_limit_failures_count = 0;
                entry.order_failures_count = 0;
                entry.deferred_until = None;
                entry.task_created_at = None;

                // `last_change` is only advanced when what `list_certificates_page` returns
                // changes (see `flush_listing`), as each advance makes every consumer
                // re-download the whole registry
                match output {
                    TaskOutput::Issue(output) => {
                        // A renewal revalidates the mapping, and may change it too
                        if entry.not_after.is_some()
                            && entry.canister_id != Some(output.canister_id)
                        {
                            entry.canister_changed_at = Some(now);
                        }
                        entry.canister_id = Some(output.canister_id);
                        entry.not_before = Some(output.not_before);
                        entry.not_after = Some(output.not_after);
                        self.put_certificate(
                            domain.clone(),
                            CertificateEntry {
                                enc_cert: output.enc_cert,
                                enc_priv_key: output.enc_priv_key,
                            },
                        );
                    }
                    TaskOutput::Delete => {
                        self.remove_domain(&domain);
                        self.remove_certificate(&domain);
                        return Ok(());
                    }
                    TaskOutput::Update(canister_id) => {
                        if entry.canister_id != Some(canister_id) {
                            entry.canister_id = Some(canister_id);
                            entry.canister_changed_at = Some(now);
                        }
                    }
                }
            }

            // A failed `Delete` gives way to the renewal it replaced, restored with its own
            // retry state (so neither its back-off nor its priority or schedule is affected)
            TaskOutcome::Failure(_) if let Some(renewal) = entry.replaced_renewal.take() => {
                entry.task = Some(TaskKind::Renew);
                entry.taken_at = None;
                entry.task_created_at = renewal.task_created_at.or(Some(now));
                entry.last_fail_time = renewal.last_fail_time;
                entry.last_failure_reason = renewal.last_failure_reason;
                entry.failures_count = renewal.failures_count;
                entry.rate_limit_failures_count = renewal.rate_limit_failures_count;
                entry.order_failures_count = renewal.order_failures_count;
                entry.deferred_until = renewal.deferred_until;
            }

            // The CA rate-limited the whole account, which the task isn't to blame for: no task
            // that would create such an order is dispatched until the CA allows it (see
            // `OrderBudget::pause`), and the task waits for its turn as if it wasn't dispatched.
            // A registration whose names the CA rate-limited when it was last tried waits for
            // the end of the pause as for a retry time of its names, which keeps it until then
            // (see `registration_expires_at`): its dispatch ended the window it was kept for.
            // The answer becomes the task's last failure, unless the CA rate-limited its names
            // before: then it keeps its last failure, which is that rate limit if it's still
            // current, so that one followed by another failure isn't taken for a current one
            // (see `rate_limited_names`), now or after further rate limits of the account.
            TaskOutcome::Failure(failure) if let Some(retry_at) = account_rate_limit => {
                let until = self.order_budget.pause(need, retry_at, now);
                entry.taken_at = None;
                if entry.not_after.is_none() && rate_limited_names(&entry) {
                    entry.deferred_until = Some(until);
                }
                if entry.rate_limit_failures_count == 0 {
                    entry.last_failure_reason = Some(failure);
                }
            }

            TaskOutcome::Failure(failure) => {
                // Note: rate-limited failures are counted separately (see `retries_exhausted`)
                if failure == TaskFailReason::RateLimited {
                    entry.rate_limit_failures_count += 1;
                } else {
                    entry.failures_count += 1;
                }

                // Orders that the CA refused are retried more slowly, and fewer times (see
                // `ORDER_RETRY_DELAY` and `MAX_ORDER_FAILURES`)
                if order_failed && need != OrderNeed::None {
                    entry.order_failures_count = entry.order_failures_count.saturating_add(1);
                }

                // Names that the CA rate-limited are not ordered again before it allows it
                entry.deferred_until = task_result
                    .rate_limit
                    .as_ref()
                    .filter(|_| failure == TaskFailReason::RateLimited && need != OrderNeed::None)
                    .and_then(|limit| limit.retry_at)
                    .filter(|at| *at > now)
                    .map(|at| at.min(now.saturating_add(MAX_RATE_LIMIT_DEFERRAL.as_secs())));

                entry.last_failure_reason = Some(failure);
                entry.taken_at = None;
                entry.last_fail_time = Some(now);
                // To keep scheduling fair, update the task creation time on failure
                entry.task_created_at = Some(now);

                // Delete the task if the retry limit is reached
                if retries_exhausted(&entry) {
                    entry.task = None;
                }
            }
        }

        // Update the domain entry
        entry.bound_failure_reasons();
        self.put_domain(domain, entry);

        Ok(())
    }

    /// Advances `last_change`, keeping it strictly increasing so that consumers notice every
    /// change, including several within the same second
    fn record_change(&mut self, now: UtcTimestamp) {
        let last_change = now.max(self.last_change.get().saturating_add(1));
        self.set_last_change(last_change);
    }

    /// Sets `last_change`, which clients may see from now on: it's kept in
    /// `published_last_change` too
    fn set_last_change(&mut self, last_change: UtcTimestamp) {
        self.last_change.set(last_change);
        if last_change > *self.published_last_change.get() {
            self.published_last_change.set(last_change);
        }
    }

    /// Starts `last_change` on a fresh install at the install time, rather than at 0: clients
    /// that cached the state of an earlier install would take a lower value for an old reply.
    pub fn init_last_change(&mut self, now: UtcTimestamp) {
        if *self.last_change.get() == 0 {
            self.set_last_change(now);
        }
    }

    // The registry is only changed through these, which record the registrations that the
    // change may have added to, changed in or removed from the listing (see `listed_leaf`).

    /// Inserts or replaces a registry entry
    pub(crate) fn put_domain(&mut self, domain: String, entry: DomainEntry) {
        // What `listed_leaf` takes from an entry
        let listed_fields = |e: &DomainEntry| (e.canister_id, e.not_after.is_some());

        let fields = listed_fields(&entry);
        let previous = self.domains.insert(domain.clone(), entry);
        if previous.as_ref().map(listed_fields) != Some(fields) {
            self.mark_dirty(&domain, |state| {
                leaf_of(
                    &domain,
                    previous.as_ref(),
                    state.certificates.get(&domain).as_ref(),
                )
            });
        }
    }

    fn remove_domain(&mut self, domain: &String) {
        if let Some(previous) = self.domains.remove(domain) {
            self.mark_dirty(domain, |state| {
                leaf_of(
                    domain,
                    Some(&previous),
                    state.certificates.get(domain).as_ref(),
                )
            });
        }
    }

    pub(crate) fn put_certificate(&mut self, domain: String, certificate: CertificateEntry) {
        let previous = self.certificates.insert(domain.clone(), certificate);
        self.mark_dirty(&domain, |state| {
            leaf_of(
                &domain,
                state.domains.get(&domain).as_ref(),
                previous.as_ref(),
            )
        });
    }

    /// Returns whether there was a certificate
    fn remove_certificate(&mut self, domain: &String) -> bool {
        let Some(previous) = self.certificates.remove(domain) else {
            return false;
        };

        self.mark_dirty(domain, |state| {
            leaf_of(domain, state.domains.get(domain).as_ref(), Some(&previous))
        });
        true
    }

    /// Records that the registration of `domain` changed in the current call (see
    /// `flush_listing`), along with its leaf hash before the change (`leaf_before`, from the
    /// registry before the change and the state otherwise) if the stored listing doesn't tell
    /// it (see `listing_stored`). Only the first change of a call counts.
    fn mark_dirty(&mut self, domain: &String, leaf_before: impl FnOnce(&Self) -> Option<[u8; 32]>) {
        if !self.dirty.contains_key(domain) {
            let before = (!self.listing_stored(domain)).then(|| leaf_before(self));
            self.dirty.insert(domain.clone(), before);
        }
    }

    /// Whether the stored listing tells how `domain` is listed: always, except while a migration
    /// computes it, for the domains that it didn't process yet
    fn listing_stored(&self, domain: &str) -> bool {
        match &self.listing_build {
            Some(build) if build.mode == ListingBuildMode::Migrate => {
                build.passed(ListingBuildPhase::Listing, domain)
            }
            _ => true,
        }
    }

    /// Leaf hash of the registration of `domain`, if `list_certificates_page` lists it
    fn listed_leaf(&self, domain: &String) -> Option<[u8; 32]> {
        leaf_of(
            domain,
            self.domains.get(domain).as_ref(),
            self.certificates.get(domain).as_ref(),
        )
    }

    /// Whether the certified tree, and the log of changes for its listed registrations, cover
    /// `domain` yet: always, once they're built
    fn certified_covers(&self, domain: &str) -> bool {
        self.listing_build
            .as_ref()
            .is_none_or(|build| build.passed(ListingBuildPhase::Listing, domain))
    }

    /// Whether the log of changes covers the tombstone of `domain` yet: always, once it's built
    fn log_covers_tombstone(&self, domain: &str) -> bool {
        self.listing_build
            .as_ref()
            .is_none_or(|build| build.passed(ListingBuildPhase::Tombstones, domain))
    }

    /// Adds an entry to the log of changes
    fn log_change(&mut self, version: UtcTimestamp, domain: &str, value: [u8; 32]) {
        self.certified.insert_change(version, domain, value);
        self.change_index.insert((version, domain.to_string()));
    }

    /// Removes an entry from the log of changes
    fn unlog_change(&mut self, version: UtcTimestamp, domain: &str) {
        self.certified.remove_change(version, domain);
        self.change_index.remove(&(version, domain.to_string()));
    }

    /// Records the removal of `domain` from the listing at `version`, at the time `removed_at`,
    /// in the log of changes
    pub(crate) fn add_tombstone(
        &mut self,
        domain: &str,
        version: UtcTimestamp,
        removed_at: UtcTimestamp,
    ) {
        let tombstone = Tombstone {
            version,
            removed_at,
        };
        self.tombstones.insert(domain.to_string(), tombstone);
        if self.log_covers_tombstone(domain) {
            self.log_change(version, domain, tombstone_hash(domain));
            self.tombstone_index
                .insert((removed_at, version, domain.to_string()));
        }
    }

    /// Removes the tombstone of `domain`, if it has one
    fn remove_tombstone(&mut self, domain: &str) {
        if let Some(tombstone) = self.tombstones.remove(&domain.to_string())
            && self.log_covers_tombstone(domain)
        {
            self.unlog_change(tombstone.version, domain);
            self.tombstone_index.remove(&(
                tombstone.removed_at,
                tombstone.version,
                domain.to_string(),
            ));
        }
    }

    /// Brings the listing, the certified tree and the log of changes up to date with the
    /// registrations changed since the last call (see `put_domain` & co), and if any of them
    /// changed, advances `last_change` once and records it as their version. Runs at the end
    /// of every method that changes the registry, so that every change of the listing advances
    /// `last_change`. Besides, only an upgrade that has to compute the listing anew advances it
    /// (see `start_listing_build`), and only `init_last_change` sets it on an install.
    ///
    /// The log keeps a single entry per registration: its previous one is replaced by one at
    /// the new version, with its leaf hash, or a tombstone if it left the listing.
    pub fn flush_listing(&mut self, now: UtcTimestamp) {
        let changed: Vec<(String, Option<[u8; 32]>, bool)> = std::mem::take(&mut self.dirty)
            .into_iter()
            .filter_map(|(domain, before)| {
                let leaf = self.listed_leaf(&domain);
                let stored = self.listing.get(&domain).map(|e| e.leaf);
                // As it was listed before: as stored, unless a migration didn't reach it yet
                // (then it isn't stored, but `list_certificates_page` may have listed it)
                let before = before.unwrap_or(stored);
                (leaf != stored || leaf != before).then_some((domain, leaf, leaf != before))
            })
            .collect();

        if changed.is_empty() {
            return;
        }

        if changed
            .iter()
            .any(|(_, _, listing_changed)| *listing_changed)
        {
            self.record_change(now);
        }
        let version = *self.last_change.get();

        for (domain, leaf, listing_changed) in changed {
            // Not yet covered entries are added by the build, from the stored listing
            let covered = self.certified_covers(&domain);

            // Its previous entry in the log of changes
            let stored = self.listing.get(&domain);
            if let Some(entry) = stored
                && covered
            {
                self.unlog_change(entry.version, &domain);
            }
            self.remove_tombstone(&domain);

            match leaf {
                Some(leaf) => {
                    if covered {
                        self.certified.upsert(&domain, leaf);
                        self.log_change(version, &domain, leaf);
                    }
                    self.listing.insert(domain, ListingEntry { leaf, version });
                }
                None => {
                    if covered {
                        self.certified.remove(&domain);
                    }
                    self.listing.remove(&domain);

                    // Clients may have listed it: it was in the stored listing, or (if a
                    // migration didn't reach it yet) in what `list_certificates_page` returned
                    if stored.is_some() || listing_changed {
                        self.add_tombstone(&domain, version, now);
                    }
                }
            }
        }
    }

    /// The oldest tombstone (its removal time, version and domain), if it's due to be dropped:
    /// it was removed `TOMBSTONE_RETENTION` ago, or there are more than `MAX_TOMBSTONES`
    fn tombstone_due(&self, cutoff: UtcTimestamp) -> Option<(UtcTimestamp, UtcTimestamp, String)> {
        let oldest = self.tombstone_index.first()?;
        (oldest.0 <= cutoff || self.tombstones.len() > MAX_TOMBSTONES).then(|| oldest.clone())
    }

    /// Drops the tombstones that are due (see `tombstone_due`), at most `MAX_PRUNED_TOMBSTONES`
    /// of them, raising the log floor past them. Returns whether more are due, for the caller
    /// to continue in a new message. Not while the listing is built, as the index of the
    /// tombstones is incomplete then: the drops run once the build ends.
    pub fn prune_tombstones(&mut self, now: UtcTimestamp) -> bool {
        if self.listing_build.is_some() {
            return false;
        }

        let cutoff = now.saturating_sub(TOMBSTONE_RETENTION.as_secs());
        let mut floor = 0;
        for _ in 0..MAX_PRUNED_TOMBSTONES {
            let Some(oldest) = self.tombstone_due(cutoff) else {
                break;
            };
            let (_, version, domain) = &oldest;

            self.tombstones.remove(domain);
            self.unlog_change(*version, domain);
            floor = floor.max(*version);
            self.tombstone_index.remove(&oldest);
        }

        // Once per call, as versions may increase with every tombstone
        self.raise_log_floor(floor);
        self.tombstone_due(cutoff).is_some()
    }

    /// Raises the log floor to `version` (see `log_floor`), if it is lower
    fn raise_log_floor(&mut self, version: UtcTimestamp) {
        if version > *self.log_floor.get() {
            self.log_floor.set(version);
            self.certified.raise_log_floor(version);
        }
    }

    /// The registry now, for `pre_upgrade` at `canister_version`
    fn listing_watermark_at(&self, canister_version: u64) -> ListingWatermark {
        ListingWatermark {
            canister_version,
            last_change: *self.last_change.get(),
            domains: self.domains.len(),
            certificates: self.certificates.len(),
        }
    }

    /// Records the registry that the stored listing reflects, and that this version kept the
    /// tombstones, for `start_listing_build` after the upgrade. Called in `pre_upgrade`, at
    /// `canister_version`.
    pub fn save_listing_watermark(&mut self, canister_version: u64) {
        let watermark = self.listing_watermark_at(canister_version);
        self.listing_watermark.set(Some(watermark));
        self.changes_watermark.set(Some(canister_version));
    }

    /// Starts building the certified tree from scratch, as on an install or an upgrade (in
    /// `init` or `post_upgrade`, at `canister_version`).
    ///
    /// The stored listing is trusted (and the tree rebuilt from it) only if the `pre_upgrade`
    /// right before recorded the registry as it is (see `save_listing_watermark`): no other
    /// version ran in between. A version that doesn't maintain the listing (any before
    /// certified queries, after a downgrade) leaves it out of date: registrations it added
    /// would be missing, those it changed wouldn't match their certified hash, and those it
    /// removed would stay listed. Then (or after an upgrade that skipped `pre_upgrade`) the
    /// listing is computed anew from the registry.
    pub fn start_listing_build(&mut self, canister_version: u64) {
        let trusted = canister_version.checked_sub(1).is_some_and(|version| {
            *self.listing_watermark.get() == Some(self.listing_watermark_at(version))
        });

        if !trusted {
            self.discard_listing();
        }

        // An untrusted listing gets a `last_change` of its own, past any that clients may have
        // seen. Versions before certified queries changed registrations without always
        // advancing it (e.g. a retarget), so at the same one as a state before, a replica could
        // replay pages of that state (while they're fresh), which clients would take for the
        // same one as the new state. They also set it to the current time, so they may have
        // set it back below what this one published (see `record_change`), and clients would
        // take the state for an older one than they have, and ignore it. The watermark covers
        // the latter, and `published_last_change` covers both even without it (e.g.
        // `pre_upgrade` was skipped).
        if !trusted {
            let published = self
                .listing_watermark
                .get()
                .map_or(0, |w| w.last_change)
                .max(*self.published_last_change.get());
            self.set_last_change((*self.last_change.get()).max(published) + 1);
        }

        // A migration that an upgrade interrupted starts over, and keeps what it stored,
        // which `flush_listing` kept up to date since
        let mode = if *self.listing_version.get() < LISTING_VERSION {
            ListingBuildMode::Migrate
        } else {
            ListingBuildMode::Rebuild
        };

        // The tombstones are trusted like the listing, and only if the version that ran last
        // kept them (versions before the log of changes keep the listing, but not them). Else
        // removals from the listing may be missing from the log, which is then complete only
        // from now on: clients that read the registrations before download them all again.
        let tombstones_trusted = trusted
            && mode == ListingBuildMode::Rebuild
            && canister_version
                .checked_sub(1)
                .is_some_and(|version| *self.changes_watermark.get() == Some(version));
        if !tombstones_trusted {
            self.tombstones.clear_new();
            self.log_floor.set(*self.last_change.get());
        }

        self.certified = CertifiedListing::with_log_floor(*self.log_floor.get());
        self.change_index.clear();
        self.tombstone_index.clear();
        self.listing_build = Some(ListingBuild::start(mode));
    }

    /// Empties the stored listing, so that the build computes it anew from the registry. A
    /// migration only visits the registered domains, so it would keep any other one listed.
    fn discard_listing(&mut self) {
        self.listing.clear_new();
        self.listing_version.set(0);
    }

    /// Continues building the certified tree and the log of changes (see `ListingBuild`) until
    /// `max_entries` more entries are processed or `max_instructions` more instructions are
    /// used. Returns whether the build is complete. The registry may change between steps (see
    /// `flush_listing`).
    pub fn build_listing_step(&mut self, max_instructions: u64, max_entries: usize) -> bool {
        const BATCH: usize = 256;

        let Some(ListingBuild {
            mode,
            mut phase,
            mut cursor,
        }) = self.listing_build.clone()
        else {
            return true;
        };

        let instructions_limit = instructions_used().saturating_add(max_instructions);
        let version = *self.last_change.get();
        let mut processed = 0;

        loop {
            // A batch of keys from the cursor on, and the one after it
            let mut keys = match (phase, mode) {
                (ListingBuildPhase::Listing, ListingBuildMode::Migrate) => {
                    keys_from(&self.domains, cursor.as_ref(), BATCH + 1)
                }
                (ListingBuildPhase::Listing, ListingBuildMode::Rebuild) => {
                    keys_from(&self.listing, cursor.as_ref(), BATCH + 1)
                }
                (ListingBuildPhase::Tombstones, _) => {
                    keys_from(&self.tombstones, cursor.as_ref(), BATCH + 1)
                }
            };
            let next = (keys.len() > BATCH).then(|| keys.pop()).flatten();

            for key in keys {
                if processed >= max_entries || instructions_used() >= instructions_limit {
                    self.listing_build = Some(ListingBuild {
                        mode,
                        phase,
                        cursor: Some(key),
                    });
                    return false;
                }

                match (phase, mode) {
                    (ListingBuildPhase::Listing, ListingBuildMode::Migrate) => {
                        match self.listed_leaf(&key) {
                            Some(leaf) => {
                                self.certified.upsert(&key, leaf);
                                // An entry stored by `flush_listing` (or by a migration that an
                                // upgrade interrupted) is up to date, and keeps its version
                                let entry = match self.listing.get(&key) {
                                    Some(entry) if entry.leaf == leaf => entry,
                                    _ => {
                                        let entry = ListingEntry { leaf, version };
                                        self.listing.insert(key.clone(), entry);
                                        entry
                                    }
                                };
                                self.log_change(entry.version, &key, leaf);
                            }
                            None => {
                                self.listing.remove(&key);
                            }
                        }
                    }
                    (ListingBuildPhase::Listing, ListingBuildMode::Rebuild) => {
                        if let Some(entry) = self.listing.get(&key) {
                            self.certified.upsert(&key, entry.leaf);
                            self.log_change(entry.version, &key, entry.leaf);
                        }
                    }
                    (ListingBuildPhase::Tombstones, _) => {
                        if let Some(tombstone) = self.tombstones.get(&key) {
                            self.log_change(tombstone.version, &key, tombstone_hash(&key));
                            self.tombstone_index.insert((
                                tombstone.removed_at,
                                tombstone.version,
                                key,
                            ));
                        }
                    }
                }

                processed += 1;
            }

            match (next, phase) {
                (Some(next), _) => cursor = Some(next),
                (None, ListingBuildPhase::Listing) => {
                    phase = ListingBuildPhase::Tombstones;
                    cursor = None;
                }
                (None, ListingBuildPhase::Tombstones) => break,
            }
        }

        if mode == ListingBuildMode::Migrate {
            self.listing_version.set(LISTING_VERSION);
        }
        self.listing_build = None;

        true
    }

    /// The canister's certified data: the root of the certified state once the certified tree
    /// is built. Until then, `BUILDING_CERTIFIED_DATA`, which no witness can match: certified
    /// data outlives upgrades, so that of before (e.g. of the version before an upgrade) may
    /// certify registrations that changed since.
    #[cfg_attr(not(any(test, target_family = "wasm")), allow(dead_code))]
    pub fn certified_data(&self) -> [u8; 32] {
        if self.listing_build.is_some() {
            return BUILDING_CERTIFIED_DATA;
        }

        self.certified.certified_data(*self.last_change.get())
    }

    /// Sets the canister's certified data (see `certified_data`). Called at the end of every
    /// call that may change the state.
    pub fn certify(&self) {
        #[cfg(target_family = "wasm")]
        ic_cdk::api::certified_data_set(self.certified_data());
    }

    pub fn certified_listing_state(&self, certificate: Vec<u8>) -> GetCertifiedListingStateResult {
        // With the certificate, which shows it (see `certified_data`)
        if self.listing_build.is_some() {
            return Err(CertifiedListingError::NotReady(certificate));
        }

        let last_change = *self.last_change.get();
        Ok(CertifiedListingState {
            last_change,
            certificate,
            witness: encode_tree(&self.certified.state_witness(last_change)),
        })
    }

    /// Like `list_certificates_page`, with the witness that certifies the page. It reads the
    /// listed registrations only, so a page is never cut short by registrations without a
    /// certificate. It's cut short by the size of the registrations: it holds no more than
    /// `MAX_PAGE_BYTES` of them (see `certified_record_size`), but always at least
    /// one registration, so that listing always progresses.
    pub fn list_certificates_page_certified(
        &self,
        input: ListCertificatesPageInput,
        certificate: Vec<u8>,
    ) -> ListCertificatesPageCertifiedResult {
        if self.listing_build.is_some() {
            return Err(CertifiedListingError::NotReady(certificate));
        }

        let limit = input
            .limit
            .filter(|&lim| lim > 0)
            .unwrap_or(DEFAULT_PAGE_LIMIT)
            .min(MAX_PAGE_LIMIT) as usize;

        let range = match &input.start_key {
            Some(start_key) => self.listing.range(start_key..),
            None => self.listing.range(..),
        };

        let mut items = Vec::new();
        let mut size = 0;
        let mut next_key = None;

        for entry in range {
            let domain = entry.key();
            if items.len() >= limit {
                next_key = Some(domain.clone());
                break;
            }

            let (Some(canister_id), Some(cert)) = (
                self.domains.get(domain).and_then(|e| e.canister_id),
                self.certificates.get(domain),
            ) else {
                return Err(CertifiedListingError::InternalError(format!(
                    "listed domain {domain} is not registered"
                )));
            };

            // A registration that would take the page over the size limit starts the next one
            let record_size =
                certified_record_size(domain.len(), cert.enc_cert.len(), cert.enc_priv_key.len());
            if !items.is_empty() && size + record_size > MAX_PAGE_BYTES {
                next_key = Some(domain.clone());
                break;
            }

            size += record_size;
            items.push(RegisteredDomain {
                domain: domain.clone(),
                canister_id,
                enc_cert: cert.enc_cert,
                enc_priv_key: cert.enc_priv_key,
            });
        }

        let last_change = *self.last_change.get();
        let witness = self.certified.page_witness(
            input.start_key.as_deref(),
            items.last().map(|r| r.domain.as_str()),
            next_key.as_deref(),
            last_change,
        );

        Ok(CertifiedCertificatesPage {
            items,
            next_key,
            last_change,
            certificate,
            witness: encode_tree(&witness),
        })
    }

    /// A page of the log of changes from `input.start` (see `ListChangesInput`), with the
    /// witness that certifies it. Like a page of `list_certificates_page_certified`, it holds at
    /// most `input.limit` changes, and no more than `MAX_PAGE_BYTES` of them, but always at
    /// least one.
    pub fn list_changes_certified(
        &self,
        input: ListChangesInput,
        certificate: Vec<u8>,
    ) -> ListChangesCertifiedResult {
        if self.listing_build.is_some() {
            return Err(CertifiedListingError::NotReady(certificate));
        }

        let limit = input
            .limit
            .filter(|&lim| lim > 0)
            .unwrap_or(DEFAULT_PAGE_LIMIT)
            .min(MAX_PAGE_LIMIT) as usize;

        let start = (input.start.version, input.start.domain.clone());
        let mut items = Vec::new();
        let mut size = 0;
        let mut next_key = None;

        for (version, domain) in self.change_index.range(start..) {
            if items.len() >= limit {
                next_key = Some(ChangeKey {
                    version: *version,
                    domain: domain.clone(),
                });
                break;
            }

            let registration = self.logged_registration(*version, domain)?;
            let record_size = match &registration {
                Some(r) => {
                    certified_record_size(domain.len(), r.enc_cert.len(), r.enc_priv_key.len())
                }
                None => certified_record_size(domain.len(), 0, 0),
            } + CHANGE_VERSION_OVERHEAD;

            // A change that would take the page over the size limit starts the next one
            if !items.is_empty() && size + record_size > MAX_PAGE_BYTES {
                next_key = Some(ChangeKey {
                    version: *version,
                    domain: domain.clone(),
                });
                break;
            }

            size += record_size;
            items.push(RegistrationChange {
                version: *version,
                domain: domain.clone(),
                registration,
            });
        }

        let last_change = *self.last_change.get();
        let start = change_label(input.start.version, &input.start.domain);
        let last_item = items.last().map(|c| change_label(c.version, &c.domain));
        let next = next_key
            .as_ref()
            .map(|k: &ChangeKey| change_label(k.version, &k.domain));
        let witness = self.certified.changes_witness(
            &start,
            last_item.as_deref(),
            next.as_deref(),
            last_change,
        );

        Ok(CertifiedChangesPage {
            items,
            next_key,
            last_change,
            certificate,
            witness: encode_tree(&witness),
        })
    }

    /// The registration that the entry of `domain` at `version` in the log of changes lists,
    /// `None` for a tombstone
    fn logged_registration(
        &self,
        version: UtcTimestamp,
        domain: &String,
    ) -> Result<Option<ListedRegistration>, CertifiedListingError> {
        if self
            .tombstones
            .get(domain)
            .is_some_and(|t| t.version == version)
        {
            return Ok(None);
        }

        let listed = self
            .listing
            .get(domain)
            .is_some_and(|e| e.version == version);
        let (Some(canister_id), Some(cert)) = (
            self.domains.get(domain).and_then(|e| e.canister_id),
            self.certificates.get(domain),
        ) else {
            return Err(CertifiedListingError::InternalError(format!(
                "logged domain {domain} is not registered"
            )));
        };
        if !listed {
            return Err(CertifiedListingError::InternalError(format!(
                "logged change of {domain} at {version} is not its last one"
            )));
        }

        Ok(Some(ListedRegistration {
            canister_id,
            enc_cert: cert.enc_cert,
            enc_priv_key: cert.enc_priv_key,
        }))
    }

    pub fn get_last_change_time(&self) -> GetLastChangeTimeResult {
        Ok(*self.last_change.get())
    }

    /// A page of the registrations with an issued certificate, from `input.start_key`: at most
    /// `input.limit` of them (see `DEFAULT_PAGE_LIMIT` and `MAX_PAGE_LIMIT`), and at most
    /// `MAX_PAGE_BYTES` of them (see `certified_record_size`), but at least one, so that
    /// the page fits in a query reply. Like `list_certificates_page_certified`, it leaves out
    /// registrations that `leaf_of` doesn't list.
    pub fn list_certificates_page(
        &self,
        input: ListCertificatesPageInput,
    ) -> ListCertificatesPageResult {
        self.list_certificates_page_within(input, false)
    }

    /// Like `list_certificates_page`, for an update call: the page fits in its reply, as it
    /// also leaves out registrations too large for it (see `MAX_UPDATE_PAGE_RECORD_BYTES`)
    pub fn list_certificates_page_for_update(
        &self,
        input: ListCertificatesPageInput,
    ) -> ListCertificatesPageResult {
        self.list_certificates_page_within(input, true)
    }

    fn list_certificates_page_within(
        &self,
        input: ListCertificatesPageInput,
        update: bool,
    ) -> ListCertificatesPageResult {
        let limit = input
            .limit
            .filter(|&lim| lim > 0)
            .unwrap_or(DEFAULT_PAGE_LIMIT)
            .min(MAX_PAGE_LIMIT) as usize;

        let mut registered_domains = Vec::with_capacity(limit);
        let mut next_key = None;

        let domains_iter = match &input.start_key {
            Some(start_key) => self
                .domains
                .range((RangeBound::Included(start_key), RangeBound::Unbounded)),
            None => self.domains.range(..),
        };

        let mut count = 0;
        let mut size = 0;

        for (scanned, entry) in (0..).zip(domains_iter) {
            let domain = entry.key();

            // Bound the entries read per call (see `query_scan_exhausted`), however many of
            // them have no certificate: the page then ends early, with fewer than `limit`
            // (possibly no) items, and the next one resumes from this entry. At least one
            // entry is read, so that listing always progresses.
            //
            // The next key is a name of at most `MAX_DOMAIN_LEN` bytes, as the page's reply
            // must fit (see `PLAIN_PAGE_OVERHEAD`): a longer one, registered before that was
            // enforced (with an ingress message of up to 2 MiB), is read past rather than
            // returned, as it's never listed (see `leaf_of`). Only the authorized principal
            // could have registered it, and as it can't get a certificate, `cleanup_stale_domains`
            // removes it once `UNREGISTERED_DOMAIN_EXPIRATION_TIME` passed.
            if scanned > 0 && query_scan_exhausted(scanned) && domain.len() <= MAX_DOMAIN_LEN {
                next_key = Some(domain.clone());
                break;
            }

            let domain_entry = entry.value();

            // Only include domains with an issued certificate and existing canister_id.
            // `not_after` is only ever set alongside the certificate, so it's a reliable,
            // cheap proxy for "certificate issued" that avoids a `certificates` map lookup
            // for every entry scanned (as opposed to only the ones actually returned below).
            // Names over `MAX_DOMAIN_LEN` aren't listed (see `leaf_of`).
            if domain_entry.not_after.is_some()
                && domain.len() <= MAX_DOMAIN_LEN
                && let Some(canister_id) = &domain_entry.canister_id
            {
                if count >= limit {
                    next_key = Some(domain.clone());
                    break;
                }

                let Some(cert_entry) = self.certificates.get(domain) else {
                    continue;
                };
                if !fits_in_a_reply(domain, &cert_entry) {
                    continue;
                }
                if update && !fits_in_an_update_reply(domain, &cert_entry) {
                    #[cfg(target_family = "wasm")]
                    ic_cdk::println!(
                        "leaving {domain} out of a page of an update call: its certificate and \
                         key are too large for the reply"
                    );
                    continue;
                }

                // A registration that would take the page over the size limit starts the next one
                let record_size = certified_record_size(
                    domain.len(),
                    cert_entry.enc_cert.len(),
                    cert_entry.enc_priv_key.len(),
                );
                if count > 0 && size + record_size > MAX_PAGE_BYTES {
                    next_key = Some(domain.clone());
                    break;
                }
                size += record_size;

                registered_domains.push(RegisteredDomain {
                    domain: domain.clone(),
                    canister_id: *canister_id,
                    enc_cert: cert_entry.enc_cert,
                    enc_priv_key: cert_entry.enc_priv_key,
                });

                count += 1;
            }
        }

        let page = CertificatesPage::new(registered_domains, next_key);
        Ok(page)
    }

    pub fn list_domains_page(&self, input: ListDomainsPageInput) -> ListDomainsPageResult {
        let limit = input
            .limit
            .filter(|&lim| lim > 0)
            .unwrap_or(DEFAULT_PAGE_LIMIT)
            .min(MAX_PAGE_LIMIT) as usize;

        let range = match &input.start_key {
            Some(k) => self.domains.range(k..),
            None => self.domains.range(..),
        };

        // get the limit entries and one more to peek at the next key for pagination
        let mut entries = range.take(limit + 1);

        // collect the first limit items (without enc_cert/enc_priv_key)
        let items: Vec<ListedDomainEntry> = entries
            .by_ref()
            .take(limit)
            .map(|range_entry| {
                let domain = range_entry.key().clone();
                let e = range_entry.value();
                ListedDomainEntry {
                    domain,
                    task: e.task,
                    last_fail_time: e.last_fail_time,
                    last_failure_reason: e.bounded_failure_reason(),
                    failures_count: e.failures_count,
                    rate_limit_failures_count: e.rate_limit_failures_count,
                    canister_id: e.canister_id,
                    created_at: e.created_at,
                    taken_at: e.taken_at,
                    task_created_at: e.task_created_at,
                    not_before: e.not_before,
                    not_after: e.not_after,
                    wildcard: Some(e.wildcard),
                }
            })
            .collect();

        // if there is an extra item, it is the next_key
        let next_key = entries.next().map(|entry| entry.key().clone());

        Ok(DomainsPage::new(items, next_key))
    }
}

/// Whether a query that read `scanned` registry entries must stop reading more, to stay well
/// within the instruction limit of a query execution
fn query_scan_exhausted(scanned: u64) -> bool {
    scanned >= MAX_QUERY_SCANNED_ENTRIES || instructions_used() >= QUERY_SCAN_INSTRUCTION_BUDGET
}

/// Leaf hash of the registration of `domain` with `entry` and `certificate`, if
/// `list_certificates_page` lists it: if it has a certificate (`not_after` is only ever set along
/// with it) and a canister
fn leaf_of(
    domain: &str,
    entry: Option<&DomainEntry>,
    certificate: Option<&CertificateEntry>,
) -> Option<[u8; 32]> {
    // A name over `MAX_DOMAIN_LEN`, registered before it was enforced, is never listed: no CA
    // issues a certificate for one, and it would leave pages of certificates unbounded
    if domain.len() > MAX_DOMAIN_LEN {
        return None;
    }

    let entry = entry?;
    let canister_id = entry.canister_id?;
    entry.not_after?;
    let certificate = certificate?;
    if !fits_in_a_reply(domain, certificate) {
        #[cfg(target_family = "wasm")]
        ic_cdk::println!(
            "not listing {domain}: its certificate and key are too large for a query reply"
        );
        return None;
    }

    Some(leaf_hash(
        domain,
        &canister_id,
        &certificate.enc_cert,
        &certificate.enc_priv_key,
    ))
}

/// Whether the registration of `domain` with `certificate` fits in a query reply, alone in a
/// certified page (see `MAX_LISTED_RECORD_BYTES`)
fn fits_in_a_reply(domain: &str, certificate: &CertificateEntry) -> bool {
    certified_record_size(
        domain.len(),
        certificate.enc_cert.len(),
        certificate.enc_priv_key.len(),
    ) <= MAX_LISTED_RECORD_BYTES
}

/// Whether the registration of `domain` with `certificate` fits in the reply to an update call,
/// alone in a page of `list_certificates_page` (see `MAX_UPDATE_PAGE_RECORD_BYTES`)
fn fits_in_an_update_reply(domain: &str, certificate: &CertificateEntry) -> bool {
    certificate.enc_cert.len() + certificate.enc_priv_key.len() + domain.len()
        <= MAX_UPDATE_PAGE_RECORD_BYTES
}

/// Up to `n` keys of `map` from `from` (inclusive) on
fn keys_from<V: Storable>(
    map: &StableBTreeMap<String, V, VirtualMemory<DefaultMemoryImpl>>,
    from: Option<&String>,
    n: usize,
) -> Vec<String> {
    let range = match from {
        Some(from) => map.range(from..),
        None => map.range(..),
    };
    range.take(n).map(|entry| entry.key().clone()).collect()
}

#[cfg(target_family = "wasm")]
pub(crate) fn instructions_used() -> u64 {
    ic_cdk::api::instruction_counter()
}

/// Outside a canister (unit tests), only the number of entries read bounds a query scan
#[cfg(all(not(target_family = "wasm"), not(test)))]
pub(crate) fn instructions_used() -> u64 {
    0
}

/// Like the above, unless a test counts the instructions (see `tests::count_instructions`)
#[cfg(all(not(target_family = "wasm"), test))]
pub(crate) fn instructions_used() -> u64 {
    tests::counted_instructions()
}

/// Whether the entry never got a certificate and its registration expired (see
/// `registration_expires_at`; `not_after` is only ever set alongside the certificate)
fn registration_expired(entry: &DomainEntry, now: UtcTimestamp) -> bool {
    entry.not_after.is_none() && now >= registration_expires_at(entry)
}

/// When the registration of `entry`, if it never got a certificate, expires: once it is older
/// than UNREGISTERED_DOMAIN_EXPIRATION_TIME. If the CA rate-limited the names of its task until
/// later (see `deferred_until`), it's kept until `RATE_LIMITED_RETRY_WINDOW` after it's tried
/// again (that time, or the end of its back-off if later, see `retry_delay`), at most
/// `MAX_RATE_LIMIT_DEFERRAL` after it would expire otherwise.
fn registration_expires_at(entry: &DomainEntry) -> UtcTimestamp {
    registration_expires_at_with(entry, entry.deferred_until)
}

/// When the registration of `entry` expires (see `registration_expires_at`) if its task is
/// deferred until `deferred_until`
fn registration_expires_at_with(
    entry: &DomainEntry,
    deferred_until: Option<UtcTimestamp>,
) -> UtcTimestamp {
    let expires_at = entry
        .created_at
        .saturating_add(UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs());
    match deferred_until {
        Some(deferred_until) if rate_limited_names(entry) => {
            let latest = expires_at.saturating_add(MAX_RATE_LIMIT_DEFERRAL.as_secs());
            // As `schedule_of` tells when it's ready
            let retry_at = entry
                .last_fail_time
                .map_or(deferred_until, |last_fail_time| {
                    deferred_until.max(last_fail_time.saturating_add(retry_delay(entry)))
                });
            expires_at.max(
                retry_at
                    .min(latest)
                    .saturating_add(RATE_LIMITED_RETRY_WINDOW.as_secs()),
            )
        }
        _ => expires_at,
    }
}

/// When the registration of `entry`, if it never got a certificate, expires if the order budget of
/// its registrant holds its task back until `until` (see `OrderBudget::hold_back`)
fn registration_expires_if_held_back(
    entry: &DomainEntry,
    until: UtcTimestamp,
) -> Option<UtcTimestamp> {
    entry
        .not_after
        .is_none()
        .then(|| registration_expires_at_with(entry, Some(until)))
}

/// Whether the CA rate-limited the names of the task of `entry` when it was last tried, so that
/// its `deferred_until` (if set) is the retry time that the CA said. Also if the task's registrant
/// had no budget left when it was tried again then (see `held_back_by_budget`), or the CA
/// rate-limited the whole account then (which keeps its last failure, see `submit_task_result`).
fn rate_limited_names(entry: &DomainEntry) -> bool {
    entry.task.is_some()
        && entry.last_failure_reason == Some(TaskFailReason::RateLimited)
        && entry.rate_limit_failures_count > 0
}

/// The time that the order budget of its registrant holds the task of `entry` back until (see
/// `OrderBudget::hold_back`), if it does: its `deferred_until` if it orders a new certificate,
/// unless it waits for the retry time of a rate limit of its names
pub(crate) fn held_back_by_budget(entry: &DomainEntry) -> Option<UtcTimestamp> {
    entry
        .deferred_until
        .filter(|_| order_need(entry) == OrderNeed::New && !rate_limited_names(entry))
}

/// Whether an `Update` task (with the given `canister_id` and `validated_canister_id`, see
/// `InputTask`) would leave the canister of the registered domain `entry` as it is: it was
/// validated against the canister the domain points to already, or it sets (with the bypass
/// token) the canister of a bypass-registered domain to the one it has. For a bypass-registered
/// domain, a worker keeps the stored canister of a plain `Update` anyway. One from a client that
/// doesn't send the validated canister isn't known to keep it.
fn update_keeps_mapping(
    entry: &DomainEntry,
    canister_id: Option<Principal>,
    validated_canister_id: Option<Principal>,
) -> bool {
    match canister_id {
        Some(canister_id) => entry.bypass_validation && entry.canister_id == Some(canister_id),
        None => {
            (entry.bypass_validation && entry.canister_id.is_some())
                || validated_canister_id
                    .is_some_and(|validated| entry.canister_id == Some(validated))
        }
    }
}

/// Whether an `Update` task (with the given `canister_id` and `validated_canister_id`, see
/// `InputTask`) is the same as the pending `Update` of `entry`: submitting it would set the
/// same validated canister, and the same canister if it has the bypass token. One from a client
/// that doesn't send the validated canister (nor has the token) has no target to compare, and
/// isn't known to be the same.
fn same_update(
    entry: &DomainEntry,
    canister_id: Option<Principal>,
    validated_canister_id: Option<Principal>,
) -> bool {
    (canister_id.is_some() || validated_canister_id.is_some())
        && validated_canister_id == entry.validated_canister_id
        && canister_id.is_none_or(|canister_id| {
            entry.bypass_validation && entry.canister_id == Some(canister_id)
        })
}

/// Whether the entry's task is currently being executed by a worker (its lease hasn't expired)
fn task_leased(entry: &DomainEntry, now: UtcTimestamp) -> bool {
    entry
        .taken_at
        .is_some_and(|taken_at| now < taken_at.saturating_add(TASK_TIMEOUT.as_secs()))
}

/// Whether the never-issued entry's registration expired (see `registration_expired`) only
/// because the workers were busy with other tasks: its `Issue` task was never dispatched (since
/// it was last submitted), nor held back for its registrant's order budget (see
/// `deferred_until`), while tasks kept being dispatched since before its expiration (see
/// `DispatchPeriod`), i.e. since a dispatch that it lost while it was still eligible. A period
/// starting at its expiration doesn't count, as the registration was excluded from its first
/// dispatch already. It is dispatched in its turn, which starts a new expiration window.
/// Without dispatches (e.g. no worker runs), it expires as any other.
fn registration_starved(
    entry: &DomainEntry,
    now: UtcTimestamp,
    dispatching: Option<&DispatchPeriod>,
) -> bool {
    entry.not_after.is_none()
        && entry.task == Some(TaskKind::Issue)
        && entry.taken_at.is_none()
        && entry.last_fail_time.is_none()
        // Held back for its registrant's budget when it got its turn
        && entry.deferred_until.is_none()
        && dispatching.is_some_and(|period| period.starved(registration_expires_at(entry), now))
}

/// Whether the never-issued entry's registration expired, and is to be removed and no longer
/// dispatched: unless it was starved (see `registration_starved`)
fn registration_abandoned(
    entry: &DomainEntry,
    now: UtcTimestamp,
    dispatching: Option<&DispatchPeriod>,
) -> bool {
    registration_expired(entry, now) && !registration_starved(entry, now, dispatching)
}

/// Determines the next pending task for a domain entry based on current state and time, and
/// on the ongoing period of dispatches, if any (see `registration_starved`)
fn next_pending_task(
    entry: &DomainEntry,
    now: UtcTimestamp,
    dispatching: Option<&DispatchPeriod>,
) -> Option<TaskKind> {
    // Never dispatch tasks of never-issued entries due for removal by `cleanup_stale_domains`,
    // so that re-leasing them can't keep them alive (an attempt already leased can still
    // submit its result)
    if registration_abandoned(entry, now, dispatching) {
        return None;
    }

    // A due renewal is scheduled unless a renewal or a not yet failed task is pending.
    // Failures of other tasks (which any API caller can submit) are deliberately ignored:
    // they must neither defer nor suppress the renewal. A failing `Renew` itself is
    // retried with back-off below, and never given up on (see `retries_exhausted`).
    let replaceable_task = match entry.task {
        None => true,
        Some(TaskKind::Renew) => false,
        // Not being executed (never taken since failing, or its lease expired)
        Some(_) => {
            entry.last_fail_time.is_some()
                && entry
                    .taken_at
                    .is_none_or(|taken_at| now >= taken_at.saturating_add(TASK_TIMEOUT.as_secs()))
        }
    };

    if replaceable_task && renewal_due(entry, now) {
        return Some(TaskKind::Renew);
    }

    entry
        .task
        .and_then(|task| handle_existing_task(entry, task, now))
}

/// How `next_pending_task` and `fetch_next_task` treat the entry over time, for the index of the
/// tasks (see `TaskIndex`). Mirrors them: `TaskSchedule::state_at` must agree with them at any
/// time.
pub(crate) fn schedule_of(entry: &DomainEntry) -> Schedule {
    let renewal_due_at = entry
        .not_before
        .zip(entry.not_after)
        .map(|(not_before, not_after)| renewal_needed_from(not_before, not_after));

    let Some(task) = entry.task else {
        return match renewal_due_at {
            Some(at) => Schedule::Renewal(at),
            None => Schedule::Idle,
        };
    };

    let lease_end = entry
        .taken_at
        .map(|taken_at| taken_at.saturating_add(TASK_TIMEOUT.as_secs()));
    // A lease that expires counts toward the renewal priority budget (see
    // `requeue_expired_lease`)
    let failures = entry
        .failures_count
        .saturating_add(entry.rate_limit_failures_count)
        .saturating_add(u32::from(entry.taken_at.is_some()));

    let order = order_need(entry);
    Schedule::Task(TaskSchedule {
        group: task_group(entry),
        order,
        // As `requeue_expired_lease` requeues it
        queued_at: lease_end.or(entry.task_created_at),
        // See `handle_existing_task`
        ready_at: match (lease_end, entry.last_fail_time) {
            (Some(lease_end), _) => Some(lease_end),
            (None, Some(last_fail_time)) => (!retries_exhausted(entry))
                .then(|| last_fail_time.saturating_add(retry_delay(entry))),
            (None, None) => Some(0),
        }
        .map(|at| match entry.deferred_until {
            Some(deferred_until) if order != OrderNeed::None => at.max(deferred_until),
            _ => at,
        }),
        // See `renewal_critical`
        critical_at: renewal_due_at
            .filter(|_| task != TaskKind::Delete && failures < MAX_TASK_FAILURES),
        // A due renewal replaces a failed task (but a renewal) that no worker executes (see
        // `next_pending_task`)
        renewal_at: renewal_due_at
            .filter(|_| task != TaskKind::Renew && entry.last_fail_time.is_some())
            .map(|at| at.max(lease_end.unwrap_or_default())),
        // See `registration_abandoned`
        expires_at: entry
            .not_after
            .is_none()
            .then(|| registration_expires_at(entry)),
        starvable: entry.not_after.is_none()
            && task == TaskKind::Issue
            && entry.taken_at.is_none()
            && entry.last_fail_time.is_none()
            && entry.deferred_until.is_none(),
    })
}

/// What dispatching the task of `entry` takes from the orders that the CA allows: an `Issue`
/// orders a new certificate, which may be for other names than a certificate the entry has
/// (its `wildcard` may differ), a `Renew` of an entry with a certificate orders it again for
/// the same names, and an `Update`/`Delete` orders nothing
pub(crate) fn order_need(entry: &DomainEntry) -> OrderNeed {
    match entry.task {
        Some(TaskKind::Renew) if entry.not_after.is_some() => OrderNeed::Renewal,
        Some(TaskKind::Issue | TaskKind::Renew) => OrderNeed::New,
        Some(TaskKind::Update | TaskKind::Delete) | None => OrderNeed::None,
    }
}

/// Whether a domain entry's failures reached the retry limit. Rate-limited attempts, and orders
/// that failed at the CA (see `MAX_ORDER_FAILURES`), are capped too for domains that never had
/// a certificate issued. Renewals of issued
/// certificates are never given up on, only backed off, as they must keep being attempted
/// until the domain is cleaned up.
fn retries_exhausted(entry: &DomainEntry) -> bool {
    !(entry.task == Some(TaskKind::Renew) && entry.not_after.is_some())
        && (entry.failures_count >= MAX_TASK_FAILURES
            || (entry.not_after.is_none()
                && (entry.rate_limit_failures_count >= MAX_TASK_FAILURES
                    || entry.order_failures_count >= MAX_ORDER_FAILURES)))
}

/// Whether the renewal task of `entry` failed and can't be attempted again yet: its back-off
/// lasts, or, for the renewal of an issued certificate, it waits for the retry time that the CA
/// rate-limited its names until (see `deferred_until`). The order budget never holds such a
/// renewal back (see `order_need`). A task that it holds back doesn't count, as the budget keeps
/// a time for it (see `OrderBudget::hold_back`).
fn renewal_backing_off(entry: &DomainEntry, now: UtcTimestamp) -> bool {
    entry.last_fail_time.is_some()
        && (!retry_allowed(entry, now)
            || (order_need(entry) == OrderNeed::Renewal
                && entry.deferred_until.is_some_and(|at| now < at)))
}

/// Whether a domain entry's failure history currently permits starting/retrying a task.
fn retry_allowed(entry: &DomainEntry, now: UtcTimestamp) -> bool {
    if retries_exhausted(entry) {
        return false;
    }

    match entry.last_fail_time {
        Some(last_fail_time) => now >= last_fail_time.saturating_add(retry_delay(entry)),
        None => true,
    }
}

/// Exponential back-off of a failed task: the delay doubles with every consecutive failure, and
/// from a longer one with every order that failed at the CA (see `ORDER_RETRY_DELAY`)
fn retry_delay(entry: &DomainEntry) -> u64 {
    let back_off = |failures: u32, min: Duration, max: Duration| {
        min.as_secs()
            .saturating_mul(1u64 << failures.saturating_sub(1).min(16))
            .min(max.as_secs())
    };
    let failures = entry
        .failures_count
        .saturating_add(entry.rate_limit_failures_count);
    let delay = back_off(failures, MIN_TASK_RETRY_DELAY, MAX_TASK_RETRY_DELAY);
    match entry.order_failures_count {
        0 => delay,
        order_failures => delay.max(back_off(
            order_failures,
            ORDER_RETRY_DELAY,
            MAX_ORDER_RETRY_DELAY,
        )),
    }
}

/// Whether the entry's task gets most dispatches (see `MAX_CONSECUTIVE_RENEWAL_DISPATCHES`) as
/// its certificate needs renewal. Only `MAX_TASK_FAILURES` failed attempts of a renewal (which
/// the registrant can make fail at will, and which is never given up on) get this priority.
/// Afterwards it is retried in FIFO order with all other tasks. Even with it, failing renewals
/// can't starve other tasks, as they take turns. A `Delete` never gets it, as it can be
/// resubmitted over a renewal with a fresh failure count.
fn renewal_critical(entry: &DomainEntry, now: UtcTimestamp) -> bool {
    entry.task != Some(TaskKind::Delete)
        && renewal_due(entry, now)
        && entry
            .failures_count
            .saturating_add(entry.rate_limit_failures_count)
            < MAX_TASK_FAILURES
}

/// Whether the entry has a certificate that needs renewal.
fn renewal_due(entry: &DomainEntry, now: UtcTimestamp) -> bool {
    matches!((entry.not_before, entry.not_after), (Some(not_before), Some(not_after)) if renewal_needed(not_before, not_after, now))
}

fn handle_existing_task(
    entry: &DomainEntry,
    task: TaskKind,
    now: UtcTimestamp,
) -> Option<TaskKind> {
    // Case 0: An order held back until a later time (see `deferred_until`)
    if order_need(entry) != OrderNeed::None && entry.deferred_until.is_some_and(|at| now < at) {
        return None;
    }

    // Case 1: Task is currently being executed by a worker
    if let Some(taken_at) = entry.taken_at {
        // Reclaim task if it has been running longer than timeout
        let expiry_time = taken_at.saturating_add(TASK_TIMEOUT.as_secs());
        if now >= expiry_time {
            return Some(task);
        }
        // Task is still being processed and hasn't timed out
        return None;
    }

    // Case 2: Task has previously failed and probably needs to be retried
    if entry.last_fail_time.is_some() {
        return retry_allowed(entry, now).then_some(task);
    }

    // Case 3: Task is new and has never been taken or failed
    Some(task)
}

/// The first time when `renewal_needed` holds for a certificate valid from `not_before` to
/// `not_after`: it holds from then on
fn renewal_needed_from(not_before: UtcTimestamp, not_after: UtcTimestamp) -> UtcTimestamp {
    let validity = not_after.saturating_sub(not_before);
    if validity == 0 {
        return 0;
    }

    let mut at = not_before
        .saturating_add((validity as f64 * CERTIFICATE_VALIDITY_FRACTION) as u64)
        .min(not_after);
    // Rounding may put it a second or so off
    while at > 0 && renewal_needed(not_before, not_after, at - 1) {
        at -= 1;
    }
    while !renewal_needed(not_before, not_after, at) {
        at += 1;
    }
    at
}

fn renewal_needed(not_before: UtcTimestamp, not_after: UtcTimestamp, now: UtcTimestamp) -> bool {
    // Always renew if certificate has expired
    if now >= not_after {
        return true;
    }

    let total_validity = not_after.saturating_sub(not_before);

    // If validity period is zero or negative, renew immediately (shouldn't normally happen)
    if total_validity == 0 {
        return true;
    }

    let elapsed_time = now.saturating_sub(not_before);
    let elapsed_validity_fraction = elapsed_time as f64 / total_validity as f64;

    // Schedule renewal if renewal threshold passed
    elapsed_validity_fraction >= CERTIFICATE_VALIDITY_FRACTION
}

pub fn with_state<R>(f: impl FnOnce(&CanisterState) -> R) -> R {
    STATE.with(|s| f(&s.borrow()))
}

/// Runs `f` on the state in a call that may change it (an update call, a timer, init or
/// post_upgrade), then certifies the state that the following queries read
pub fn with_state_mut<R>(f: impl FnOnce(&mut CanisterState) -> R) -> R {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let result = f(&mut state);
        state.certify();
        result
    })
}

thread_local! {
    /// Domains nearing expiration as last listed by `refresh_expiring_domains`
    static EXPIRING_DOMAINS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Lists the domains nearing expiration for `export_expiring_domains_as_http_response` to
/// return. Run in replicated mode, whose instruction limit a full scan fits into, after
/// `init`/`post_upgrade` and every `DOMAIN_STATS_REFRESH_INTERVAL`.
pub fn refresh_expiring_domains(now: UtcTimestamp) {
    set_expiring_domains(
        with_state(|state| state.domains_nearing_expiration(now)),
        now,
    );
}

/// Stores an empty list for `export_expiring_domains_as_http_response`, when the stats just
/// computed show that no domain is nearing expiration
pub fn clear_expiring_domains(now: UtcTimestamp) {
    set_expiring_domains(Vec::new(), now);
}

/// Stores the list for `export_expiring_domains_as_http_response`, and exports the time of the
/// refresh, as the list isn't refreshed anymore if the timers stop (see `rearm_global_timer`)
fn set_expiring_domains(domains: Vec<String>, now: UtcTimestamp) {
    EXPIRING_DOMAINS.set(domains);
    METRICS.with(|cell| {
        let metrics = cell.borrow();
        metrics.last_expiring_domains_refresh_time.set(now as i64);
    });
}

/// Returns an HTTP response listing the domain names whose certificate is close to expire,
/// one domain per line (text/plain), as last listed by `refresh_expiring_domains` (at most
/// `DOMAIN_STATS_REFRESH_INTERVAL` ago while the timers run; `/metrics` exports when, as
/// `last_expiring_domains_refresh_time`). Anyone may query it, so it doesn't scan the registry.
pub fn export_expiring_domains_as_http_response() -> HttpResponse {
    let body = EXPIRING_DOMAINS.with_borrow(|domains| domains.join("\n"));

    HttpResponseBuilder::ok()
        .header("Content-Type", "text/plain; charset=utf-8")
        .with_body_and_content_length(body.into_bytes()) // Consumes String, no new allocation
        .build()
}

/// Builds the public (candid) `DomainEntry` from the internal, cert-less entry plus its
/// certificate data (looked up separately, since `enc_cert`/`enc_priv_key` no longer live
/// on the internal `DomainEntry`).
fn domain_entry_to_api(entry: DomainEntry, cert: Option<CertificateEntry>) -> DomainEntryApi {
    DomainEntryApi {
        task: entry.task,
        last_fail_time: entry.last_fail_time,
        last_failure_reason: entry.bounded_failure_reason(),
        failures_count: entry.failures_count,
        rate_limit_failures_count: entry.rate_limit_failures_count,
        canister_id: entry.canister_id,
        created_at: entry.created_at,
        taken_at: entry.taken_at,
        task_created_at: entry.task_created_at,
        enc_cert: cert.as_ref().map(|c| c.enc_cert.clone()),
        enc_priv_key: cert.map(|c| c.enc_priv_key),
        not_before: entry.not_before,
        not_after: entry.not_after,
        wildcard: Some(entry.wildcard),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        order_budget::{OrderLimits, Rate},
        task_index::{self, TaskState},
    };
    use candid::Principal;
    use ic_custom_domains_canister_api::{
        FetchTaskError, IssueCertificateOutput, RateLimit, TaskKind as TaskKindApi,
    };

    /// Mirrors the `DomainEntry` layout *before* the `wildcard` field was added, so we can
    /// produce stable-storage bytes exactly as a pre-upgrade canister would have written them.
    #[derive(Serialize)]
    struct LegacyDomainEntry {
        task: Option<TaskKind>,
        last_fail_time: Option<UtcTimestamp>,
        last_failure_reason: Option<TaskFailReason>,
        failures_count: u32,
        rate_limit_failures_count: u32,
        canister_id: Option<Principal>,
        created_at: UtcTimestamp,
        taken_at: Option<UtcTimestamp>,
        task_created_at: Option<UtcTimestamp>,
        enc_cert: Option<Vec<u8>>,
        enc_priv_key: Option<Vec<u8>>,
        not_before: Option<UtcTimestamp>,
        not_after: Option<UtcTimestamp>,
    }

    /// A `DomainEntry` persisted before the `wildcard` field existed must still deserialize
    /// after upgrade, defaulting `wildcard` to `false` (guards the `#[serde(default)]`).
    /// It also carries `enc_cert`/`enc_priv_key`, which `DomainEntry` no longer declares
    /// since the certificate split: those extra CBOR map keys must be silently ignored
    /// rather than causing a deserialization error, since that's exactly the property
    /// `migrate_certificates_out_of_domains` relies on being safe.
    #[test]
    fn test_domain_entry_deserializes_legacy_bytes_without_wildcard() {
        let legacy = LegacyDomainEntry {
            task: Some(TaskKind::Issue),
            last_fail_time: None,
            last_failure_reason: None,
            failures_count: 3,
            rate_limit_failures_count: 1,
            canister_id: Some(Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap()),
            created_at: 1000,
            taken_at: Some(2000),
            task_created_at: Some(1500),
            enc_cert: Some(b"cert".to_vec()),
            enc_priv_key: Some(b"key".to_vec()),
            not_before: Some(0),
            not_after: Some(9999),
        };

        // Serialize using the same CBOR codec the `Storable` impl uses.
        let legacy_bytes = to_vec(&legacy).expect("legacy serialization failed");

        // Deserialize through the production `Storable` path.
        let entry = DomainEntry::from_bytes(Cow::Owned(legacy_bytes));

        assert!(
            !entry.wildcard,
            "legacy entries must default wildcard to false"
        );
        assert!(
            !entry.bypass_validation,
            "legacy entries must default bypass_validation to false"
        );
        // Sanity check that the rest of the fields round-tripped correctly.
        assert_eq!(entry.task, Some(TaskKind::Issue));
        assert_eq!(entry.failures_count, 3);
        assert_eq!(entry.created_at, 1000);
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Asserts that `value` is stored as the bytes in `hex`, by `into_bytes` (which the maps
    /// use) and by `to_bytes`, and that these are read back as `value`. The bytes are the ones
    /// that serde_cbor 0.11 wrote, so that changing the CBOR codec can't make the stored entries
    /// unreadable, after an upgrade or a rollback.
    #[track_caller]
    fn assert_stored_as<T>(value: &T, hex: &str)
    where
        T: Storable + Clone + PartialEq + std::fmt::Debug,
    {
        assert_eq!(to_hex(&value.clone().into_bytes()), hex, "{value:?}");
        assert_eq!(to_hex(&value.to_bytes()), hex, "{value:?}");
        assert_eq!(&T::from_bytes(Cow::Owned(from_hex(hex))), value, "{hex}");
    }

    /// Same as `assert_stored_as`, for the values stored within an entry
    #[track_caller]
    fn assert_encoded_as<T>(value: &T, hex: &str)
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        assert_eq!(to_hex(&to_vec(value).unwrap()), hex, "{value:?}");
        assert_eq!(&from_slice::<T>(&from_hex(hex)).unwrap(), value, "{hex}");
    }

    #[test]
    fn test_stored_bytes_of_tasks() {
        for (kind, hex) in [
            (TaskKind::Issue, "654973737565"),
            (TaskKind::Renew, "6552656e6577"),
            (TaskKind::Update, "66557064617465"),
            (TaskKind::Delete, "6644656c657465"),
        ] {
            assert_encoded_as(&kind, hex);
        }

        for (reason, hex) in [
            (
                TaskFailReason::ValidationFailed("no TXT record".into()),
                "a17056616c69646174696f6e4661696c65646d6e6f20545854207265636f7264".to_string(),
            ),
            (
                TaskFailReason::Timeout { duration_secs: 30 },
                "a16754696d656f7574a16d6475726174696f6e5f73656373181e".to_string(),
            ),
            (
                TaskFailReason::RateLimited,
                "6b526174654c696d69746564".to_string(),
            ),
            // Longer than 4 KiB
            (
                TaskFailReason::GenericFailure("a".repeat(5000)),
                format!(
                    "a16e47656e657269634661696c757265791388{}",
                    "61".repeat(5000)
                ),
            ),
        ] {
            assert_encoded_as(&reason, &hex);
        }
    }

    #[test]
    fn test_stored_bytes_of_domain_entry() {
        assert_stored_as(
            &DomainEntry::default(),
            concat!(
                "b1647461736bf66e6c6173745f6661696c5f74696d65f6736c6173745f6661696c7572655f726561",
                "736f6ef66e6661696c757265735f636f756e74007819726174655f6c696d69745f6661696c757265",
                "735f636f756e74006b63616e69737465725f6964f66a637265617465645f6174006874616b656e5f",
                "6174f66f7461736b5f637265617465645f6174f66a6e6f745f6265666f7265f6696e6f745f616674",
                "6572f66877696c6463617264f4716279706173735f76616c69646174696f6ef4707265706c616365",
                "645f72656e6577616cf66c6c6173745f7461736b5f6964007363616e69737465725f6368616e6765",
                "645f6174f67576616c6964617465645f63616e69737465725f6964f6",
            ),
        );

        // Every field set, with integers at the bounds of their encoded sizes, and principals
        // of the shortest and the longest length (0 and 29 bytes)
        let entry = DomainEntry {
            task: Some(TaskKind::Delete),
            last_fail_time: Some(23),
            last_failure_reason: Some(TaskFailReason::RateLimited),
            failures_count: 24,
            rate_limit_failures_count: u32::MAX,
            canister_id: Some(Principal::management_canister()),
            created_at: 255,
            taken_at: Some(256),
            task_created_at: Some(65535),
            not_before: Some(65536),
            not_after: Some(u32::MAX as u64 + 1),
            wildcard: true,
            bypass_validation: true,
            replaced_renewal: Some(RetryState {
                task_created_at: Some(u64::MAX),
                last_fail_time: None,
                last_failure_reason: Some(TaskFailReason::Timeout { duration_secs: 30 }),
                failures_count: 0,
                rate_limit_failures_count: 1,
                // Only stored if set, see below
                order_failures_count: 0,
                deferred_until: None,
            }),
            last_task_id: u64::MAX,
            canister_changed_at: Some(1_700_000_000),
            validated_canister_id: Some(Principal::from_slice(&[0xab; 29])),
            // Only stored if set, see below
            order_failures_count: 0,
            deferred_until: None,
        };
        assert_stored_as(
            &entry,
            concat!(
                "b1647461736b6644656c6574656e6c6173745f6661696c5f74696d6517736c6173745f6661696c75",
                "72655f726561736f6e6b526174654c696d697465646e6661696c757265735f636f756e7418187819",
                "726174655f6c696d69745f6661696c757265735f636f756e741affffffff6b63616e69737465725f",
                "6964406a637265617465645f617418ff6874616b656e5f61741901006f7461736b5f637265617465",
                "645f617419ffff6a6e6f745f6265666f72651a00010000696e6f745f61667465721b000000010000",
                "00006877696c6463617264f5716279706173735f76616c69646174696f6ef5707265706c61636564",
                "5f72656e6577616ca56f7461736b5f637265617465645f61741bffffffffffffffff6e6c6173745f",
                "6661696c5f74696d65f6736c6173745f6661696c7572655f726561736f6ea16754696d656f7574a1",
                "6d6475726174696f6e5f73656373181e6e6661696c757265735f636f756e74007819726174655f6c",
                "696d69745f6661696c757265735f636f756e74016c6c6173745f7461736b5f69641bffffffffffff",
                "ffff7363616e69737465725f6368616e6765645f61741a6553f1007576616c6964617465645f6361",
                "6e69737465725f6964581dababababababababababababababababababababababababababababab",
            ),
        );

        // With the fields that are only stored if set
        let entry = DomainEntry {
            order_failures_count: 3,
            deferred_until: Some(1_700_000_600),
            replaced_renewal: Some(RetryState {
                order_failures_count: 1,
                deferred_until: Some(7),
                ..entry.replaced_renewal.clone().unwrap()
            }),
            ..entry
        };
        assert_stored_as(
            &entry,
            concat!(
                "b3647461736b6644656c6574656e6c6173745f6661696c5f74696d6517736c6173745f6661696c75",
                "72655f726561736f6e6b526174654c696d697465646e6661696c757265735f636f756e7418187819",
                "726174655f6c696d69745f6661696c757265735f636f756e741affffffff6b63616e69737465725f",
                "6964406a637265617465645f617418ff6874616b656e5f61741901006f7461736b5f637265617465",
                "645f617419ffff6a6e6f745f6265666f72651a00010000696e6f745f61667465721b000000010000",
                "00006877696c6463617264f5716279706173735f76616c69646174696f6ef5707265706c61636564",
                "5f72656e6577616ca76f7461736b5f637265617465645f61741bffffffffffffffff6e6c6173745f",
                "6661696c5f74696d65f6736c6173745f6661696c7572655f726561736f6ea16754696d656f7574a1",
                "6d6475726174696f6e5f73656373181e6e6661696c757265735f636f756e74007819726174655f6c",
                "696d69745f6661696c757265735f636f756e7401746f726465725f6661696c757265735f636f756e",
                "74016e64656665727265645f756e74696c076c6c6173745f7461736b5f69641bffffffffffffffff",
                "7363616e69737465725f6368616e6765645f61741a6553f1007576616c6964617465645f63616e69",
                "737465725f6964581dababababababababababababababababababababababababababababab746f",
                "726465725f6661696c757265735f636f756e74036e64656665727265645f756e74696c1a6553f358",
            ),
        );

        // The previous version reads them, without the fields it doesn't know
        let previous: DomainEntryBeforeOrderFields = from_slice(&entry.to_bytes()).unwrap();
        assert_eq!(previous.task, entry.task);
        assert_eq!(previous.failures_count, entry.failures_count);
        assert_eq!(previous.validated_canister_id, entry.validated_canister_id);
        let renewal = previous.replaced_renewal.unwrap();
        assert_eq!(renewal.rate_limit_failures_count, 1);
    }

    /// `DomainEntry` before `order_failures_count` and `deferred_until` were added, as that
    /// version reads it
    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct DomainEntryBeforeOrderFields {
        task: Option<TaskKind>,
        last_fail_time: Option<UtcTimestamp>,
        last_failure_reason: Option<TaskFailReason>,
        failures_count: u32,
        rate_limit_failures_count: u32,
        canister_id: Option<Principal>,
        created_at: UtcTimestamp,
        taken_at: Option<UtcTimestamp>,
        task_created_at: Option<UtcTimestamp>,
        not_before: Option<UtcTimestamp>,
        not_after: Option<UtcTimestamp>,
        #[serde(default)]
        wildcard: bool,
        #[serde(default)]
        bypass_validation: bool,
        #[serde(default)]
        replaced_renewal: Option<RetryStateBeforeOrderFields>,
        #[serde(default)]
        last_task_id: u64,
        #[serde(default)]
        canister_changed_at: Option<UtcTimestamp>,
        #[serde(default)]
        validated_canister_id: Option<Principal>,
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct RetryStateBeforeOrderFields {
        task_created_at: Option<UtcTimestamp>,
        last_fail_time: Option<UtcTimestamp>,
        last_failure_reason: Option<TaskFailReason>,
        failures_count: u32,
        rate_limit_failures_count: u32,
    }

    /// `DomainEntry` as of 25c336e, which `test_upgrade_from_heap_only_version` upgrades from
    /// (see `LEGACY_CANISTER_COMMIT` in `run_tests.sh`), without the fields added since
    #[derive(Serialize)]
    struct DomainEntryAt25c336e {
        task: Option<TaskKind>,
        last_fail_time: Option<UtcTimestamp>,
        last_failure_reason: Option<TaskFailReason>,
        failures_count: u32,
        rate_limit_failures_count: u32,
        canister_id: Option<Principal>,
        created_at: UtcTimestamp,
        taken_at: Option<UtcTimestamp>,
        task_created_at: Option<UtcTimestamp>,
        not_before: Option<UtcTimestamp>,
        not_after: Option<UtcTimestamp>,
        wildcard: bool,
        bypass_validation: bool,
    }

    #[test]
    fn test_stored_bytes_of_old_domain_entry() {
        let old = DomainEntryAt25c336e {
            task: Some(TaskKind::Renew),
            last_fail_time: Some(1000),
            last_failure_reason: Some(TaskFailReason::ValidationFailed("no TXT record".into())),
            failures_count: 2,
            rate_limit_failures_count: 1,
            canister_id: Some(Principal::from_slice(&[0x04])),
            created_at: 900,
            taken_at: None,
            task_created_at: Some(950),
            not_before: Some(800),
            not_after: Some(90_000),
            wildcard: true,
            bypass_validation: false,
        };
        let hex = concat!(
            "ad647461736b6552656e65776e6c6173745f6661696c5f74696d651903e8736c6173745f6661696c",
            "7572655f726561736f6ea17056616c69646174696f6e4661696c65646d6e6f20545854207265636f",
            "72646e6661696c757265735f636f756e74027819726174655f6c696d69745f6661696c757265735f",
            "636f756e74016b63616e69737465725f696441046a637265617465645f61741903846874616b656e",
            "5f6174f66f7461736b5f637265617465645f61741903b66a6e6f745f6265666f7265190320696e6f",
            "745f61667465721a00015f906877696c6463617264f5716279706173735f76616c69646174696f6e",
            "f4",
        );

        // As that version stored it
        assert_eq!(to_hex(&to_vec(&old).unwrap()), hex);
        // Read with the defaults of the fields added since
        assert_eq!(
            DomainEntry::from_bytes(Cow::Owned(from_hex(hex))),
            DomainEntry {
                task: Some(TaskKind::Renew),
                last_fail_time: Some(1000),
                last_failure_reason: Some(TaskFailReason::ValidationFailed("no TXT record".into())),
                failures_count: 2,
                rate_limit_failures_count: 1,
                canister_id: Some(Principal::from_slice(&[0x04])),
                created_at: 900,
                taken_at: None,
                task_created_at: Some(950),
                not_before: Some(800),
                not_after: Some(90_000),
                wildcard: true,
                bypass_validation: false,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_stored_bytes_of_certificate_entry() {
        assert_stored_as(
            &CertificateEntry::default(),
            "a268656e635f63657274806c656e635f707269765f6b657980",
        );

        // Every byte value. Each one is a CBOR integer: in one byte below 24, else in two.
        let every_byte: String = (0..=255u8)
            .map(|b| {
                if b < 24 {
                    format!("{b:02x}")
                } else {
                    format!("18{b:02x}")
                }
            })
            .collect();
        assert_stored_as(
            &CertificateEntry {
                enc_cert: (0..=255).collect(),
                enc_priv_key: vec![],
            },
            &format!("a268656e635f63657274990100{every_byte}6c656e635f707269765f6b657980"),
        );

        // Longer than 4 KiB
        assert_stored_as(
            &CertificateEntry {
                enc_cert: vec![],
                enc_priv_key: vec![0x42; 5000],
            },
            &format!(
                "a268656e635f63657274806c656e635f707269765f6b6579991388{}",
                "1842".repeat(5000)
            ),
        );
    }

    /// The tasks of one class (see `GroupQueue`) of a group waiting for a dispatch
    #[derive(Debug)]
    struct WaitingTasks {
        /// The oldest one, by (`task_created_at`, domain)
        oldest: (UtcTimestamp, String),
        /// Number of them
        pending: usize,
    }

    impl CanisterState {
        /// `fetch_next_task` as it was before the tasks were indexed (see `TaskIndex`): it scans
        /// the whole registry. The model that `fetch_next_task` must agree with.
        fn fetch_next_task_by_scan(&mut self, now: UtcTimestamp) -> FetchTaskResult {
            self.release_held_back_at_load(now);
            self.fetch_next_task_by_scan_after(now, 0, false)
        }

        /// `fetch_next_task_by_scan` after it held `held_back` tasks back, the last of which was
        /// renewal-critical if `held_back_critical`
        fn fetch_next_task_by_scan_after(
            &mut self,
            now: UtcTimestamp,
            held_back: usize,
            held_back_critical: bool,
        ) -> FetchTaskResult {
            if held_back > MAX_HELD_BACK_PER_FETCH {
                return Ok(None);
            }
            let mut domains_to_update = Vec::new();
            // The pending tasks of each class of each group, by class (see `task_index::class`)
            // and group (see `GroupQueue`)
            let mut waiting: HashMap<(usize, TaskGroup), WaitingTasks> = HashMap::new();

            // Pass through all domains:
            // - create all needed renewal tasks and track domain entries that need updates
            // - find the oldest pending task of each class of each group
            for entry in self.domains.iter() {
                let domain = entry.key();
                let mut domain_entry = entry.value();

                if let Some(task_kind) =
                    super::next_pending_task(&domain_entry, now, self.dispatching.as_ref())
                {
                    // Create Renew task (possibly replacing a failing task, see `next_pending_task`).
                    // It starts with a fresh retry budget and back-off, so failures of earlier
                    // tasks can't delay it.
                    if task_kind == TaskKind::Renew && domain_entry.task != Some(TaskKind::Renew) {
                        start_renewal(&mut domain_entry, now);
                        domains_to_update.push((domain.clone(), domain_entry.clone()));
                    }

                    requeue_expired_lease(&mut domain_entry, now);

                    // Keep track of the oldest task of each class of the group
                    if let Some(task_created_at) = domain_entry.task_created_at {
                        let class = task_index::class(
                            renewal_critical(&domain_entry, now),
                            order_need(&domain_entry),
                        );
                        let key = (class, task_group(&domain_entry));
                        let tasks = waiting.entry(key).or_insert_with(|| WaitingTasks {
                            oldest: (task_created_at, domain.clone()),
                            pending: 0,
                        });
                        tasks.pending += 1;
                        if task_created_at < tasks.oldest.0 {
                            tasks.oldest = (task_created_at, domain.clone());
                        }
                    }
                }
            }

            // Update all domains with renewal tasks created
            for (domain, domain_entry) in domains_to_update {
                self.put_domain(domain, domain_entry);
            }

            // Groups no longer waiting in a class leave its queue, and groups now waiting join its
            // back, in the order their oldest tasks were queued
            let queue = &mut self.group_queue;
            queue.groups.retain(|key, _| waiting.contains_key(key));
            let mut joining: Vec<_> = waiting
                .iter()
                .filter(|(key, _)| !queue.groups.contains_key(*key))
                .map(|(key, tasks)| (&tasks.oldest, key))
                .collect();
            joining.sort_by_key(|(oldest, _)| *oldest);
            for (_, key) in joining {
                queue.last_seq += 1;
                queue.groups.insert(key.clone(), queue.last_seq);
            }

            // Renewal-critical tasks (see `renewal_critical`) and the others take turns (see
            // `MAX_CONSECUTIVE_RENEWAL_DISPATCHES`), so that neither can be starved by any number of
            // the other (e.g. renewals that their registrant makes fail, or new registrations).
            // Within each, schedule the oldest task of the group first in the class's queue: groups
            // take turns, so however many tasks one group (e.g. a registrant's canister) has
            // pending, the others' tasks don't wait behind them. Only tasks whose orders the CA
            // allows now are dispatched (see `OrderBudget::allowed`), the others keep their places.
            // Holding a task back isn't a dispatch, so the kind whose turn it is keeps it, unless
            // this call held back as many as it may (see `MAX_HELD_BACK_PER_FETCH`): then the
            // other kind than the one it held back goes, which may be the kind whose turn it is.
            let allowed = self.order_budget.allowed(now);
            let of_classes = |critical| classes(critical, &allowed).collect::<Vec<_>>();
            let waiting_in =
                |classes: &[usize]| waiting.keys().any(|(class, _)| classes.contains(class));
            let mut critical = waiting_in(&of_classes(true))
                && (!waiting_in(&of_classes(false))
                    || self.consecutive_renewal_dispatches < MAX_CONSECUTIVE_RENEWAL_DISPATCHES);
            if held_back == MAX_HELD_BACK_PER_FETCH && critical == held_back_critical {
                if !waiting_in(&of_classes(!critical)) {
                    return Ok(None);
                }
                critical = !critical;
            }
            let dispatched = of_classes(critical);
            let next_task = waiting
                .iter()
                .filter(|((class, _), _)| dispatched.contains(class))
                .map(|(key, tasks)| {
                    let (task_created_at, domain) = &tasks.oldest;
                    let place = queue.groups.get(key).copied().unwrap_or_default();
                    (
                        (place, *task_created_at),
                        domain.clone(),
                        (key.clone(), tasks.pending),
                    )
                })
                .min_by(|(key_a, domain_a, _), (key_b, domain_b, _)| {
                    (key_a, domain_a).cmp(&(key_b, domain_b))
                });

            match next_task {
                Some((_, domain, (key, pending))) => {
                    // Load the entry again (with its renewal task, if created above)
                    let mut domain_entry = self.domains.get(&domain).ok_or_else(|| {
                        FetchTaskError::InternalError(format!("domain {domain} disappeared"))
                    })?;

                    // After its turn, the group goes to the back of the class's queue if it has
                    // other tasks of the class waiting, and leaves it otherwise
                    let next_turn = |queue: &mut GroupQueue| {
                        if pending > 1 {
                            queue.last_seq += 1;
                            queue.groups.insert(key, queue.last_seq);
                        } else {
                            queue.groups.remove(&key);
                        }
                    };

                    // A new certificate is only ordered within the budget of its registrant:
                    // otherwise the task waits until the budget allows it, and the next one is
                    // dispatched. That was the group's turn.
                    let need = order_need(&domain_entry);
                    let registrant = (need == OrderNeed::New)
                        .then(|| Registrant::of_task(&domain, &domain_entry));
                    if let Some(registrant) = &registrant
                        && self.order_budget.next_order_at(registrant, now) > now
                    {
                        let until = self.order_budget.hold_back(
                            registrant,
                            &domain,
                            |until| registration_expires_if_held_back(&domain_entry, until),
                            now,
                        );
                        domain_entry.deferred_until = Some(until);
                        self.put_domain(domain, domain_entry);
                        next_turn(&mut self.group_queue);
                        return self.fetch_next_task_by_scan_after(now, held_back + 1, critical);
                    }
                    let starved =
                        registration_starved(&domain_entry, now, self.dispatching.as_ref());
                    self.order_budget.take(need, registrant.as_ref(), now);
                    domain_entry.deferred_until = None;

                    // Requeue its expired lease as it was when it was chosen
                    requeue_expired_lease(&mut domain_entry, now);

                    next_turn(&mut self.group_queue);

                    self.record_dispatch(critical, now);

                    // A registration dispatched after it expired was starved (see
                    // `registration_starved`): its expiration window starts anew with its first
                    // attempt
                    if starved {
                        domain_entry.created_at = now;
                    }

                    // Mark task as taken with a unique ID (several tasks of a domain may be
                    // dispatched within the same second, see `last_task_id`) and update the value
                    let task_id = now.max(domain_entry.last_task_id).saturating_add(1);
                    domain_entry.taken_at = Some(now);
                    domain_entry.last_task_id = task_id;
                    self.put_domain(domain.clone(), domain_entry.clone());

                    // The current certificate, for the worker to revoke once it's replaced. One
                    // over `MAX_CERTIFICATE_BYTES` (stored before it was enforced, and not a real
                    // certificate) is left out: one over 2 MiB would make the reply too large for
                    // an update call, so every fetch would fail with this task first in line, and
                    // the renewal that replaces it (see `MAX_LISTED_RECORD_BYTES`) never come.
                    let enc_cert = self
                        .certificates
                        .get(&domain)
                        .map(|cert| cert.enc_cert)
                        .filter(|enc_cert| enc_cert.len() <= MAX_CERTIFICATE_BYTES);

                    Ok(Some(ScheduledTask::new(
                        domain_entry.task.unwrap(),
                        domain,
                        task_id,
                        enc_cert,
                        Some(domain_entry.wildcard),
                        // Only trust `canister_id` outright when this domain is flagged for
                        // bypass -- applies uniformly to Issue, Update, and a
                        // canister-generated Renew alike, since none of them re-derive this
                        // decision themselves.
                        domain_entry
                            .bypass_validation
                            .then_some(domain_entry.canister_id)
                            .flatten(),
                    )))
                }
                None => {
                    // No task is waiting, so none can be starved, unless some wait for the CA to
                    // allow their orders
                    let gated = waiting
                        .keys()
                        .any(|(class, _)| !allowed[class % OrderNeed::COUNT]);
                    if !gated {
                        self.dispatching = None;
                    }
                    Ok(None)
                }
            }
        }

        /// `fetch_next_task` with `fetch_next_task_by_scan`
        fn fetch_next_task_with_scan(&mut self, now: UtcTimestamp) -> FetchTaskResult {
            let result = self.fetch_next_task_by_scan(now);
            self.flush_listing(now);
            result
        }
    }

    fn create_test_empty_state() -> CanisterState {
        CanisterState::new(&MemoryManager::init(DefaultMemoryImpl::default()))
    }

    thread_local! {
        /// What `instructions_used` returns in this test, and how many instructions each call
        /// of it adds (none unless the test counts them, see `count_instructions`)
        static COUNTED_INSTRUCTIONS: std::cell::Cell<(u64, u64)> =
            const { std::cell::Cell::new((0, 0)) };
    }

    /// See `instructions_used`
    pub(super) fn counted_instructions() -> u64 {
        COUNTED_INSTRUCTIONS.with(|counted| {
            let (used, per_call) = counted.get();
            counted.set((used.saturating_add(per_call), per_call));
            used
        })
    }

    /// Makes each call of `instructions_used` in this test take `per_call` instructions, so
    /// that budgets of instructions run out after so many checks, until the returned guard is
    /// dropped
    #[must_use]
    fn count_instructions(per_call: u64) -> impl Drop {
        struct Counting;
        impl Drop for Counting {
            fn drop(&mut self) {
                COUNTED_INSTRUCTIONS.set((0, 0));
            }
        }

        COUNTED_INSTRUCTIONS.set((0, per_call));
        Counting
    }

    /// `super::next_pending_task` outside of any period of dispatches
    fn next_pending_task(entry: &DomainEntry, now: UtcTimestamp) -> Option<TaskKind> {
        super::next_pending_task(entry, now, None)
    }

    /// Create a test CanisterState with sample data
    fn create_test_populated_state() -> CanisterState {
        let mut state = CanisterState::new(&MemoryManager::init(DefaultMemoryImpl::default()));

        let canister_id_1 = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let canister_id_2 = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let canister_id_3 = Principal::from_text("rno2w-sqaaa-aaaaa-aaacq-cai").unwrap();

        // Domain with certificate
        let mut domain1 = DomainEntry::new(None, 1000);
        domain1.canister_id = Some(canister_id_1);
        domain1.not_before = Some(1500);
        domain1.not_after = Some(2500);
        state.domains.insert("example.com".to_string(), domain1);
        state.certificates.insert(
            "example.com".to_string(),
            CertificateEntry {
                enc_cert: b"cert1_data".to_vec(),
                enc_priv_key: b"key1_data".to_vec(),
            },
        );

        // Another domain with certificate
        let mut domain2 = DomainEntry::new(None, 1100);
        domain2.canister_id = Some(canister_id_2);
        domain2.not_before = Some(1600);
        domain2.not_after = Some(2600);
        state.domains.insert("test.org".to_string(), domain2);
        state.certificates.insert(
            "test.org".to_string(),
            CertificateEntry {
                enc_cert: b"cert2_data".to_vec(),
                enc_priv_key: b"key2_data".to_vec(),
            },
        );

        // Domain without certificate (should be excluded)
        let domain3 = DomainEntry::new(Some(TaskKind::Issue), 1200);
        state.domains.insert("pending.net".to_string(), domain3);

        // Another domain with certificate
        let mut domain4 = DomainEntry::new(None, 1300);
        domain4.canister_id = Some(canister_id_3);
        domain4.not_before = Some(1700);
        domain4.not_after = Some(2700);
        state.domains.insert("website.io".to_string(), domain4);
        state.certificates.insert(
            "website.io".to_string(),
            CertificateEntry {
                enc_cert: b"cert3_data".to_vec(),
                enc_priv_key: b"key3_data".to_vec(),
            },
        );

        // Domain without certificate (should be excluded)
        let mut domain5 = DomainEntry::new(None, 1400);
        domain5.canister_id = Some(canister_id_1);
        state.domains.insert("incomplete.dev".to_string(), domain5);

        // Another domain with certificate
        let mut domain6 = DomainEntry::new(None, 1300);
        domain6.canister_id = Some(canister_id_2);
        domain6.not_before = Some(1700);
        domain6.not_after = Some(2700);
        state.domains.insert("dfinity.org".to_string(), domain6);
        state.certificates.insert(
            "dfinity.org".to_string(),
            CertificateEntry {
                enc_cert: b"cert6_data".to_vec(),
                enc_priv_key: b"key6_data".to_vec(),
            },
        );

        sync_listing(&mut state);
        state
    }

    #[test]
    fn test_is_nearing_expiration_cases() {
        // threshold = 0.2
        let cases = [
            // (not_before, not_after, now, expected, "description")
            (None, Some(2500), 2000, false, "missing before"),
            (Some(1500), None, 2000, false, "missing after"),
            (None, None, 2000, false, "missing both"),
            (Some(1500), Some(2500), 2000, false, "far from expiry (50%)"),
            (
                Some(1500),
                Some(2500),
                2300,
                false,
                "exactly at threshold (20%)",
            ),
            (Some(1500), Some(2500), 2301, true, "just under threshold"),
            (Some(1500), Some(2500), 2400, true, "well past threshold"),
            (Some(1500), Some(2500), 2500, true, "at expiration"),
            (Some(1500), Some(2500), 2600, true, "past expiration"),
            (
                Some(2000),
                Some(2000),
                2000,
                false,
                "zero validity interval",
            ),
        ];

        for (nb, na, now, expected, desc) in cases {
            let mut entry = DomainEntry::new(None, 1000);
            entry.not_before = nb;
            entry.not_after = na;

            assert_eq!(
                entry.is_nearing_expiration(now),
                expected,
                "Failed test case: {desc}"
            );
        }
    }

    #[test]
    fn test_domains_nearing_expiration_scenarios() {
        let state = create_test_populated_state();

        let cases = [
            (2000, vec![], "none nearing - plenty of time"),
            (2400, vec!["example.com"], "single domain nearing"),
            (
                2500,
                vec!["example.com", "test.org"],
                "multiple nearing and sorted",
            ),
            (
                3000,
                vec!["dfinity.org", "example.com", "test.org", "website.io"],
                "all certs expired, missing certs excluded",
            ),
        ];

        // Test populated state
        for (now, expected, desc) in cases {
            let result = state.domains_nearing_expiration(now);
            assert_eq!(result, expected, "Failed populated state: {desc}");
        }

        // Test empty state edge case
        let empty_state = create_test_empty_state();
        assert!(
            empty_state.domains_nearing_expiration(2000).is_empty(),
            "Empty state should return empty vec"
        );
    }

    #[test]
    fn test_domains_nearing_expiration_is_capped() {
        let mut state = create_test_empty_state();
        for i in 0..MAX_EXPIRING_DOMAINS_LISTED + 10 {
            let mut entry = DomainEntry::new(None, 1000);
            entry.not_before = Some(1500);
            entry.not_after = Some(2500);
            state.domains.insert(format!("d{i:05}.com"), entry);
        }

        let result = state.domains_nearing_expiration(2400);
        assert_eq!(result.len(), MAX_EXPIRING_DOMAINS_LISTED);
        assert_eq!(result.first().map(String::as_str), Some("d00000.com"));
        assert_eq!(result.last().map(String::as_str), Some("d00999.com"));
    }

    #[test]
    fn test_domains_nearing_expiration_is_capped_by_bytes() {
        let mut state = create_test_empty_state();
        // 100 names of 4 KiB each would be ~400 KiB, above `MAX_EXPIRING_DOMAINS_BYTES`.
        for i in 0..100 {
            let mut entry = DomainEntry::new(None, 1000);
            entry.not_before = Some(1500);
            entry.not_after = Some(2500);
            state
                .domains
                .insert(format!("d{i:03}.{}", "a".repeat(4096 - 5)), entry);
        }

        let result = state.domains_nearing_expiration(2400);
        let body_len = result.join("\n").len();
        assert!(
            body_len <= MAX_EXPIRING_DOMAINS_BYTES,
            "body is {body_len} bytes"
        );
        // 63 names (63 * 4096 + 62 separators) fit, the 64th would exceed 256 KiB.
        assert_eq!(result.len(), 63);
        assert!(result[0].starts_with("d000."));
    }

    #[test]
    fn test_domains_nearing_expiration_skips_names_over_the_byte_budget() {
        let mut state = create_test_empty_state();
        let oversized = format!("a.{}", "a".repeat(MAX_EXPIRING_DOMAINS_BYTES));
        for name in [oversized.as_str(), "b.com", "c.com"] {
            let mut entry = DomainEntry::new(None, 1000);
            entry.not_before = Some(1500);
            entry.not_after = Some(2500);
            state.domains.insert(name.to_string(), entry);
        }

        // The oversized name sorts first, but must not hide the names after it.
        let result = state.domains_nearing_expiration(2400);
        assert_eq!(result, vec!["b.com", "c.com"]);
    }

    #[test]
    fn test_domains_nearing_expiration_byte_cap_counts_separators_after_empty_name() {
        let insert = |state: &mut CanisterState, name: String| {
            let mut entry = DomainEntry::new(None, 1000);
            entry.not_before = Some(1500);
            entry.not_after = Some(2500);
            state.domains.insert(name, entry);
        };
        let full = "a".repeat(MAX_EXPIRING_DOMAINS_BYTES);

        // A name of exactly the budget fits on its own.
        let mut state = create_test_empty_state();
        insert(&mut state, full.clone());
        let result = state.domains_nearing_expiration(2400);
        assert_eq!(result.join("\n").len(), MAX_EXPIRING_DOMAINS_BYTES);

        // After an empty name, the separator would push it one byte over the budget.
        let mut state = create_test_empty_state();
        insert(&mut state, String::new());
        insert(&mut state, full);
        let result = state.domains_nearing_expiration(2400);
        assert_eq!(result, vec![String::new()]);
        assert!(result.join("\n").len() <= MAX_EXPIRING_DOMAINS_BYTES);
    }

    #[test]
    fn test_list_certificates_page_basic_functionality() {
        let state = create_test_populated_state();

        let input = ListCertificatesPageInput {
            start_key: None,
            limit: None,
        };
        let result = state.list_certificates_page(input).unwrap();

        // Should return only domains with certificates
        assert_eq!(result.items.len(), 4);

        // Verify the domains are sorted alphabetically
        let domains: Vec<&str> = result.items.iter().map(|d| d.domain.as_str()).collect();
        assert_eq!(
            domains,
            vec!["dfinity.org", "example.com", "test.org", "website.io"]
        );

        let first_domain = &result.items[1];
        assert_eq!(first_domain.domain, "example.com");
        assert_eq!(first_domain.enc_cert, b"cert1_data");
        assert_eq!(first_domain.enc_priv_key, b"key1_data");
        assert_eq!(
            first_domain.canister_id,
            Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap()
        );
    }

    #[test]
    fn test_list_certificates_page_with_limit() {
        let state = create_test_populated_state();

        let input = ListCertificatesPageInput {
            start_key: None,
            limit: Some(2),
        };
        let result = state.list_certificates_page(input).unwrap();

        // Should return only 2 domains due to limit
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].domain, "dfinity.org");
        assert_eq!(result.items[1].domain, "example.com");

        // Should have next_key for pagination
        assert_eq!(result.next_key, Some("test.org".to_string()));
    }

    #[test]
    fn test_list_certificates_page_pagination_with_start_key() {
        let state = create_test_populated_state();

        let input = ListCertificatesPageInput {
            start_key: Some("test.org".to_string()),
            limit: None,
        };
        let result = state.list_certificates_page(input).unwrap();

        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].domain, "test.org");
        assert_eq!(result.items[1].domain, "website.io");

        // No next key since we've reached the end
        assert_eq!(result.next_key, None);
    }

    #[test]
    fn test_list_certificates_page_pagination_continuation() {
        let state = create_test_populated_state();

        // First page with limit 1
        let input1 = ListCertificatesPageInput {
            start_key: None,
            limit: Some(1),
        };
        let result1 = state.list_certificates_page(input1).unwrap();

        assert_eq!(result1.items.len(), 1);
        assert_eq!(result1.items[0].domain, "dfinity.org");
        assert_eq!(result1.next_key, Some("example.com".to_string()));

        // Second page using next_key and limit 2
        let input2 = ListCertificatesPageInput {
            start_key: result1.next_key,
            limit: Some(2),
        };
        let result2 = state.list_certificates_page(input2).unwrap();

        assert_eq!(result2.items.len(), 2);
        assert_eq!(result2.items[0].domain, "example.com");
        assert_eq!(result2.items[1].domain, "test.org");
        assert_eq!(result2.next_key, Some("website.io".to_string()));

        // Third page using next_key and limit 3
        let input3 = ListCertificatesPageInput {
            start_key: result2.next_key,
            limit: Some(3),
        };
        let result3 = state.list_certificates_page(input3).unwrap();

        assert_eq!(result3.items.len(), 1);
        assert_eq!(result3.items[0].domain, "website.io");
        assert_eq!(result3.next_key, None);
    }

    #[test]
    fn test_list_certificates_page_nonexistent_start_key() {
        let state = create_test_populated_state();

        // Use a start_key that doesn't exist but is lexicographically between domains
        let input = ListCertificatesPageInput {
            start_key: Some("middle.com".to_string()), // Between "example.com" and "test.org"
            limit: None,
        };
        let result = state.list_certificates_page(input).unwrap();

        // Should return domains that come after "middle.com" lexicographically
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].domain, "test.org");
        assert_eq!(result.items[1].domain, "website.io");
    }

    #[test]
    fn test_list_certificates_page_empty_state() {
        let state = CanisterState::new(&MemoryManager::init(DefaultMemoryImpl::default()));

        let input = ListCertificatesPageInput {
            start_key: None,
            limit: None,
        };
        let result = state.list_certificates_page(input).unwrap();

        assert_eq!(result.items.len(), 0);
        assert_eq!(result.next_key, None);
    }

    #[test]
    fn test_list_certificates_page_start_key_at_end() {
        let state = create_test_populated_state();

        // Use the last domain as start_key
        let input = ListCertificatesPageInput {
            start_key: Some("website.io".to_string()),
            limit: None,
        };
        let result = state.list_certificates_page(input).unwrap();

        // Should return this domain only
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.next_key, None);
        assert_eq!(result.items[0].domain, "website.io");
    }

    /// Inserts `count` entries without a certificate and without a dispatchable task
    fn insert_unissued(state: &mut CanisterState, prefix: &str, count: u64, now: u64) {
        for i in 0..count {
            state
                .domains
                .insert(format!("{prefix}{i:06}.com"), DomainEntry::new(None, now));
        }
    }

    #[test]
    fn test_queries_scan_a_bounded_number_of_entries() {
        let mut state = create_test_empty_state();
        let now = 10_000;

        // Runs of entries without a certificate before, between and after certified ones
        insert_unissued(&mut state, "a", MAX_QUERY_SCANNED_ENTRIES + 1, now);
        insert_registered(&mut state, "b.com", now + 100_000);
        insert_unissued(&mut state, "c", MAX_QUERY_SCANNED_ENTRIES + 1, now);
        insert_registered(&mut state, "d.com", now + 100_000);
        insert_unissued(&mut state, "e", MAX_QUERY_SCANNED_ENTRIES + 1, now);

        // Every certified domain is listed exactly once, and no page reads more entries
        let mut listed = Vec::new();
        let mut start_key = None;
        let mut pages = 0;
        loop {
            let page = state
                .list_certificates_page(ListCertificatesPageInput {
                    start_key: start_key.clone(),
                    limit: None,
                })
                .unwrap();
            pages += 1;

            let start = start_key.clone().unwrap_or_default();
            let scanned = match &page.next_key {
                Some(next_key) => state.domains.keys_range(start..next_key.clone()).count(),
                None => state.domains.keys_range(start..).count(),
            };
            assert!(scanned as u64 <= MAX_QUERY_SCANNED_ENTRIES);

            listed.extend(page.items.into_iter().map(|item| item.domain));
            start_key = page.next_key;
            if start_key.is_none() {
                break;
            }
        }
        assert_eq!(listed, vec!["b.com", "d.com"]);
        assert_eq!(pages, 4);

        // Too many entries for a query to check them all, but whether a task waits is known
        // without reading them (see `TaskIndex`)
        assert_eq!(state.has_next_task(now), Ok(false));
        assert!(state.fetch_next_task(now).unwrap().is_none());
        assert_eq!(state.has_next_task(now), Ok(false));
        state
            .try_add_task(input_task("new.com", TaskKind::Issue), now)
            .unwrap();
        assert_eq!(state.has_next_task(now), Ok(true));
        assert!(state.fetch_next_task(now).unwrap().is_some());
        assert_eq!(state.has_next_task(now), Ok(false));
        assert_eq!(state.has_next_task(now + TASK_TIMEOUT.as_secs()), Ok(true));
        state.domains.remove(&"new.com".to_string());
        let excess = state.domains.len() - MAX_QUERY_SCANNED_ENTRIES;
        let keys: Vec<String> = state.domains.keys().take(excess as usize).collect();
        for key in keys {
            state.domains.remove(&key);
        }
        assert_eq!(state.has_next_task(now), Ok(false));
    }

    #[test]
    fn test_listing_build_stalled() {
        let mut state = create_test_empty_state();
        let now = 1_000_000;
        assert!(state.listing_build.is_some());

        // No step recorded yet (e.g. a state restored from a snapshot taken before any)
        assert!(state.listing_build_stalled(now));

        // Its steps run back to back: once one ran, not stalled for a while
        state.record_listing_build_ran(now);
        let stalled_at = now + LISTING_BUILD_STALLED_AFTER.as_secs();
        assert!(!state.listing_build_stalled(stalled_at - 1));
        assert!(state.listing_build_stalled(stalled_at));

        // The other timers running doesn't count
        state.record_timers_ran(stalled_at);
        assert!(state.listing_build_stalled(stalled_at));

        // A complete build never is
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        assert!(!state.listing_build_stalled(u64::MAX));
    }

    #[test]
    fn test_has_next_task_while_timers_are_stalled() {
        let mut state = create_test_empty_state();
        let now = 1_000_000;

        // No timer run recorded: never stalled
        assert!(!state.timers_stalled(u64::MAX));

        // While the certified tree is being built, its steps run back to back
        state.record_timers_ran(now);
        assert!(state.listing_build.is_some());
        let build_stalled_at = now + LISTING_BUILD_STALLED_AFTER.as_secs();
        assert_eq!(state.has_next_task(build_stalled_at - 1), Ok(false));
        assert_eq!(state.has_next_task(build_stalled_at), Ok(true));

        // Once an update call set them again, not until `NO_TASK_RECHECK_INTERVAL` later:
        // timers that fail every time must not get a `fetch_next_task` on every poll
        state.record_timers_rearmed(build_stalled_at);
        let recheck_at = build_stalled_at + NO_TASK_RECHECK_INTERVAL.as_secs();
        assert_eq!(state.has_next_task(build_stalled_at), Ok(false));
        assert_eq!(state.has_next_task(recheck_at - 1), Ok(false));
        assert_eq!(state.has_next_task(recheck_at), Ok(true));

        // Unless a timer ran since: a new stall is reported at once
        let ran_at = build_stalled_at + 10;
        state.record_timers_ran(ran_at);
        let stalled_again_at = ran_at + LISTING_BUILD_STALLED_AFTER.as_secs();
        assert!(stalled_again_at < recheck_at);
        assert_eq!(state.has_next_task(stalled_again_at - 1), Ok(false));
        assert_eq!(state.has_next_task(stalled_again_at), Ok(true));

        // Once it's complete, only the periodic timers are pending
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let stalled_at = ran_at + TIMERS_STALLED_AFTER.as_secs();
        assert_eq!(state.has_next_task(stalled_again_at), Ok(false));
        assert_eq!(state.has_next_task(stalled_at - 1), Ok(false));
        assert_eq!(state.has_next_task(stalled_at), Ok(true));

        // An update call before they stalled doesn't count
        state.record_timers_rearmed(stalled_at - 1);
        assert_eq!(state.has_next_task(stalled_at), Ok(true));
        state.record_timers_rearmed(stalled_at);
        assert_eq!(state.has_next_task(stalled_at), Ok(false));

        // A timer run ends it
        state.record_timers_ran(stalled_at + 1);
        assert_eq!(state.has_next_task(stalled_at + 1), Ok(false));
    }

    /// `/expired_domains` serves the list made by the last refresh, whatever the size of the
    /// registry: anyone may query it, so it doesn't scan the registry
    #[test]
    fn test_expiring_domains_are_served_from_the_last_refresh() {
        let body =
            || String::from_utf8(export_expiring_domains_as_http_response().body.to_vec()).unwrap();

        // Nearing expiration from 11400
        let now = 12_000;
        with_state_mut(|state| insert_registered(state, "expiring.com", 10_000));
        assert_eq!(body(), "");

        refresh_expiring_domains(now);
        assert_eq!(body(), "expiring.com");

        // Changes to the registry are served after the next refresh only, also when the
        // registry is too large for a query to scan
        with_state_mut(|state| {
            insert_registered(state, "expiring.org", 10_000);
            insert_unissued(state, "a", MAX_QUERY_SCANNED_ENTRIES, now);
        });
        assert_eq!(body(), "expiring.com");

        refresh_expiring_domains(now);
        assert_eq!(body(), "expiring.com\nexpiring.org");

        clear_expiring_domains(now);
        assert_eq!(body(), "");
    }

    #[test]
    fn test_list_domains_page_basic_functionality() {
        let state = create_test_populated_state();

        let input = ListDomainsPageInput {
            start_key: None,
            limit: None,
        };
        let result = state.list_domains_page(input).unwrap();

        // Should return all 6 domains (no filtering by certificate), in lexicographic order
        assert_eq!(result.items.len(), 6);
        assert_eq!(result.next_key, None);

        // Spot-check first entry (dfinity.org - first lexicographically)
        let first = &result.items[0];
        assert_eq!(first.domain, "dfinity.org");
        assert_eq!(
            first.canister_id,
            Some(Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap())
        );
        assert_eq!(first.created_at, 1300);
        assert_eq!(first.task, None);

        // Spot-check entry for domain without cert (incomplete.dev is 3rd lexicographically)
        let without_cert = &result.items[2];
        assert_eq!(without_cert.domain, "incomplete.dev");
        assert_eq!(without_cert.created_at, 1400);
    }

    #[test]
    fn test_list_domains_page_with_limit() {
        let state = create_test_populated_state();

        let input = ListDomainsPageInput {
            start_key: None,
            limit: Some(2),
        };
        let result = state.list_domains_page(input).unwrap();

        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].created_at, 1300); // dfinity.org
        assert_eq!(result.items[1].created_at, 1000); // example.com
        assert_eq!(result.next_key, Some("incomplete.dev".to_string()));
    }

    #[test]
    fn test_list_domains_page_pagination_with_start_key() {
        let state = create_test_populated_state();

        let input = ListDomainsPageInput {
            start_key: Some("pending.net".to_string()),
            limit: None,
        };
        let result = state.list_domains_page(input).unwrap();

        assert_eq!(result.items.len(), 3); // pending.net, test.org, website.io
        assert_eq!(result.items[0].created_at, 1200); // pending.net
        assert_eq!(result.items[1].created_at, 1100); // test.org
        assert_eq!(result.items[2].created_at, 1300); // website.io
        assert_eq!(result.next_key, None);
    }

    #[test]
    fn test_list_domains_page_pagination_continuation() {
        let state = create_test_populated_state();

        let input1 = ListDomainsPageInput {
            start_key: None,
            limit: Some(2),
        };
        let result1 = state.list_domains_page(input1).unwrap();
        assert_eq!(result1.items.len(), 2);
        assert_eq!(result1.next_key, Some("incomplete.dev".to_string()));

        let input2 = ListDomainsPageInput {
            start_key: result1.next_key,
            limit: Some(2),
        };
        let result2 = state.list_domains_page(input2).unwrap();
        assert_eq!(result2.items.len(), 2);
        assert_eq!(result2.items[0].created_at, 1400); // incomplete.dev
        assert_eq!(result2.items[1].created_at, 1200); // pending.net
        assert_eq!(result2.next_key, Some("test.org".to_string()));

        let input3 = ListDomainsPageInput {
            start_key: result2.next_key,
            limit: Some(10),
        };
        let result3 = state.list_domains_page(input3).unwrap();
        assert_eq!(result3.items.len(), 2); // test.org, website.io
        assert_eq!(result3.next_key, None);
    }

    #[test]
    fn test_list_domains_page_nonexistent_start_key() {
        let state = create_test_populated_state();

        let input = ListDomainsPageInput {
            start_key: Some("middle.com".to_string()),
            limit: None,
        };
        let result = state.list_domains_page(input).unwrap();

        // Lexicographically after "middle.com": pending.net, test.org, website.io
        assert_eq!(result.items.len(), 3);
        assert_eq!(result.items[0].created_at, 1200);
        assert_eq!(result.items[1].created_at, 1100);
        assert_eq!(result.items[2].created_at, 1300);
    }

    #[test]
    fn test_list_domains_page_empty_state() {
        let state = create_test_empty_state();

        let input = ListDomainsPageInput {
            start_key: None,
            limit: None,
        };
        let result = state.list_domains_page(input).unwrap();

        assert_eq!(result.items.len(), 0);
        assert_eq!(result.next_key, None);
    }

    #[test]
    fn test_list_domains_page_start_key_at_end() {
        let state = create_test_populated_state();

        let input = ListDomainsPageInput {
            start_key: Some("website.io".to_string()),
            limit: None,
        };
        let result = state.list_domains_page(input).unwrap();

        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].created_at, 1300);
        assert_eq!(result.next_key, None);
    }

    #[test]
    fn text_next_pending_task() {
        let created_at = 1000;
        let domain = DomainEntry::new(None, created_at);

        assert!(next_pending_task(&domain, created_at).is_none());

        // Test all task kinds (Renew is handled separately)
        let task_kinds = [TaskKind::Issue, TaskKind::Update, TaskKind::Delete];

        for task_kind in task_kinds {
            // New task which has not been taken or failed yet
            {
                let domain = DomainEntry::new(Some(task_kind), created_at);
                let now = created_at;
                assert_eq!(next_pending_task(&domain, now), Some(task_kind));
            }

            // Task was taken but execution has not timed out yet (on the edge of timeout)
            {
                let mut domain = DomainEntry::new(Some(task_kind), created_at);
                let now = created_at.saturating_add(TASK_TIMEOUT.as_secs() - 1); // 1 sec before timeout
                domain.taken_at = Some(created_at);
                assert!(next_pending_task(&domain, now).is_none());
            }

            // Task was taken and execution has timed out
            {
                let mut domain = DomainEntry::new(Some(task_kind), created_at);
                domain.failures_count = MAX_TASK_FAILURES + 1; // Should not affect timeout logic
                domain.taken_at = Some(created_at);
                let now = created_at.saturating_add(TASK_TIMEOUT.as_secs());
                assert_eq!(next_pending_task(&domain, now), Some(task_kind));
            }

            // Task previously failed, but retry delay has not elapsed yet (on the edge of delay)
            {
                let mut domain = DomainEntry::new(Some(task_kind), created_at);
                let fail_time = created_at + 200;
                domain.last_fail_time = Some(fail_time);
                let now = fail_time.saturating_add(MIN_TASK_RETRY_DELAY.as_secs() - 1);
                assert!(next_pending_task(&domain, now).is_none());
            }

            // Task previously failed, and retry delay has elapsed
            {
                let mut domain = DomainEntry::new(Some(task_kind), created_at);
                let fail_time = created_at + 200;
                domain.last_fail_time = Some(fail_time);
                domain.failures_count = MAX_TASK_FAILURES - 1; // One attempt is still allowed
                let now = fail_time.saturating_add(MAX_TASK_RETRY_DELAY.as_secs());
                assert!(next_pending_task(&domain, now - 1).is_none());
                assert_eq!(next_pending_task(&domain, now), Some(task_kind));
            }

            // Retry delay doubles with every consecutive failure (rate-limited ones included)
            {
                let mut domain = DomainEntry::new(Some(task_kind), created_at);
                let fail_time = created_at + 200;
                domain.last_fail_time = Some(fail_time);
                domain.failures_count = 1;
                domain.rate_limit_failures_count = 2;
                let now = fail_time.saturating_add(4 * MIN_TASK_RETRY_DELAY.as_secs());
                assert!(next_pending_task(&domain, now - 1).is_none());
                assert_eq!(next_pending_task(&domain, now), Some(task_kind));
            }

            // Task previously failed, retry delay has elapsed, but number of max retries reached
            {
                let mut domain = DomainEntry::new(Some(task_kind), created_at);
                let fail_time = created_at + 200;
                domain.last_fail_time = Some(fail_time);
                domain.failures_count = MAX_TASK_FAILURES;
                let now = fail_time.saturating_add(MIN_TASK_RETRY_DELAY.as_secs());
                assert!(next_pending_task(&domain, now).is_none());
            }
        }

        // Certificate renewal check. 65% of the validity period has elapsed => no renewal task yet
        {
            let mut domain = DomainEntry::new(None, created_at);
            let not_before = 500;
            let not_after = 2500;
            domain.not_before = Some(not_before);
            domain.not_after = Some(not_after);
            let now = not_before + 1300; // 1300 = 0.65*(2500 - 500)
            assert!(next_pending_task(&domain, now).is_none());
        }

        // Certificate renewal check. 67% of the validity period has elapsed => renewal task
        {
            let mut domain = DomainEntry::new(None, created_at);
            let not_before = 500;
            let not_after = 2500;
            domain.not_before = Some(not_before);
            domain.not_after = Some(not_after);
            let now = not_before + 1340; // 1340 = 0.67*(2500 - 500)
            assert_eq!(next_pending_task(&domain, now), Some(TaskKind::Renew));
        }
    }

    fn input_task(domain: &str, kind: TaskKind) -> InputTask {
        InputTask {
            domain: domain.to_string(),
            kind,
            wildcard: None,
            canister_id: None,
            validated_canister_id: None,
        }
    }

    fn fail_task(
        state: &mut CanisterState,
        task: &ScheduledTask,
        reason: TaskFailReason,
        now: u64,
    ) {
        state
            .submit_task_result(
                TaskResult {
                    domain: task.domain.clone(),
                    outcome: TaskOutcome::Failure(reason),
                    task_id: task.id,
                    task_kind: task.kind,
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                now,
            )
            .unwrap();
    }

    /// Inserts a registered domain whose renewal becomes due at `renewal_at`
    /// (validity 10000s, so it is nearing expiration from `renewal_at + 1400`).
    fn insert_registered(state: &mut CanisterState, domain: &str, renewal_at: u64) {
        let mut entry = DomainEntry::new(None, 0);
        entry.not_before = Some(renewal_at - 6600);
        entry.not_after = Some(renewal_at + 3400);
        entry.canister_id = Some(Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap());
        state.domains.insert(domain.to_string(), entry);
        state
            .certificates
            .insert(domain.to_string(), CertificateEntry::default());
        sync_domain(state, domain);
    }

    /// Like `sync_listing`, for a single domain
    fn sync_domain(state: &mut CanisterState, domain: &str) {
        let domain = domain.to_string();
        let covered = state.certified_covers(&domain);
        if let Some(entry) = state.listing.get(&domain)
            && covered
        {
            state.unlog_change(entry.version, &domain);
        }
        match state.listed_leaf(&domain) {
            Some(leaf) => {
                let version = *state.last_change.get();
                state
                    .listing
                    .insert(domain.clone(), ListingEntry { leaf, version });
                if covered {
                    state.certified.upsert(&domain, leaf);
                    state.log_change(version, &domain, leaf);
                }
            }
            None => {
                state.listing.remove(&domain);
                if covered {
                    state.certified.remove(&domain);
                }
            }
        }
    }

    /// Brings the listing & the certified tree up to date with entries that a test wrote into
    /// the registry directly (as a migration would), without changing `last_change`
    fn sync_listing(state: &mut CanisterState) {
        // Without a recorded registry (see `start_listing_build`)
        state.start_listing_build(0);
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
    }

    /// An order budget whose limits are never reached, for tests of how tasks are dispatched
    /// beyond them
    fn unlimited_order_budget() -> OrderBudget {
        let unlimited = Rate {
            burst: u32::MAX,
            interval: 1,
        };
        OrderBudget::new(OrderLimits {
            account: unlimited,
            domain: unlimited,
            canister: unlimited,
            ..OrderLimits::default()
        })
    }

    #[test]
    fn test_renewal_scheduled_ahead_of_failing_backlog() {
        let mut state = create_test_empty_state();
        // The backlog is dispatched at once, beyond the order budget of the account, which this
        // test is not about
        state.order_budget = unlimited_order_budget();
        let start = 1000;
        // Within UNREGISTERED_DOMAIN_EXPIRATION_TIME of `start`, so the backlog is still served
        let renewal_at = 50_000;

        // A large backlog of `Issue` tasks, all queued and failing before the renewal is due
        let backlog = 200;
        for i in 0..backlog {
            state
                .try_add_task(
                    input_task(&format!("backlog-{i}.com"), TaskKind::Issue),
                    start,
                )
                .unwrap();
        }
        for _ in 0..backlog {
            let task = state.fetch_next_task(start).unwrap().unwrap();
            assert_eq!(task.kind, TaskKind::Issue);
            fail_task(&mut state, &task, TaskFailReason::RateLimited, start);
        }

        // A registered domain whose renewal becomes due afterwards jumps the whole backlog
        insert_registered(&mut state, "victim.com", renewal_at);
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);
        assert_eq!(task.domain, "victim.com");

        // The backlog is still served afterwards
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Issue);
    }

    #[test]
    fn test_one_canisters_backlog_does_not_delay_other_canisters_tasks() {
        let mut state = create_test_empty_state();
        let attacker = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let other = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let task_for = |domain: &str, canister_id| InputTask {
            validated_canister_id: Some(canister_id),
            ..input_task(domain, TaskKind::Issue)
        };
        // Each attempt taking the worker's whole task timeout
        let attempt = 6 * 60;
        let mut now = 1000;

        // Several hundred registrations for one canister (under several registrable domains,
        // see `MAX_UNISSUED_PER_DOMAIN`), all of them always timing out
        for i in 0..500 {
            let domain = format!("d{i}.attacker-{}.com", i / 100);
            state
                .try_add_task(task_for(&domain, attacker), now)
                .unwrap();
            now += 1;
        }
        for _ in 0..20 {
            let task = state.fetch_next_task(now).unwrap().unwrap();
            assert!(task.domain.contains(".attacker-"));
            now += attempt;
            fail_task(
                &mut state,
                &task,
                TaskFailReason::Timeout {
                    duration_secs: attempt,
                },
                now,
            );
        }

        // Registrations for another canister submitted afterwards wait for the backlog's turn
        // only, then take turns with it instead of waiting behind it
        state
            .try_add_task(task_for("a.other.com", other), now)
            .unwrap();
        state
            .try_add_task(task_for("b.other.com", other), now)
            .unwrap();
        let mut dispatched = Vec::new();
        for _ in 0..4 {
            let task = state.fetch_next_task(now).unwrap().unwrap();
            dispatched.push(task.domain.ends_with(".other.com"));
            now += attempt;
            fail_task(
                &mut state,
                &task,
                TaskFailReason::Timeout {
                    duration_secs: attempt,
                },
                now,
            );
        }
        assert_eq!(dispatched, [false, true, false, true]);
    }

    #[test]
    fn test_tasks_without_a_canister_share_one_turn() {
        let mut state = create_test_empty_state();
        let canister = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let mut now = 1000;

        // Tasks submitted without a validated canister (e.g. before the field existed)
        for i in 0..3 {
            state
                .try_add_task(
                    input_task(&format!("d{i}.legacy.com"), TaskKind::Issue),
                    now,
                )
                .unwrap();
            now += 1;
        }
        state
            .try_add_task(
                InputTask {
                    validated_canister_id: Some(canister),
                    ..input_task("a.other.com", TaskKind::Issue)
                },
                now,
            )
            .unwrap();

        // Once one of them is dispatched, the others wait for the canister's task
        let first = state.fetch_next_task(now).unwrap().unwrap();
        assert!(first.domain.ends_with(".legacy.com"));
        let second = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(second.domain, "a.other.com");
    }

    #[test]
    fn test_groups_take_turns_within_the_same_second() {
        let mut state = create_test_empty_state();
        let a = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let b = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let now = 1000;

        // An older backlog for `a`, then tasks for `b`
        for (domain, canister_id, created_at) in [
            ("a1.com", a, 1),
            ("a2.com", a, 2),
            ("a3.com", a, 3),
            ("b1.com", b, 10),
            ("b2.com", b, 11),
        ] {
            state
                .try_add_task(
                    InputTask {
                        validated_canister_id: Some(canister_id),
                        ..input_task(domain, TaskKind::Issue)
                    },
                    created_at,
                )
                .unwrap();
        }

        // Several workers fetching within the same second
        let dispatched: Vec<_> = (0..4)
            .map(|_| state.fetch_next_task(now).unwrap().unwrap().domain)
            .collect();
        assert_eq!(dispatched, ["a1.com", "b1.com", "a2.com", "b2.com"]);
    }

    #[test]
    fn test_removed_entries_do_not_erase_their_groups_turns() {
        let mut state = create_test_empty_state();
        let other = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let mut now = 1000;

        // Deletions of registered domains of one canister (see `insert_registered`), queued
        // after the tasks of another canister
        for i in 0..3 {
            state
                .try_add_task(
                    InputTask {
                        validated_canister_id: Some(other),
                        ..input_task(&format!("d{i}.other.com"), TaskKind::Issue)
                    },
                    now,
                )
                .unwrap();
        }
        now += 1;
        for i in 0..3 {
            let domain = format!("d{i}.deleted.com");
            insert_registered(&mut state, &domain, 1_000_000);
            state
                .try_add_task(input_task(&domain, TaskKind::Delete), now)
                .unwrap();
        }

        // Each successful deletion removes its entry, but its group's turn still counts
        let mut dispatched = Vec::new();
        for _ in 0..4 {
            now += 60;
            let task = state.fetch_next_task(now).unwrap().unwrap();
            dispatched.push(task.domain.ends_with(".deleted.com"));
            let outcome = match task.kind {
                TaskKind::Delete => TaskOutcome::Success(TaskOutput::Delete),
                _ => TaskOutcome::Failure(TaskFailReason::Timeout { duration_secs: 60 }),
            };
            state
                .submit_task_result(
                    TaskResult {
                        domain: task.domain.clone(),
                        outcome,
                        task_id: task.id,
                        task_kind: task.kind,
                        duration_secs: 1,
                        order_created: None,
                        rate_limit: None,
                    },
                    now,
                )
                .unwrap();
        }
        assert_eq!(dispatched, [false, true, false, true]);
    }

    #[test]
    fn test_new_groups_queue_behind_waiting_groups() {
        let mut state = create_test_empty_state();
        let task_for = |domain: &str, canister: u8| InputTask {
            validated_canister_id: Some(Principal::from_slice(&[canister])),
            ..input_task(domain, TaskKind::Issue)
        };

        // A backlog of one canister
        for i in 1..=3 {
            state
                .try_add_task(task_for(&format!("a{i}.com"), 0), i)
                .unwrap();
        }

        // Tasks of a new canister arriving before every fetch but the first
        let mut dispatched = Vec::new();
        for i in 1..=4 {
            let now = 10 + i;
            if i > 1 {
                state
                    .try_add_task(task_for(&format!("n{i}.com"), i as u8), now)
                    .unwrap();
            }
            dispatched.push(state.fetch_next_task(now).unwrap().unwrap().domain);
        }

        // The backlog keeps taking turns instead of waiting behind every newcomer
        assert_eq!(dispatched, ["a1.com", "a2.com", "n2.com", "a3.com"]);
    }

    #[test]
    fn test_pending_update_is_grouped_by_its_validated_canister() {
        let mut state = create_test_empty_state();
        let target = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();

        // A domain registered for another canister (see `insert_registered`), being repointed
        insert_registered(&mut state, "test.com", 1_000_000);
        state
            .try_add_task(
                InputTask {
                    validated_canister_id: Some(target),
                    ..input_task("test.com", TaskKind::Update)
                },
                1000,
            )
            .unwrap();

        let entry = state.domains.get(&"test.com".to_string()).unwrap();
        assert_eq!(task_group(&entry), TaskGroup::Canister(target));
    }

    #[test]
    fn test_update_without_validated_canister_is_grouped_by_the_confirmed_one() {
        let mut state = create_test_empty_state();
        let confirmed = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let stale = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();

        // A domain registered for `confirmed` (see `insert_registered`), whose last task was
        // validated against another canister
        insert_registered(&mut state, "test.com", 1_000_000);
        let mut entry = state.domains.get(&"test.com".to_string()).unwrap();
        entry.validated_canister_id = Some(stale);
        state.domains.insert("test.com".to_string(), entry);

        // An `Update` from a client that doesn't send the validated canister
        state
            .try_add_task(input_task("test.com", TaskKind::Update), 1000)
            .unwrap();

        let entry = state.domains.get(&"test.com".to_string()).unwrap();
        assert_eq!(task_group(&entry), TaskGroup::Canister(confirmed));
    }

    #[test]
    fn test_retried_group_rejoins_behind_waiting_groups() {
        let mut state = create_test_empty_state();
        let task_for = |domain: &str, canister: u8| InputTask {
            validated_canister_id: Some(Principal::from_slice(&[canister])),
            ..input_task(domain, TaskKind::Issue)
        };

        // A single task of one canister, queued before a backlog of another
        state.try_add_task(task_for("b1.com", 1), 1).unwrap();
        for i in 1..=3 {
            state
                .try_add_task(task_for(&format!("a{i}.com"), 0), 2)
                .unwrap();
        }
        let task = state.fetch_next_task(10).unwrap().unwrap();
        assert_eq!(task.domain, "b1.com");

        // It fails before the backlog's turn and is retried after its back-off
        fail_task(
            &mut state,
            &task,
            TaskFailReason::Timeout { duration_secs: 1 },
            11,
        );
        let mut dispatched = vec![state.fetch_next_task(12).unwrap().unwrap().domain];
        let retry_at = 11 + MIN_TASK_RETRY_DELAY.as_secs();
        for _ in 0..2 {
            dispatched.push(state.fetch_next_task(retry_at).unwrap().unwrap().domain);
        }

        // The retry waits for the turn of the backlog, which was waiting since its last one
        assert_eq!(dispatched, ["a1.com", "a2.com", "b1.com"]);
    }

    #[test]
    fn test_groups_take_turns_in_each_class() {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        let canisters = ["a", "b", "c"];

        // Three canisters, each with a backlog of renewal-critical tasks and of other ones, queued
        // in the same order in both classes
        for (i, canister) in (0..).zip(canisters) {
            for j in 0..10 {
                let renewed = format!("{canister}-renew-{j}.com");
                insert_registered(&mut state, &renewed, renewal_at);
                let mut entry = state.domains.get(&renewed).unwrap();
                entry.canister_id = Some(Principal::from_slice(canister.as_bytes()));
                state.domains.insert(renewed, entry);
                state
                    .try_add_task(
                        issue_for(&format!("{canister}-new-{j}.com"), canister.as_bytes()),
                        renewal_at - 100 + i,
                    )
                    .unwrap();
            }
        }

        // The classes take turns, and so do the canisters within each: every canister gets its
        // turns in both, however their places in each class's queue line up with the turns of
        // the classes
        let mut turns: HashMap<(String, bool), usize> = HashMap::new();
        let rounds = 3;
        let dispatches = (MAX_CONSECUTIVE_RENEWAL_DISPATCHES as usize + 1) * canisters.len();
        for _ in 0..dispatches * rounds {
            let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
            let (canister, _) = task.domain.split_once('-').unwrap();
            *turns
                .entry((canister.to_string(), task.kind == TaskKind::Renew))
                .or_default() += 1;
        }
        for canister in canisters {
            let turns = |renewal| {
                turns
                    .get(&(canister.to_string(), renewal))
                    .copied()
                    .unwrap_or_default()
            };
            assert_eq!(
                (turns(true), turns(false)),
                (MAX_CONSECUTIVE_RENEWAL_DISPATCHES as usize * rounds, rounds),
                "{canister}"
            );
        }
    }

    /// `fetch_next_task`, or the model it must agree with (see `fetch_next_task_by_scan`)
    fn fetch(state: &mut CanisterState, now: u64, scan: bool) -> Option<ScheduledTask> {
        match scan {
            false => state.fetch_next_task(now),
            true => state.fetch_next_task_with_scan(now),
        }
        .unwrap()
    }

    /// A group's tasks of each order need (see `OrderNeed`) have their own places in the queue:
    /// a group whose tasks that order nothing are dispatched while the account has no order
    /// left still gets its turns for the orders of new certificates, rather than being behind
    /// the others whenever the account has one
    #[test]
    fn test_groups_take_turns_in_each_order_class() {
        let start = 1_000_000;
        let interval = 100;
        let (a, b) = ([1], [2]);
        for scan in [false, true] {
            let mut state = create_test_empty_state();
            let unlimited = Rate {
                burst: u32::MAX,
                interval: 1,
            };
            state.order_budget = OrderBudget::new(OrderLimits {
                account: Rate { burst: 1, interval },
                domain: unlimited,
                canister: unlimited,
                ..OrderLimits::default()
            });
            // The first canister has updates of registered domains and new registrations, the
            // other only new registrations
            for i in 0..20 {
                let name = format!("u{i}.a.com");
                insert_registered(&mut state, &name, start + 10_000_000);
                let update = update_to(&name, Principal::from_slice(&a));
                state.try_add_task(update, start - 100).unwrap();
            }
            for i in 0..10 {
                for (canister, registrant) in [(&a, "a"), (&b, "b")] {
                    let name = format!("{registrant}{i}.{registrant}.com");
                    state
                        .try_add_task(issue_for(&name, canister), start - 50)
                        .unwrap();
                }
            }

            // The account has an order every `interval`, which goes to a new registration, and
            // a fetch in between finds an update
            let mut new = Vec::new();
            for round in 0..10 {
                let now = start + round * interval;
                let task = loop {
                    let task = fetch(&mut state, now, scan).unwrap();
                    if task.kind == TaskKind::Issue {
                        break task;
                    }
                };
                new.push(task.domain.chars().next().unwrap());
                let task = fetch(&mut state, now + interval / 2, scan).unwrap();
                assert_eq!(task.kind, TaskKind::Update, "{scan} {now}");
            }
            // The canisters take turns for them
            let turns = |registrant| new.iter().filter(|r| **r == registrant).count();
            assert_eq!((turns('a'), turns('b')), (5, 5), "{scan} {new:?}");
        }
    }

    /// Simulates `workers` workers that fetch tasks from `start` on, each attempt taking
    /// `attempt` seconds, and that look for a task again a minute later if there's none. At the
    /// end of each attempt, `complete` is called with the time, the task and the number of
    /// tasks dispatched so far, to submit its result. The simulation ends once it returns false.
    fn run_workers(
        state: &mut CanisterState,
        workers: u64,
        start: u64,
        attempt: u64,
        mut complete: impl FnMut(&mut CanisterState, u64, &ScheduledTask, u64) -> bool,
    ) {
        // The next event of each worker, earliest first: (time, worker) and its task if it's
        // executing one then
        let mut events: BTreeMap<(u64, u64), Option<ScheduledTask>> =
            (0..workers).map(|i| ((start, i), None)).collect();
        let mut dispatches = 0;

        while let Some(((now, worker), task)) = events.pop_first() {
            if let Some(task) = task
                && !complete(state, now, &task, dispatches)
            {
                return;
            }

            match state.fetch_next_task(now).unwrap() {
                Some(task) => {
                    dispatches += 1;
                    events.insert((now + attempt, worker), Some(task));
                }
                None => {
                    events.insert((now + 60, worker), None);
                }
            }
        }
    }

    /// Submits a successful result of an `Issue`/`Renew` `task` at `now`
    fn issue_certificate(state: &mut CanisterState, task: &ScheduledTask, now: u64) {
        state
            .submit_task_result(
                TaskResult {
                    domain: task.domain.clone(),
                    outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                        canister_id: Principal::anonymous(),
                        enc_cert: b"cert".to_vec(),
                        enc_priv_key: b"key".to_vec(),
                        not_before: now,
                        not_after: now + 90 * 24 * 3600,
                    })),
                    task_id: task.id,
                    task_kind: task.kind,
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                now,
            )
            .unwrap();
    }

    /// Always-failing renewals keep `workers` workers busy for longer than
    /// UNREGISTERED_DOMAIN_EXPIRATION_TIME with their prioritized attempts. Checks that a new
    /// registration is dispatched within a few dispatches, retried as soon as it may be, and
    /// kept, that a renewal becoming due later is served, and that the failing renewals are
    /// still retried.
    fn check_failing_renewals_do_not_starve_other_tasks(workers: u64) {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        // Each attempt taking the worker's whole task timeout
        let attempt = 6 * 60;

        // Enough always-failing renewals to keep the workers busy, as their attempts take far
        // longer than the maximum back-off, and for their prioritized attempts to last longer
        // than UNREGISTERED_DOMAIN_EXPIRATION_TIME
        let failing = 30 * workers;
        assert!(
            failing * u64::from(MAX_TASK_FAILURES) * attempt / workers
                > 2 * UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs()
        );
        for i in 0..failing {
            insert_registered(&mut state, &format!("failing-{i}.com"), renewal_at);
        }
        // A new registration, and a registration whose renewal becomes due later
        state
            .try_add_task(input_task("new.com", TaskKind::Issue), renewal_at)
            .unwrap();
        let healthy_due = renewal_at + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        insert_registered(&mut state, "healthy.com", healthy_due);

        // Dispatches that a task may have to wait for once it's waiting (renewal-critical ones
        // and the others take turns), including those already dispatched when it became ready
        let max_wait = (u64::from(MAX_CONSECUTIVE_RENEWAL_DISPATCHES) + 1) * workers;
        let mut new_attempts = Vec::new();
        let mut healthy_attempts = 0;
        let mut renewals_failed = 0;
        run_workers(
            &mut state,
            workers,
            renewal_at,
            attempt,
            |state, now, task, dispatches| {
                match task.domain.as_str() {
                    // The new registration fails once and then succeeds
                    "new.com" => {
                        new_attempts.push(dispatches);
                        if new_attempts.len() == 1 {
                            fail_task(
                                state,
                                task,
                                TaskFailReason::ValidationFailed("no".into()),
                                now,
                            );
                        } else {
                            issue_certificate(state, task, now);
                        }
                    }
                    // The other renewal fails once and then succeeds
                    "healthy.com" => {
                        assert!(now >= healthy_due);
                        healthy_attempts += 1;
                        if healthy_attempts == 1 {
                            fail_task(state, task, TaskFailReason::RateLimited, now);
                        } else {
                            issue_certificate(state, task, now);
                        }
                    }
                    _ => {
                        assert_eq!(task.kind, TaskKind::Renew);
                        assert!(task.domain.starts_with("failing-"));
                        renewals_failed += 1;
                        fail_task(
                            state,
                            task,
                            TaskFailReason::ValidationFailed("no".into()),
                            now,
                        );
                    }
                }

                // Run until the renewal of `healthy.com` is done, past the expiration window of
                // `new.com`, and as long as the failing renewals keep their priority
                assert!(now < healthy_due + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs());
                healthy_attempts < 2
            },
        );

        // The new registration was dispatched right away, and retried as soon as it was due
        // again: a turn of the other tasks takes at most a few dispatches
        assert_eq!(new_attempts.len(), 2);
        assert!(
            new_attempts[0] <= max_wait,
            "new.com waited: {new_attempts:?}"
        );
        let retry_wait = MIN_TASK_RETRY_DELAY.as_secs().div_ceil(attempt) * workers;
        assert!(
            new_attempts[1] - new_attempts[0] <= retry_wait + max_wait,
            "new.com waited: {new_attempts:?}"
        );
        // ... while the renewals kept failing with their priority
        assert!(renewals_failed > failing * 2);
        let entry = state.domains.get(&"new.com".to_string()).unwrap();
        assert!(entry.not_after.is_some());
        assert_eq!(entry.task, None);
        assert_eq!(healthy_attempts, 2);
        assert_eq!(
            state.domains.get(&"healthy.com".to_string()).unwrap().task,
            None
        );

        // Both are kept, and the failing renewals are still retried
        let now = healthy_due + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        state.cleanup_stale_domains(now, None);
        assert!(state.domains.contains_key(&"new.com".to_string()));
        assert!(state.domains.contains_key(&"healthy.com".to_string()));
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);
        assert!(task.domain.starts_with("failing-"));
    }

    #[test]
    fn test_failing_renewals_do_not_starve_other_tasks() {
        // A single worker
        check_failing_renewals_do_not_starve_other_tasks(1);
    }

    #[test]
    fn test_failing_renewals_do_not_starve_other_tasks_of_several_workers() {
        check_failing_renewals_do_not_starve_other_tasks(4);
    }

    /// An `Issue` of `domain` validated against a canister of its own
    fn issue_for(domain: &str, canister: &[u8]) -> InputTask {
        InputTask {
            validated_canister_id: Some(Principal::from_slice(canister)),
            ..input_task(domain, TaskKind::Issue)
        }
    }

    #[test]
    fn test_registration_starved_by_other_groups_is_kept() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        // A single worker, each attempt taking the worker's whole task timeout
        let attempt = 6 * 60;

        // Registrations of more canisters than the worker can attempt within the expiration
        // window, which all fail, and one of another canister queued behind them
        let others = day / attempt + 60;
        for i in 0..others {
            state
                .try_add_task(issue_for(&format!("r{i}.com"), &i.to_be_bytes()), start)
                .unwrap();
        }
        state
            .try_add_task(issue_for("new.com", b"new"), start + 1)
            .unwrap();

        let mut cleaned_up = false;
        let mut new_dispatched_at = None;
        run_workers(&mut state, 1, start, attempt, |state, now, task, _| {
            // Once its expiration window ended, the waiting registration is kept, unlike those
            // that were attempted and failed
            if now > start + 1 + day && !cleaned_up {
                cleaned_up = true;
                state.cleanup_stale_domains(now, None);
                assert!(state.domains.contains_key(&"new.com".to_string()));
                assert!(!state.domains.contains_key(&"r0.com".to_string()));
            }

            if task.domain == "new.com" {
                new_dispatched_at = Some(now - attempt);
            }
            fail_task(
                state,
                task,
                TaskFailReason::Timeout {
                    duration_secs: attempt,
                },
                now,
            );
            new_dispatched_at.is_none()
        });
        assert!(cleaned_up);

        // It was dispatched in its turn, after its window ended, and its window started anew
        let dispatched_at = new_dispatched_at.unwrap();
        assert!(dispatched_at > start + 1 + day);
        let entry = state.domains.get(&"new.com".to_string()).unwrap();
        assert_eq!(entry.created_at, dispatched_at);

        // So it's retried, and kept until its new window ends
        let retry_at = dispatched_at + attempt + MIN_TASK_RETRY_DELAY.as_secs();
        state.cleanup_stale_domains(retry_at, None);
        assert!(state.domains.contains_key(&"new.com".to_string()));
        assert!(super::next_pending_task(&entry, retry_at, state.dispatching.as_ref()).is_some());
        state.cleanup_stale_domains(dispatched_at + day, None);
        assert!(!state.domains.contains_key(&"new.com".to_string()));
    }

    #[test]
    fn test_starved_registration_expires_once_dispatches_stop() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        state.try_add_task(issue_for("a.com", b"a"), start).unwrap();
        state
            .try_add_task(issue_for("b.com", b"b"), start + 1)
            .unwrap();

        // A worker took the task of the older one shortly before the windows end
        let dispatched_at = start + day - 10;
        let task = state.fetch_next_task(dispatched_at).unwrap().unwrap();
        assert_eq!(task.domain, "a.com");

        // While tasks are being dispatched, the other is starved, and kept
        let expired = start + 1 + day;
        assert!(state.has_next_task(expired).unwrap());
        state.cleanup_stale_domains(expired, None);
        assert!(state.domains.contains_key(&"b.com".to_string()));

        // Once no task was dispatched for a lease's time, it expires as any other
        let stopped = dispatched_at + TASK_TIMEOUT.as_secs();
        assert!(!state.has_next_task(stopped).unwrap());
        assert!(state.fetch_next_task(stopped).unwrap().is_none());
        state.cleanup_stale_domains(stopped, None);
        assert_eq!(state.domains.len(), 0);
    }

    /// Runs the same random operations on two states, one dispatching tasks with
    /// `fetch_next_task`, the other with `fetch_next_task_by_scan`, which reads the whole
    /// registry. Checks that they dispatch the same tasks, and that `has_next_task` tells
    /// whether one is dispatched. The first is upgraded now and then, which indexes the tasks
    /// anew (and resets the order of the groups and the order budget, as for the other). The
    /// order budget is small, so that it holds tasks back often.
    #[test]
    fn test_indexed_dispatch_agrees_with_a_scan_of_the_registry() {
        let canisters: Vec<_> = (0..3u8).map(|i| Principal::from_slice(&[i])).collect();
        let domains: Vec<_> = (0..12).map(|i| format!("d{i}.r{}.com", i % 4)).collect();
        let limits = OrderLimits {
            account: Rate {
                burst: 2,
                interval: 1800,
            },
            domain: Rate {
                burst: 1,
                interval: 4 * 3600,
            },
            canister: Rate {
                burst: 2,
                interval: 2 * 3600,
            },
            max_shrink: 3,
            failure_decay: 24 * 3600,
        };
        let mut dispatches = 0;
        let mut renewals = 0;
        let mut upgrades = 0;
        let mut held_back_at_upgrades = 0;
        let mut held_back = 0;
        let mut gated = 0;
        let mut account_rate_limits = 0;

        for seed in 1..=25u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let memory = DefaultMemoryImpl::default();
            let mut indexed = CanisterState::new(&MemoryManager::init(memory.clone()));
            let mut scanned = create_test_empty_state();
            indexed.order_budget = OrderBudget::new(limits);
            scanned.order_budget = OrderBudget::new(limits);
            let mut now = 1_000_000;
            let mut leased: Vec<ScheduledTask> = Vec::new();
            let mut deferred = 0;

            for step in 0..600 {
                // Time goes on by seconds to hours, sometimes by a day
                now += match rng.below(10) {
                    0..=2 => 0,
                    3..=5 => rng.below(120),
                    6..=8 => rng.below(4 * 3600),
                    _ => rng.below(2 * UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs()),
                };
                let at = format!("seed {seed}, step {step}, now {now}");
                let domain = domains[rng.below(domains.len() as u64) as usize].clone();

                match rng.below(13) {
                    0..=2 => {
                        let kind = rng.pick(&[
                            TaskKind::Issue,
                            TaskKind::Issue,
                            TaskKind::Update,
                            TaskKind::Delete,
                            TaskKind::Renew,
                        ]);
                        let task = InputTask {
                            domain,
                            kind,
                            wildcard: None,
                            canister_id: (rng.below(10) == 0).then(|| rng.pick(&canisters)),
                            validated_canister_id: (rng.below(4) > 0).then(|| rng.pick(&canisters)),
                        };
                        let a = indexed.try_add_task(task.clone(), now);
                        let b = scanned.try_add_task(task, now);
                        assert_eq!(format!("{a:?}"), format!("{b:?}"), "{at}");
                    }
                    3..=6 => {
                        let deferred = |state: &CanisterState| {
                            state
                                .domains
                                .iter()
                                .filter(|entry| entry.value().deferred_until.is_some())
                                .count()
                        };
                        let deferred_before = deferred(&indexed);
                        let has_next_task = indexed.has_next_task(now).unwrap();
                        let waiting = indexed.domains.tasks().sizes().1;
                        let a = indexed.fetch_next_task(now).unwrap();
                        let b = scanned.fetch_next_task_with_scan(now).unwrap();
                        assert_eq!(a, b, "{at}");
                        if a.is_some() {
                            assert!(has_next_task, "{at}");
                        } else if has_next_task {
                            // It held tasks back for their registrants' budgets, or created
                            // renewals that can't be dispatched now: nothing is left to do
                            assert!(!indexed.has_next_task(now).unwrap(), "{at}");
                        } else if waiting > 0 {
                            gated += 1;
                        }
                        held_back += usize::from(deferred(&indexed) > deferred_before);
                        if let Some(task) = a {
                            dispatches += 1;
                            renewals += usize::from(task.kind == TaskKind::Renew);
                            leased.push(task);
                        }
                    }
                    // Results, also late ones, and some never come
                    7..=9 if !leased.is_empty() => {
                        let task = leased.swap_remove(rng.below(leased.len() as u64) as usize);
                        let order_created = rng.pick(&[None, Some(false), Some(true), Some(true)]);
                        let rate_limit = (rng.below(2) == 0).then(|| RateLimit {
                            account_wide: rng.below(2) == 0,
                            retry_at: (rng.below(4) > 0).then(|| now + rng.below(8 * 3600)),
                        });
                        let outcome = match (rng.below(6), task.kind) {
                            (0, _) => continue,
                            (1 | 2, TaskKind::Issue | TaskKind::Renew) => {
                                TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                                    canister_id: rng.pick(&canisters),
                                    enc_cert: b"cert".to_vec(),
                                    enc_priv_key: b"key".to_vec(),
                                    not_before: now,
                                    not_after: now + 1000 + rng.below(300_000),
                                }))
                            }
                            (1 | 2, TaskKind::Update) => {
                                TaskOutcome::Success(TaskOutput::Update(rng.pick(&canisters)))
                            }
                            (1 | 2, TaskKind::Delete) => TaskOutcome::Success(TaskOutput::Delete),
                            (3, _) => TaskOutcome::Failure(TaskFailReason::RateLimited),
                            (4, _) => {
                                TaskOutcome::Failure(TaskFailReason::Timeout { duration_secs: 60 })
                            }
                            _ => {
                                TaskOutcome::Failure(TaskFailReason::ValidationFailed("no".into()))
                            }
                        };
                        account_rate_limits += usize::from(
                            matches!(outcome, TaskOutcome::Failure(TaskFailReason::RateLimited))
                                && rate_limit.as_ref().is_some_and(|limit| limit.account_wide),
                        );
                        let result = TaskResult {
                            domain: task.domain.clone(),
                            outcome,
                            task_id: task.id,
                            task_kind: task.kind,
                            duration_secs: 1,
                            order_created,
                            rate_limit,
                        };
                        let a = indexed.submit_task_result(result.clone(), now);
                        let b = scanned.submit_task_result(result, now);
                        assert_eq!(format!("{a:?}"), format!("{b:?}"), "{at}");
                    }
                    // A registered domain, whose renewal is due at some point
                    10 if !indexed.domains.contains_key(&domain) => {
                        let mut entry = DomainEntry::new(None, now);
                        entry.canister_id = Some(rng.pick(&canisters));
                        entry.not_before = Some(now - rng.below(100_000));
                        entry.not_after = Some(entry.not_before.unwrap() + 1 + rng.below(300_000));
                        for state in [&mut indexed, &mut scanned] {
                            state.domains.insert(domain.clone(), entry.clone());
                            state
                                .certificates
                                .insert(domain.clone(), CertificateEntry::default());
                        }
                    }
                    11 => {
                        indexed.cleanup_stale_domains(now, None);
                        scanned.cleanup_stale_domains(now, None);
                    }
                    _ if rng.below(4) == 0 => {
                        // Rebuilding the index resets its counter: add up its deferrals so far
                        deferred += indexed.domains.tasks().deferred;
                        indexed = CanisterState::new(&MemoryManager::init(memory.clone()));
                        indexed.order_budget = OrderBudget::new(limits);
                        held_back_at_upgrades += indexed.domains.held_back_at_load.len();
                        // Which finds the tasks that the order budget held back
                        scanned.domains.index();
                        scanned.group_queue = GroupQueue::default();
                        scanned.consecutive_renewal_dispatches = 0;
                        scanned.dispatching = None;
                        scanned.order_budget = OrderBudget::new(limits);
                        upgrades += 1;
                    }
                    _ => {}
                }
            }

            let entries = |state: &CanisterState| {
                state
                    .domains
                    .iter()
                    .map(|entry| (entry.key().clone(), entry.value()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(entries(&indexed), entries(&scanned), "seed {seed}");
            // The index never disagreed with the registry (see `TaskIndex::defer`), also
            // before an upgrade
            deferred += indexed.domains.tasks().deferred;
            assert_eq!(deferred, 0, "seed {seed}");
        }

        // The runs dispatched many tasks, renewals among them, and held many back
        assert!(dispatches > 2_000, "{dispatches} dispatches");
        assert!(renewals > 200, "{renewals} renewals");
        assert!(upgrades > 100, "{upgrades} upgrades");
        assert!(
            held_back_at_upgrades > 20,
            "{held_back_at_upgrades} tasks held back at upgrades"
        );
        assert!(held_back > 40, "{held_back} fetches held tasks back");
        assert!(
            gated > 5,
            "{gated} fetches found only tasks they can't dispatch"
        );
        assert!(
            account_rate_limits > 100,
            "{account_rate_limits} rate limits"
        );
    }

    /// Submits the result of `task` with `outcome`, as a worker that tells whether the attempt
    /// created an order and which rate limit the CA answered with
    fn submit_order_result(
        state: &mut CanisterState,
        task: &ScheduledTask,
        outcome: TaskOutcome,
        order_created: Option<bool>,
        rate_limit: Option<RateLimit>,
        now: u64,
    ) {
        state
            .submit_task_result(
                TaskResult {
                    domain: task.domain.clone(),
                    outcome,
                    task_id: task.id,
                    task_kind: task.kind,
                    duration_secs: 1,
                    order_created,
                    rate_limit,
                },
                now,
            )
            .unwrap();
    }

    fn issued(now: u64) -> TaskOutcome {
        TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
            canister_id: Principal::anonymous(),
            enc_cert: b"cert".to_vec(),
            enc_priv_key: b"key".to_vec(),
            not_before: now,
            not_after: now + 90 * 24 * 3600,
        }))
    }

    fn refused_by_the_ca() -> TaskOutcome {
        TaskOutcome::Failure(TaskFailReason::GenericFailure(
            "CAA record prevents issuance".into(),
        ))
    }

    fn account_rate_limit(retry_at: u64) -> Option<RateLimit> {
        Some(RateLimit {
            account_wide: true,
            retry_at: Some(retry_at),
        })
    }

    /// One registrant (one canister, three registrable domains) keeps submitting names that
    /// the CA always refuses, again as soon as they are given up on. Another tenant's new
    /// registration and a renewal that becomes due still get their orders right away, and the
    /// first registrant's orders stay within its budget, which its failures shrink.
    #[test]
    fn test_failing_registrant_keeps_within_its_order_budget() {
        let mut state = create_test_empty_state();
        let limits = OrderLimits::default();
        let start = 1_000_000;
        let day = 24 * 3600;
        let attacker = [0xa];
        let names: Vec<_> = (0..3)
            .flat_map(|d| {
                (0..MAX_UNISSUED_PER_DOMAIN).map(move |i| format!("x{i}.attacker{d}.com"))
            })
            .collect();
        let honest_at = start + 7 * 3600;
        let renewal_at = start + 13 * 3600;
        insert_registered(&mut state, "renewed.com", renewal_at);
        let (mut attacker_orders, mut honest_dispatched, mut renewal_dispatched) = (0, None, None);

        // Workers fetch a task every 10 seconds, and complete it right away
        let mut now = start;
        while now < start + day {
            if (now - start) % 3600 == 0 {
                for name in &names {
                    let _ = state.try_add_task(issue_for(name, &attacker), now);
                }
            }
            if now == honest_at {
                state
                    .try_add_task(issue_for("www.honest.com", &[0xb]), now)
                    .unwrap();
            }

            while let Some(task) = state.fetch_next_task(now).unwrap() {
                match task.domain.as_str() {
                    "www.honest.com" => {
                        honest_dispatched.get_or_insert(now);
                        submit_order_result(&mut state, &task, issued(now), Some(true), None, now);
                    }
                    "renewed.com" => {
                        renewal_dispatched.get_or_insert(now);
                        submit_order_result(&mut state, &task, issued(now), Some(true), None, now);
                    }
                    _ => {
                        attacker_orders += 1;
                        let outcome = refused_by_the_ca();
                        submit_order_result(&mut state, &task, outcome, Some(true), None, now);
                    }
                }
            }
            now += 10;
        }

        // The other tenants got their orders as soon as they were due
        assert_eq!(honest_dispatched, Some(honest_at));
        assert_eq!(renewal_dispatched, Some(renewal_at));
        // The registrant got fewer orders than its budgets allow without failures (that of its
        // canister, and those of its registrable domains), and a small share of the account's
        let allowed = |rate: Rate| u64::from(rate.burst) + day / rate.interval;
        let bound = allowed(limits.canister).min(3 * allowed(limits.domain));
        assert!(attacker_orders < bound / 4, "{attacker_orders} of {bound}");
        assert!(
            attacker_orders < allowed(limits.account) / 20,
            "{attacker_orders}"
        );
        // The index never disagreed with the registry
        assert_eq!(state.domains.tasks().deferred, 0);
    }

    /// Attempts that create no order (e.g. as validation fails before it) don't take from the
    /// order budget of their registrant
    #[test]
    fn test_attempts_without_orders_keep_the_order_budget() {
        let mut state = create_test_empty_state();
        let now = 1_000_000;
        let burst = OrderLimits::default().domain.burst;
        for i in 0..2 * burst {
            state
                .try_add_task(issue_for(&format!("x{i}.example.com"), &[1]), now)
                .unwrap();
        }

        // Twice the burst of the registrable domain, with failures before the order
        for i in 0..2 * burst {
            let task = state.fetch_next_task(now).unwrap().unwrap();
            let (outcome, order_created) = match i % 2 {
                0 => (
                    TaskOutcome::Failure(TaskFailReason::ValidationFailed("no CNAME".into())),
                    None,
                ),
                _ => (refused_by_the_ca(), Some(false)),
            };
            submit_order_result(&mut state, &task, outcome, order_created, None, now);
        }
        state
            .try_add_task(issue_for("y.example.com", &[1]), now)
            .unwrap();
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.domain, "y.example.com");

        // Orders, which take from it
        let mut state = create_test_empty_state();
        for i in 0..2 * burst {
            state
                .try_add_task(issue_for(&format!("x{i}.example.com"), &[1]), now)
                .unwrap();
        }
        for _ in 0..burst {
            let task = state.fetch_next_task(now).unwrap().unwrap();
            submit_order_result(&mut state, &task, issued(now), Some(true), None, now);
        }
        assert_eq!(state.fetch_next_task(now).unwrap(), None);
        assert!(!state.has_next_task(now).unwrap());
        // Held back until the budget allows another order, one after the other
        let interval = OrderLimits::default().domain.interval;
        let mut held_back: Vec<_> = state
            .domains
            .iter()
            .filter_map(|entry| entry.value().deferred_until)
            .collect();
        held_back.sort();
        let expected: Vec<_> = (1..=u64::from(burst)).map(|i| now + i * interval).collect();
        assert_eq!(held_back, expected);
        for at in expected {
            assert_eq!(state.fetch_next_task(at - 1).unwrap(), None);
            assert!(!state.has_next_task(at - 1).unwrap());
            assert!(state.has_next_task(at).unwrap());
            let task = state.fetch_next_task(at).unwrap().unwrap();
            submit_order_result(&mut state, &task, issued(at), Some(true), None, at);
            assert_eq!(state.fetch_next_task(at).unwrap(), None);
        }
    }

    /// A call of `fetch_next_task` holds back at most `MAX_HELD_BACK_PER_FETCH` tasks for their
    /// registrants' budgets, each until a time of its own, so that the next tasks are dispatched
    /// in the next calls. Holding a task back is its group's turn: the other groups' tasks
    /// don't wait for all tasks of a group without budget to be held back.
    #[test]
    fn test_held_back_tasks_are_bounded_per_fetch() {
        let mut state = create_test_empty_state();
        let interval = 60;
        let unlimited = Rate {
            burst: u32::MAX,
            interval: 1,
        };
        state.order_budget = OrderBudget::new(OrderLimits {
            canister: Rate { burst: 1, interval },
            domain: unlimited,
            account: unlimited,
            ..OrderLimits::default()
        });
        let now = 1_000_000;
        let held = MAX_HELD_BACK_PER_FETCH + 50;
        for i in 0..=held {
            let name = format!("x{i:03}.d{}.com", i % 3);
            state.try_add_task(issue_for(&name, &[1]), now).unwrap();
        }
        state
            .try_add_task(issue_for("www.other.com", &[2]), now + 1)
            .unwrap();

        // One within the budget of the canister, and the other group's turn
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert!(task.domain.starts_with("x000."));
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.domain, "www.other.com");
        state
            .try_add_task(issue_for("www.third.com", &[3]), now)
            .unwrap();
        let held_back = |state: &CanisterState| {
            let mut times: Vec<_> = state
                .domains
                .iter()
                .filter_map(|entry| entry.value().deferred_until)
                .collect();
            times.sort();
            times
        };

        // The next call holds back one, which was its group's turn, then dispatches the next
        // group's task
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.domain, "www.third.com");
        assert_eq!(held_back(&state), [now + interval]);

        // Then a call that holds back as many as it may
        assert_eq!(state.fetch_next_task(now).unwrap(), None);
        let expected: Vec<_> = (1..=MAX_HELD_BACK_PER_FETCH as u64 + 1)
            .map(|i| now + i * interval)
            .collect();
        assert_eq!(held_back(&state), expected);

        // The next call holds back the others
        assert_eq!(state.fetch_next_task(now).unwrap(), None);
        let expected: Vec<_> = (1..=held as u64).map(|i| now + i * interval).collect();
        assert_eq!(held_back(&state), expected);

        assert!(!state.has_next_task(now).unwrap());
        assert_eq!(state.fetch_next_task(now + interval - 1).unwrap(), None);
        let task = state.fetch_next_task(now + interval).unwrap().unwrap();
        assert_eq!(
            state.domains.get(&task.domain).unwrap().deferred_until,
            None
        );
        assert_eq!(state.domains.tasks().deferred, 0);
    }

    /// Tasks held back for their registrants' budgets don't keep the other kind of tasks
    /// (renewal-critical or not) waiting: a call that held back as many as it may dispatches
    /// one of the other kind. Holding a task back isn't a dispatch: the other tasks keep their
    /// turns after it, so the renewals don't take them either. The index and the scan agree.
    #[test]
    fn test_held_back_tasks_dont_keep_renewals_waiting() {
        let fetches: [fn(&mut CanisterState, UtcTimestamp) -> FetchTaskResult; 2] = [
            CanisterState::fetch_next_task,
            CanisterState::fetch_next_task_with_scan,
        ];
        for fetch in fetches {
            let mut state = create_test_empty_state();
            let unlimited = Rate {
                burst: u32::MAX,
                interval: 1,
            };
            state.order_budget = OrderBudget::new(OrderLimits {
                canister: Rate {
                    burst: 1,
                    interval: 60,
                },
                domain: unlimited,
                account: unlimited,
                ..OrderLimits::default()
            });
            let now = 1_000_000;
            for i in 0..6 {
                insert_registered(&mut state, &format!("r{i}.com"), now);
            }
            let held = MAX_HELD_BACK_PER_FETCH + 50;
            for i in 0..=held {
                let name = format!("x{i:03}.d{}.com", i % 3);
                state.try_add_task(issue_for(&name, &[1]), now).unwrap();
            }
            let next = |state: &mut CanisterState| {
                fetch(state, now).unwrap().map(|task| match task.kind {
                    TaskKind::Renew => "renewal".to_string(),
                    _ => task.domain,
                })
            };
            let held_back = |state: &CanisterState| {
                state
                    .domains
                    .iter()
                    .filter(|entry| entry.value().deferred_until.is_some())
                    .count()
            };

            // Two renewals, the one task within the budget of the canister, and two renewals
            let dispatched: Vec<_> = (0..5).map(|_| next(&mut state)).collect();
            let expected = ["renewal", "renewal", "x000.d0.com", "renewal", "renewal"];
            assert_eq!(dispatched, expected.map(|task| Some(task.to_string())));
            let renewal = Some("renewal".to_string());

            // Then the other tasks' turn: the call holds back as many as it may, and
            // dispatches a renewal
            assert_eq!(next(&mut state), renewal);
            assert_eq!(held_back(&state), MAX_HELD_BACK_PER_FETCH);

            // That wasn't their turn: the next call holds back one more, which is its group's
            // turn, and dispatches another group's task, before the renewals
            state
                .try_add_task(issue_for("www.other.com", &[2]), now)
                .unwrap();
            assert_eq!(next(&mut state), Some("www.other.com".to_string()));
            assert_eq!(held_back(&state), MAX_HELD_BACK_PER_FETCH + 1);
            assert_eq!(next(&mut state), renewal);

            // The others are held back, and nothing is left
            assert_eq!(next(&mut state), None);
            assert_eq!(held_back(&state), held);
            assert_eq!(state.domains.tasks().deferred, 0);
        }
    }

    /// Whichever kind of tasks (renewal-critical or not) a call holds back, and however many of
    /// them are waiting (one less than, as many as, or one more than `MAX_HELD_BACK_PER_FETCH`),
    /// it dispatches a task of the other kind that is waiting: also when the last task it may
    /// hold back is the last of its kind waiting. The index and the scan agree.
    #[test]
    fn test_held_back_tasks_up_to_the_cap_dont_keep_the_other_kind_waiting() {
        let fetches: [fn(&mut CanisterState, UtcTimestamp) -> FetchTaskResult; 2] = [
            CanisterState::fetch_next_task,
            CanisterState::fetch_next_task_with_scan,
        ];
        let now = 1_000_000;
        let unlimited = Rate {
            burst: u32::MAX,
            interval: 1,
        };
        // One order per minute for each canister
        let order_budget = || {
            OrderBudget::new(OrderLimits {
                canister: Rate {
                    burst: 1,
                    interval: 60,
                },
                domain: unlimited,
                account: unlimited,
                ..OrderLimits::default()
            })
        };
        let held_back = |state: &CanisterState| {
            state
                .domains
                .iter()
                .filter(|entry| entry.value().deferred_until.is_some())
                .count()
        };
        let renewal = || Some("renewal".to_string());

        for fetch in fetches {
            let next = |state: &mut CanisterState| {
                fetch(state, now).unwrap().map(|task| match task.kind {
                    TaskKind::Renew => "renewal".to_string(),
                    _ => task.domain,
                })
            };
            for held in [
                MAX_HELD_BACK_PER_FETCH - 1,
                MAX_HELD_BACK_PER_FETCH,
                MAX_HELD_BACK_PER_FETCH + 1,
            ] {
                // Other tasks held back, while renewals wait: after two renewals, the one task
                // within the budget of the canister, and two renewals, it's the other tasks'
                // turn
                let mut state = create_test_empty_state();
                state.order_budget = order_budget();
                for i in 0..6 {
                    insert_registered(&mut state, &format!("r{i}.com"), now);
                }
                for i in 0..=held {
                    let name = format!("x{i:03}.d{}.com", i % 3);
                    state.try_add_task(issue_for(&name, &[1]), now).unwrap();
                }
                let dispatched: Vec<_> = (0..5).map(|_| next(&mut state)).collect();
                let expected = ["renewal", "renewal", "x000.d0.com", "renewal", "renewal"];
                assert_eq!(dispatched, expected.map(|task| Some(task.to_string())));
                // The call holds back as many as it may, and dispatches a renewal
                assert_eq!(next(&mut state), renewal(), "{held}");
                assert_eq!(held_back(&state), held.min(MAX_HELD_BACK_PER_FETCH));
                // The next one holds back the one left, if any, and dispatches the last renewal
                assert_eq!(next(&mut state), renewal(), "{held}");
                assert_eq!(held_back(&state), held);
                assert_eq!(next(&mut state), None, "{held}");
                assert_eq!(state.domains.tasks().deferred, 0);

                // Renewal-critical tasks held back (`Issue`s of names whose certificates are due
                // for renewal), while other tasks wait (of canisters with orders left)
                let mut state = create_test_empty_state();
                state.order_budget = order_budget();
                for i in 0..=held {
                    let name = format!("c{i:03}.com");
                    insert_registered(&mut state, &name, now);
                    let mut entry = state.domains.get(&name).unwrap();
                    entry.task = Some(TaskKind::Issue);
                    entry.task_created_at = Some(now);
                    entry.validated_canister_id = Some(Principal::from_slice(&[1]));
                    state.put_domain(name, entry);
                }
                for (name, canister) in [("www.a.com", 2), ("www.b.com", 3)] {
                    state
                        .try_add_task(issue_for(name, &[canister]), now)
                        .unwrap();
                }
                // The one within the budget of the canister, then a call that holds back as many
                // as it may, and dispatches another task
                assert_eq!(next(&mut state), Some("c000.com".to_string()), "{held}");
                assert_eq!(next(&mut state), Some("www.a.com".to_string()), "{held}");
                assert_eq!(held_back(&state), held.min(MAX_HELD_BACK_PER_FETCH));
                // The next one holds back the one left, if any, and dispatches the other task
                assert_eq!(next(&mut state), Some("www.b.com".to_string()), "{held}");
                assert_eq!(held_back(&state), held);
                assert_eq!(next(&mut state), None, "{held}");
                assert_eq!(state.domains.tasks().deferred, 0);
            }
        }
    }

    /// After the CA rate-limited the whole account, no task that would order a new certificate
    /// is dispatched until the time it said, while renewals and other tasks are. The task that
    /// got the answer isn't blamed for it, however often that happens.
    #[test]
    fn test_account_rate_limit_pauses_new_orders() {
        let mut state = create_test_empty_state();
        let start = 1_000_000;
        let renewal_at = start + 100;
        insert_registered(&mut state, "renewed.com", renewal_at);
        for i in 0..5 {
            state
                .try_add_task(issue_for(&format!("x{i}.other.com"), &[1]), start)
                .unwrap();
        }
        state
            .try_add_task(issue_for("www.honest.com", &[2]), start)
            .unwrap();

        // Dispatches tasks until that of `domain`, completing the others
        let dispatch = |state: &mut CanisterState, now: &mut u64, domain: &str| loop {
            match state.fetch_next_task(*now).unwrap() {
                Some(task) if task.domain == domain => return task,
                Some(task) => {
                    let outcome = match task.kind {
                        TaskKind::Renew => issued(*now),
                        _ => refused_by_the_ca(),
                    };
                    submit_order_result(state, &task, outcome, Some(true), None, *now);
                }
                None => *now += 10,
            }
        };

        // The CA rate-limits the honest registration's order, for longer than its retries would
        // last if they counted
        let mut now = start;
        for _ in 0..3 * MAX_TASK_FAILURES {
            let task = dispatch(&mut state, &mut now, "www.honest.com");
            let retry_at = now + 600;
            let rate_limited = TaskOutcome::Failure(TaskFailReason::RateLimited);
            let limit = account_rate_limit(retry_at);
            submit_order_result(&mut state, &task, rate_limited, Some(false), limit, now);

            // No new certificate is ordered until then, but the renewal is
            while now < retry_at {
                if let Some(task) = state.fetch_next_task(now).unwrap() {
                    assert_eq!(task.domain, "renewed.com", "{now}");
                    assert!(now >= renewal_at);
                    submit_order_result(&mut state, &task, issued(now), Some(true), None, now);
                }
                assert!(!state.has_next_task(now).unwrap(), "{now}");
                now += 10;
            }
            now = retry_at;
        }

        // Still there, without counting the rate limits as failures of the task
        let entry = state.domains.get(&"www.honest.com".to_string()).unwrap();
        assert_eq!(entry.task, Some(TaskKind::Issue));
        assert_eq!(entry.taken_at, None);
        assert_eq!(
            (entry.failures_count, entry.rate_limit_failures_count),
            (0, 0)
        );
        assert_eq!(entry.last_failure_reason, Some(TaskFailReason::RateLimited));
        let task = dispatch(&mut state, &mut now, "www.honest.com");
        submit_order_result(&mut state, &task, issued(now), Some(true), None, now);
        let status = state
            .get_domain_status("www.honest.com".into(), now)
            .unwrap()
            .unwrap();
        assert_eq!(status.status, RegistrationStatus::Registered);
    }

    /// If the CA rate-limits a renewal for the whole account (i.e. it doesn't exempt
    /// renewals), no orders at all are dispatched until the time it said, and the queued
    /// renewals are dispatched first then
    #[test]
    fn test_account_rate_limit_of_a_renewal_pauses_all_orders() {
        let mut state = create_test_empty_state();
        let now = 1_000_000;
        insert_registered(&mut state, "a.renewed.com", now);
        insert_registered(&mut state, "b.renewed.com", now + 10);
        state
            .try_add_task(issue_for("www.new.com", &[2]), now)
            .unwrap();
        state
            .order_budget
            .pause(OrderNeed::New, Some(now + 30), now);

        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.domain, "a.renewed.com");
        let rate_limited = TaskOutcome::Failure(TaskFailReason::RateLimited);
        let limit = account_rate_limit(now + 600);
        submit_order_result(&mut state, &task, rate_limited, Some(false), limit, now);

        // Not even the other renewal, nor an update
        state.domains.insert("updated.com".into(), {
            let mut entry = state.domains.get(&"a.renewed.com".to_string()).unwrap();
            entry.task = Some(TaskKind::Update);
            entry.task_created_at = Some(now);
            entry.not_before = Some(now);
            entry.not_after = Some(now + 100_000);
            entry
        });
        let task = state.fetch_next_task(now + 20).unwrap().unwrap();
        assert_eq!(task.domain, "updated.com");
        for at in [now + 20, now + 599] {
            assert_eq!(state.fetch_next_task(at).unwrap(), None);
            assert!(!state.has_next_task(at).unwrap());
        }

        // Then, the renewals first
        let first = state.fetch_next_task(now + 600).unwrap().unwrap();
        let second = state.fetch_next_task(now + 600).unwrap().unwrap();
        let third = state.fetch_next_task(now + 600).unwrap().unwrap();
        assert_eq!(
            [first.kind, second.kind, third.kind],
            [TaskKind::Renew, TaskKind::Renew, TaskKind::Issue]
        );
    }

    /// A rate limit of the whole account gives the registrant's order back only if the attempt
    /// created none: the CA may answer one after it created the order
    #[test]
    fn test_account_rate_limits_give_back_only_orders_not_created() {
        let now = 1_000_000;
        let unlimited = Rate {
            burst: u32::MAX,
            interval: 1,
        };
        for (order_created, given_back) in [(Some(false), true), (Some(true), false), (None, false)]
        {
            let mut state = create_test_empty_state();
            state.order_budget = OrderBudget::new(OrderLimits {
                domain: Rate {
                    burst: 1,
                    interval: 24 * 3600,
                },
                canister: unlimited,
                account: unlimited,
                ..OrderLimits::default()
            });
            for name in ["x.example.com", "y.example.com"] {
                state.try_add_task(issue_for(name, &[1]), now).unwrap();
            }

            let task = state.fetch_next_task(now).unwrap().unwrap();
            let rate_limited = TaskOutcome::Failure(TaskFailReason::RateLimited);
            let limit = account_rate_limit(now + 60);
            submit_order_result(&mut state, &task, rate_limited, order_created, limit, now);

            // After the pause, a registration of the registrable domain goes only if its order
            // was given back
            let task = state.fetch_next_task(now + 60).unwrap();
            assert_eq!(task.is_some(), given_back, "{order_created:?}");
        }
    }

    /// Orders that the CA refused are retried on a longer schedule, and a new registration is
    /// given up on after `MAX_ORDER_FAILURES` of them. Renewals keep being retried.
    #[test]
    fn test_orders_refused_by_the_ca_back_off() {
        let mut state = create_test_empty_state();
        // The budget of the registrant would hold it back even longer, see
        // `test_failing_registrant_keeps_within_its_order_budget`
        state.order_budget = unlimited_order_budget();
        let start = 1_000_000;
        state
            .try_add_task(issue_for("x.example.com", &[1]), start)
            .unwrap();

        let mut now = start;
        let mut retries = Vec::new();
        loop {
            let Some(task) = state.fetch_next_task(now).unwrap() else {
                if !state.has_next_task(now).unwrap()
                    && state
                        .domains
                        .get(&"x.example.com".to_string())
                        .unwrap()
                        .task
                        .is_none()
                {
                    break;
                }
                now += 10;
                continue;
            };
            retries.push(now);
            submit_order_result(
                &mut state,
                &task,
                refused_by_the_ca(),
                Some(true),
                None,
                now,
            );
        }
        assert_eq!(retries.len(), MAX_ORDER_FAILURES as usize);
        let delays: Vec<_> = retries.windows(2).map(|w| w[1] - w[0]).collect();
        let order_delay = ORDER_RETRY_DELAY.as_secs();
        assert_eq!(
            delays,
            [
                order_delay,
                2 * order_delay,
                4 * order_delay,
                8 * order_delay
            ]
        );

        // A renewal backs off up to `MAX_ORDER_RETRY_DELAY`, and isn't given up on
        let mut state = create_test_empty_state();
        insert_registered(&mut state, "renewed.com", start);
        let mut now = start;
        for i in 0..30 {
            let task = state.fetch_next_task(now).unwrap().unwrap();
            assert_eq!(task.kind, TaskKind::Renew);
            submit_order_result(
                &mut state,
                &task,
                refused_by_the_ca(),
                Some(true),
                None,
                now,
            );
            let delay =
                (ORDER_RETRY_DELAY.as_secs() << i.min(16)).min(MAX_ORDER_RETRY_DELAY.as_secs());
            assert_eq!(state.fetch_next_task(now + delay - 1).unwrap(), None);
            now += delay;
        }

        // Failures from workers that don't tell whether an order was created are retried as
        // before
        let mut state = create_test_empty_state();
        state
            .try_add_task(issue_for("x.example.com", &[1]), start)
            .unwrap();
        let task = state.fetch_next_task(start).unwrap().unwrap();
        submit_order_result(&mut state, &task, refused_by_the_ca(), None, None, start);
        let retry_at = start + MIN_TASK_RETRY_DELAY.as_secs();
        assert_eq!(state.fetch_next_task(retry_at - 1).unwrap(), None);
        assert!(state.fetch_next_task(retry_at).unwrap().is_some());
    }

    /// A name that the CA rate-limited isn't ordered again before the time it said (bounded)
    #[test]
    fn test_rate_limited_names_wait_for_the_retry_time() {
        let mut state = create_test_empty_state();
        let now = 1_000_000;
        state
            .try_add_task(issue_for("x.example.com", &[1]), now)
            .unwrap();
        let rate_limited = TaskOutcome::Failure(TaskFailReason::RateLimited);
        for (retry_at, expected) in [
            (now + 7200, now + 7200),
            (u64::MAX, now + 7200 + MAX_RATE_LIMIT_DEFERRAL.as_secs()),
        ] {
            let at = state.domains.get(&"x.example.com".to_string()).unwrap();
            let at = at.deferred_until.unwrap_or(now);
            let task = state.fetch_next_task(at).unwrap().unwrap();
            let limit = Some(RateLimit {
                account_wide: false,
                retry_at: Some(retry_at),
            });
            submit_order_result(
                &mut state,
                &task,
                rate_limited.clone(),
                Some(false),
                limit,
                at,
            );
            assert_eq!(state.fetch_next_task(expected - 1).unwrap(), None);
            assert!(!state.has_next_task(expected - 1).unwrap());
            let entry = state.domains.get(&"x.example.com".to_string()).unwrap();
            assert_eq!(entry.deferred_until, Some(expected));
            assert_eq!(
                entry.rate_limit_failures_count as usize,
                1 + usize::from(retry_at == u64::MAX)
            );
        }
    }

    /// A registration that the CA rate-limited near its expiration is kept until it's tried
    /// again, also if the back-off of the orders that the CA failed ends after the retry time
    #[test]
    fn test_rate_limited_names_are_kept_through_their_back_off() {
        let mut state = create_test_empty_state();
        state.order_budget = unlimited_order_budget();
        let start = 1_000_000;
        let name = "x.example.com".to_string();
        state.try_add_task(issue_for(&name, &[1]), start).unwrap();

        // Orders that the CA failed, up to one less than it's given up after
        let mut now = start;
        for _ in 1..MAX_ORDER_FAILURES {
            let task = state.fetch_next_task(now).unwrap().unwrap();
            submit_order_result(
                &mut state,
                &task,
                refused_by_the_ca(),
                Some(true),
                None,
                now,
            );
            let entry = state.domains.get(&name).unwrap();
            now = entry.last_fail_time.unwrap() + retry_delay(&entry);
        }

        // Then a rate limit of its names shortly before it expires, until shortly after
        let now = start + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs() - 600;
        let task = state.fetch_next_task(now).unwrap().unwrap();
        let limit = Some(RateLimit {
            account_wide: false,
            retry_at: Some(now + 60),
        });
        let rate_limited = TaskOutcome::Failure(TaskFailReason::RateLimited);
        submit_order_result(&mut state, &task, rate_limited, Some(false), limit, now);

        // It's tried again after its back-off, which ends more than `RATE_LIMITED_RETRY_WINDOW`
        // after the retry time, and kept until `RATE_LIMITED_RETRY_WINDOW` after that
        let entry = state.domains.get(&name).unwrap();
        let retry_at = now + retry_delay(&entry);
        assert!(retry_at > now + 60 + RATE_LIMITED_RETRY_WINDOW.as_secs());
        assert_eq!(
            registration_expires_at(&entry),
            retry_at + RATE_LIMITED_RETRY_WINDOW.as_secs()
        );
        assert_eq!(state.fetch_next_task(retry_at - 1).unwrap(), None);
        state.cleanup_stale_domains(retry_at, None);
        assert!(state.domains.get(&name).is_some());
        let task = state.fetch_next_task(retry_at).unwrap().unwrap();
        assert_eq!(task.domain, name);
    }

    /// `count` pending `Issue` tasks, each of its own canister, the older the higher its number
    fn add_issues_of_own_canisters(state: &mut CanisterState, count: u8, now: UtcTimestamp) {
        for i in 0..count {
            state
                .try_add_task(issue_for(&format!("d{i}.com"), &[i]), now - u64::from(i))
                .unwrap();
        }
    }

    /// Groups that join the queue at once are placed within the instructions given, in the
    /// order of their oldest tasks, and the next calls place the others without them being
    /// touched again. One that stops waiting before its turn isn't placed. The groups touched
    /// that a call doesn't get to are left in the index for the next ones.
    #[test]
    fn test_group_queue_places_joining_groups_within_the_budget() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let groups = 20;
        add_issues_of_own_canisters(&mut state, groups, now);
        state.domains.tasks_mut().refresh(now, None, u64::MAX);

        // Each check of the instruction counter takes an instruction: enough to take half of
        // the groups touched, then the others and to place a few of them
        let _counting = count_instructions(1);
        let limit = instructions_used() + u64::from(groups) / 2;
        state.group_queue.update(state.domains.tasks_mut(), limit);
        assert!(state.group_queue.groups.is_empty());
        assert_eq!(state.group_queue.joining.len(), usize::from(groups) / 2 - 1);
        assert!(!state.domains.tasks().is_settled(now));
        let limit = instructions_used() + u64::from(groups) / 2 + 6;
        state.group_queue.update(state.domains.tasks_mut(), limit);
        assert!(state.domains.tasks().is_settled(now));
        let placed = state.group_queue.groups.len();
        assert!(placed > 0 && placed < 6, "{placed} groups placed");

        // The newest stops waiting
        state.domains.remove(&"d0.com".to_string());
        for _ in 0..usize::from(groups) {
            let limit = instructions_used() + 3;
            state.group_queue.update(state.domains.tasks_mut(), limit);
        }
        assert!(state.group_queue.joining.is_empty());
        assert!(state.group_queue.joining_oldest.is_empty());

        // In the queue of the tasks that aren't renewal-critical
        let mut places: Vec<_> = state.group_queue.groups.iter().collect();
        places.sort_by_key(|(_, place)| **place);
        let order: Vec<_> = places.into_iter().map(|(key, _)| key.clone()).collect();
        let class = task_index::class(false, OrderNeed::New);
        let expected: Vec<_> = (1..groups)
            .rev()
            .map(|i| (class, TaskGroup::Canister(Principal::from_slice(&[i]))))
            .collect();
        assert_eq!(order, expected);
        assert_eq!(state.group_queue.by_class[class].len(), expected.len());
        drop(_counting);
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.domain, format!("d{}.com", groups - 1));
    }

    /// While groups wait to join the queue, as the instructions ran out before they were placed,
    /// the period of dispatches doesn't end (see `registration_starved`)
    #[test]
    fn test_dispatch_period_lasts_while_groups_wait_to_join() {
        let now = 100_000;
        for groups in 1..=40 {
            let mut state = create_test_empty_state();
            add_issues_of_own_canisters(&mut state, groups, now);
            state.domains.tasks_mut().refresh(now, None, u64::MAX);
            state.dispatching = Some(DispatchPeriod {
                since: now - 100,
                last: now - 1,
            });

            // Each check of the instruction counter takes an eighth of a step's budget, so the
            // groups are placed over several calls (exactly as many as can be found in a step,
            // for one of them)
            let _counting = count_instructions(TASK_INDEX_REFRESH_INSTRUCTIONS / 8);
            let mut dispatched = 0;
            for i in 0..100 {
                if state.fetch_next_task(now + i).unwrap().is_some() {
                    dispatched += 1;
                }
                if dispatched == groups {
                    break;
                }
                assert!(state.dispatching.is_some(), "{groups} groups, call {i}");
            }
            assert_eq!(dispatched, groups);
        }
    }

    /// Tasks starved during a period of dispatches are abandoned once it ends, before any other
    /// task is dispatched, also when that takes several calls (here, as each check of the
    /// instruction counter takes an eighth of a step's budget): a dispatch would start a new
    /// period, during which they would wait though they're abandoned
    #[test]
    fn test_starved_registrations_are_abandoned_before_the_next_dispatch() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let timeout = TASK_TIMEOUT.as_secs();
        let starved = 40;
        state.try_add_task(issue_for("x.com", b"x"), start).unwrap();
        for i in 0..starved {
            state
                .try_add_task(issue_for(&format!("s{i}.com"), &[i]), start + 1)
                .unwrap();
        }
        insert_registered(&mut state, "r.com", start + 1 + day);

        // Another registration is dispatched shortly before the windows of the others end, and
        // a renewal afterwards, while they are starved
        let task = state.fetch_next_task(start + day - 10).unwrap().unwrap();
        assert_eq!(task.domain, "x.com");
        let expired = start + 1 + day;
        let task = state.fetch_next_task(expired).unwrap().unwrap();
        assert_eq!(task.domain, "r.com");
        assert_eq!(state.domains.tasks().starved_len(), usize::from(starved));

        // No task is dispatched for a lease's time: the renewal, whose lease expired, waits for
        // the others to be abandoned, each call taking some of them
        let stopped = expired + timeout;
        let _counting = count_instructions(TASK_INDEX_REFRESH_INSTRUCTIONS / 8);
        let mut calls = 0;
        let task = loop {
            let left = state.domains.tasks().starved_len();
            let task = state.fetch_next_task(stopped + calls).unwrap();
            assert!(state.domains.tasks().starved_len() < left || left == 0);
            calls += 1;
            if let Some(task) = task {
                assert_eq!(state.domains.tasks().starved_len(), 0);
                break task;
            }
            assert!(calls < 100);
        };
        assert!(calls > 5, "{calls} calls");
        assert_eq!(
            (task.domain.as_str(), task.kind),
            ("r.com", TaskKind::Renew)
        );
        drop(_counting);

        // The index never disagreed with the registry (see `TaskIndex::defer`), and the
        // abandoned ones are removed
        let now = stopped + calls;
        assert_eq!(state.domains.tasks().starved_len(), 0);
        assert!(!state.has_next_task(now).unwrap());
        assert!(state.fetch_next_task(now).unwrap().is_none());
        assert_eq!(state.domains.tasks().deferred, 0);
        state.cleanup_stale_domains(now, None);
        assert!(
            (0..starved).all(|i| !state.domains.contains_key(&format!("s{i}.com"))),
            "{} entries left",
            state.domains.len()
        );
    }

    /// A wakeup that `defer` added doesn't outlive the task it was added for: once the task
    /// succeeded, the entry wakes up only when its renewal is due
    #[test]
    fn test_wakeups_of_a_deferred_task_end_with_it() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let canister_id = Principal::from_slice(b"a");
        state.try_add_task(issue_for("a.com", b"a"), now).unwrap();
        let task = state.fetch_next_task(now).unwrap().unwrap();

        // The index defers it (as on a discrepancy) while a worker executes it
        let retry_at = now + MIN_TASK_RETRY_DELAY.as_secs();
        state.domains.tasks_mut().defer("a.com", retry_at);
        let result = TaskResult {
            domain: task.domain,
            task_id: task.id,
            task_kind: task.kind,
            outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                canister_id,
                enc_cert: b"cert".to_vec(),
                enc_priv_key: b"key".to_vec(),
                not_before: now,
                not_after: now + 90 * 86_400,
            })),
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };
        state.submit_task_result(result, now + 1).unwrap();

        for at in [retry_at, retry_at + 10 * MIN_TASK_RETRY_DELAY.as_secs()] {
            assert!(!state.has_next_task(at).unwrap());
            assert!(state.fetch_next_task(at).unwrap().is_none());
        }
        assert_eq!(state.domains.tasks().deferred, 1);
    }

    /// A waiting task in the index whose entry has none stored (and no renewal due, so that
    /// `next_pending_task` finds none either) is deferred like any other discrepancy, and the
    /// next task is dispatched
    #[test]
    fn test_indexed_task_of_an_entry_without_one_is_deferred() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let stored = DomainEntry::new(None, now - 10);
        state.domains.insert("a.com".to_string(), stored.clone());
        // The index holds an older task for it, as on a discrepancy, so it's first in line
        let indexed = DomainEntry {
            task_created_at: Some(now - 10),
            ..DomainEntry::new(Some(TaskKind::Issue), now - 10)
        };
        state
            .domains
            .tasks_mut()
            .add("a.com", schedule_of(&indexed));
        state.try_add_task(issue_for("b.com", b"b"), now).unwrap();

        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.domain, "b.com");
        assert_eq!(state.domains.tasks().deferred, 1);
        assert_eq!(state.domains.get(&"a.com".to_string()), Some(stored));
    }

    /// Renewals due that `fetch_next_task` finds once it ran out of instructions to create them
    /// (here, as each check of the instruction counter takes a good part of a step's budget, by
    /// several ratios) are all created by the next calls
    #[test]
    fn test_renewals_due_beyond_the_budget_are_created() {
        let now = 1_000_000;
        let domains: Vec<_> = (0..30u8).map(|i| format!("d{i}.com")).collect();
        let renewed = |state: &CanisterState| {
            domains
                .iter()
                .filter(|domain| {
                    state
                        .domains
                        .get(*domain)
                        .is_some_and(|entry| entry.task == Some(TaskKind::Renew))
                })
                .count()
        };

        // Quarters of the checks that a step's budget takes
        for quarters in (24..=64).step_by(8) {
            let mut state = create_test_empty_state();
            for (i, domain) in (0u8..).zip(&domains) {
                let mut entry = DomainEntry::new(None, now - 200_000);
                entry.canister_id = Some(Principal::from_slice(&[i]));
                entry.not_before = Some(now - 100_000 - u64::from(i));
                entry.not_after = Some(now + 100);
                state.domains.insert(domain.clone(), entry);
            }

            let _counting = count_instructions(4 * TASK_INDEX_REFRESH_INSTRUCTIONS / quarters);
            state.fetch_next_task(now).unwrap();
            assert!(renewed(&state) < domains.len(), "{quarters}");
            for i in 1..100 {
                if renewed(&state) == domains.len() {
                    break;
                }
                state.fetch_next_task(now + i).unwrap();
            }
            assert_eq!(renewed(&state), domains.len(), "{quarters}");
        }
    }

    /// A rate limit of the names of a task until `retry_at`
    fn names_rate_limit(retry_at: u64) -> Option<RateLimit> {
        Some(RateLimit {
            account_wide: false,
            retry_at: Some(retry_at),
        })
    }

    /// A registration that the CA rate-limited until after it would expire is kept, and tried
    /// again then, within bounds
    #[test]
    fn test_rate_limited_registrations_are_kept_until_the_retry_time() {
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let window = RATE_LIMITED_RETRY_WINDOW.as_secs();
        let start = 1_000_000;
        let rate_limited = || TaskOutcome::Failure(TaskFailReason::RateLimited);
        let name = "x.example.com".to_string();
        // Let's Encrypt allows another certificate for the same names 34 hours later
        let retry_at = start + 34 * 3600;

        for scan in [false, true] {
            let mut state = create_test_empty_state();
            state.try_add_task(issue_for(&name, &[1]), start).unwrap();
            let task = fetch(&mut state, start, scan).unwrap();
            let limit = names_rate_limit(retry_at);
            submit_order_result(&mut state, &task, rate_limited(), Some(false), limit, start);

            // Kept after it would have expired, and not dispatched (nor replaced) before then
            for at in [start + day, retry_at - 1] {
                state.cleanup_stale_domains(at, None);
                assert!(state.domains.contains_key(&name), "{at}");
                assert_eq!(fetch(&mut state, at, scan), None, "{at}");
                assert!(!state.has_next_task(at).unwrap(), "{at}");
                let resubmitted = state.try_add_task(issue_for(&name, &[1]), at);
                assert!(
                    matches!(resubmitted, Err(TryAddTaskError::AnotherTaskInProgress(_))),
                    "{at}"
                );
            }
            // Then tried again
            let task = fetch(&mut state, retry_at, scan).unwrap();
            assert_eq!(task.domain, name);
            submit_order_result(
                &mut state,
                &task,
                issued(retry_at),
                Some(true),
                None,
                retry_at,
            );
            let entry = state.domains.get(&name).unwrap();
            assert!(entry.not_after.is_some());
            assert_eq!(state.domains.tasks().deferred, 0);
        }

        // Not dispatched within the window after the retry time, it's given up on as any other
        let mut state = create_test_empty_state();
        state.try_add_task(issue_for(&name, &[1]), start).unwrap();
        let task = state.fetch_next_task(start).unwrap().unwrap();
        let limit = names_rate_limit(retry_at);
        submit_order_result(&mut state, &task, rate_limited(), Some(false), limit, start);
        state.cleanup_stale_domains(retry_at + window - 1, None);
        assert!(state.domains.contains_key(&name));
        state.cleanup_stale_domains(retry_at + window, None);
        assert!(!state.domains.contains_key(&name));

        // At most `MAX_RATE_LIMIT_DEFERRAL` (and the window) after it would have expired, and
        // only after a rate limit of the names of its task
        let mut entry = DomainEntry::new(Some(TaskKind::Issue), start);
        entry.deferred_until = Some(u64::MAX);
        assert_eq!(registration_expires_at(&entry), start + day);
        entry.last_failure_reason = Some(TaskFailReason::RateLimited);
        entry.rate_limit_failures_count = 1;
        assert_eq!(
            registration_expires_at(&entry),
            start + day + MAX_RATE_LIMIT_DEFERRAL.as_secs() + window
        );
        entry.deferred_until = Some(start + 3600);
        assert_eq!(registration_expires_at(&entry), start + day);
        entry.deferred_until = Some(retry_at);
        assert_eq!(registration_expires_at(&entry), retry_at + window);
        entry.task = None;
        assert_eq!(registration_expires_at(&entry), start + day);
    }

    /// A registration tried again after the retry time of a rate limit of its names, after it
    /// would have expired, keeps its expiration window: a failure of another kind ends it, and
    /// further rate limits keep it at most `MAX_RATE_LIMIT_DEFERRAL` (and the window) after it
    /// would have expired
    #[test]
    fn test_rate_limited_retries_keep_the_expiration_window() {
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let window = RATE_LIMITED_RETRY_WINDOW.as_secs();
        let start = 1_000_000;
        let rate_limited = || TaskOutcome::Failure(TaskFailReason::RateLimited);
        let name = "x.example.com".to_string();
        let retry_at = start + 34 * 3600;

        for scan in [false, true] {
            let mut state = create_test_empty_state();
            state.try_add_task(issue_for(&name, &[1]), start).unwrap();
            let task = fetch(&mut state, start, scan).unwrap();
            let limit = names_rate_limit(retry_at);
            submit_order_result(&mut state, &task, rate_limited(), Some(false), limit, start);
            let task = fetch(&mut state, retry_at, scan).unwrap();
            assert_eq!(state.domains.get(&name).unwrap().created_at, start);
            let timeout = TaskOutcome::Failure(TaskFailReason::Timeout { duration_secs: 60 });
            submit_order_result(&mut state, &task, timeout, None, None, retry_at);
            assert_eq!(fetch(&mut state, retry_at + 3600, scan), None);
            state.cleanup_stale_domains(retry_at + 3600, None);
            assert!(!state.domains.contains_key(&name), "{scan}");

            let mut state = create_test_empty_state();
            state.try_add_task(issue_for(&name, &[1]), start).unwrap();
            let mut at = start;
            for retry_at in [retry_at, start + 68 * 3600, start + 102 * 3600] {
                let task = fetch(&mut state, at, scan).unwrap();
                let limit = names_rate_limit(retry_at);
                submit_order_result(&mut state, &task, rate_limited(), Some(false), limit, at);
                at = retry_at;
            }
            let latest = start + day + MAX_RATE_LIMIT_DEFERRAL.as_secs() + window;
            state.cleanup_stale_domains(latest - 1, None);
            assert!(state.domains.contains_key(&name), "{scan}");
            state.cleanup_stale_domains(latest, None);
            assert!(!state.domains.contains_key(&name), "{scan}");
            assert_eq!(state.domains.tasks().deferred, 0);
        }
    }

    /// A rate limit of the whole account on the retry of a registration kept for the retry time
    /// of a rate limit of its names doesn't end it: it's kept until the account's pause ends,
    /// and tried again then
    #[test]
    fn test_account_rate_limits_keep_rate_limited_retries() {
        let window = RATE_LIMITED_RETRY_WINDOW.as_secs();
        let start = 1_000_000;
        let rate_limited = || TaskOutcome::Failure(TaskFailReason::RateLimited);
        let name = "x.example.com".to_string();
        let retry_at = start + 34 * 3600;
        let pause_end = retry_at + 2 * 3600;

        for scan in [false, true] {
            let mut state = create_test_empty_state();
            state.try_add_task(issue_for(&name, &[1]), start).unwrap();
            let task = fetch(&mut state, start, scan).unwrap();
            let limit = names_rate_limit(retry_at);
            submit_order_result(&mut state, &task, rate_limited(), Some(false), limit, start);

            // Its retry gets a rate limit of the account
            let task = fetch(&mut state, retry_at, scan).unwrap();
            let limit = Some(RateLimit {
                account_wide: true,
                retry_at: Some(pause_end),
            });
            submit_order_result(
                &mut state,
                &task,
                rate_limited(),
                Some(false),
                limit,
                retry_at,
            );

            // Kept until the account allows new orders again, and tried again then
            for at in [retry_at + window, pause_end - 1] {
                state.cleanup_stale_domains(at, None);
                assert!(state.domains.contains_key(&name), "{scan} {at}");
                assert_eq!(fetch(&mut state, at, scan), None, "{scan} {at}");
            }
            let task = fetch(&mut state, pause_end, scan).unwrap();
            assert_eq!(task.domain, name);
            let outcome = issued(pause_end);
            submit_order_result(&mut state, &task, outcome, Some(true), None, pause_end);
            assert!(state.domains.get(&name).unwrap().not_after.is_some());
            assert_eq!(state.domains.tasks().deferred, 0);
        }
    }

    /// Rate limits of the whole account keep a registration whose names the CA rate-limited
    /// until each pause ends, but not after a failure of another kind came since, which ended
    /// the window it was kept for: then it expires as it would, however many follow
    #[test]
    fn test_account_rate_limits_keep_no_retries_that_failed_otherwise() {
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let start = 1_000_000;
        let rate_limited = || TaskOutcome::Failure(TaskFailReason::RateLimited);
        let validation_failed = TaskFailReason::ValidationFailed("no CNAME".into());
        let name = "x.example.com".to_string();
        let account_rate_limit = |retry_at| {
            Some(RateLimit {
                account_wide: true,
                retry_at: Some(retry_at),
            })
        };
        // Its attempts that get them, and the ends of the pauses: the last one shortly before
        // the registration expires, until after
        let early = (start + 2 * 3600, start + 3 * 3600);
        let late = (start + day - 600, start + day + 2 * 3600);

        for scan in [false, true] {
            for failed_otherwise in [false, true] {
                for pauses in [vec![late], vec![early, late]] {
                    let case = format!("{scan} {failed_otherwise} {}", pauses.len());
                    let mut state = create_test_empty_state();
                    state.try_add_task(issue_for(&name, &[1]), start).unwrap();

                    // A rate limit of its names for an hour, and maybe a failure of another kind
                    let task = fetch(&mut state, start, scan).unwrap();
                    let limit = names_rate_limit(start + 3600);
                    submit_order_result(&mut state, &task, rate_limited(), None, limit, start);
                    if failed_otherwise {
                        let task = fetch(&mut state, start + 3600, scan).unwrap();
                        let failure = TaskOutcome::Failure(validation_failed.clone());
                        submit_order_result(&mut state, &task, failure, None, None, start + 3600);
                    }

                    // Then rate limits of the account
                    for (at, pause_end) in pauses {
                        let task = fetch(&mut state, at, scan).unwrap();
                        assert_eq!(task.domain, name, "{case}");
                        let limit = account_rate_limit(pause_end);
                        submit_order_result(&mut state, &task, rate_limited(), None, limit, at);
                    }
                    let entry = state.domains.get(&name).unwrap();
                    let (last_failure, expires_at) = match failed_otherwise {
                        true => (validation_failed.clone(), start + day),
                        false => (
                            TaskFailReason::RateLimited,
                            late.1 + RATE_LIMITED_RETRY_WINDOW.as_secs(),
                        ),
                    };
                    assert_eq!(entry.last_failure_reason, Some(last_failure), "{case}");
                    assert_eq!(registration_expires_at(&entry), expires_at, "{case}");

                    if failed_otherwise {
                        // Removed once it expires
                        state.cleanup_stale_domains(expires_at - 1, None);
                        assert!(state.domains.contains_key(&name), "{case}");
                        state.cleanup_stale_domains(expires_at, None);
                        assert!(!state.domains.contains_key(&name), "{case}");
                    } else {
                        // Kept until the last pause ends, and tried again then
                        state.cleanup_stale_domains(late.1 - 1, None);
                        assert!(state.domains.contains_key(&name), "{case}");
                        assert_eq!(fetch(&mut state, late.1 - 1, scan), None, "{case}");
                        let task = fetch(&mut state, late.1, scan).unwrap();
                        let outcome = issued(late.1);
                        submit_order_result(&mut state, &task, outcome, Some(true), None, late.1);
                        assert!(state.domains.get(&name).unwrap().not_after.is_some());
                    }
                    assert_eq!(state.domains.tasks().deferred, 0);
                }
            }
        }
    }

    /// Fetches that find only tasks that the orders of the account don't allow yet (see
    /// `OrderBudget::allowed`) don't end the period of dispatches: a registration that waits
    /// behind others for them is starved, not abandoned, once it expires
    #[test]
    fn test_registrations_paced_by_the_account_can_be_starved() {
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let start = 1_000_000;
        let interval = 100;
        let unlimited = Rate {
            burst: u32::MAX,
            interval: 1,
        };
        for scan in [false, true] {
            let mut state = create_test_empty_state();
            state.order_budget = OrderBudget::new(OrderLimits {
                account: Rate { burst: 1, interval },
                domain: unlimited,
                canister: unlimited,
                ..OrderLimits::default()
            });
            // The first is dispatched first, and the other expires before the account has an
            // order for it
            state
                .try_add_task(issue_for("www.a.com", &[1]), start - day + 10)
                .unwrap();
            state
                .try_add_task(issue_for("www.b.com", &[2]), start - day + 50)
                .unwrap();
            let task = fetch(&mut state, start, scan).unwrap();
            assert_eq!(task.domain, "www.a.com");

            // Another worker's fetch before the account has another order
            assert_eq!(fetch(&mut state, start + 1, scan), None);
            assert_eq!(
                state.dispatching.map(|period| period.since),
                Some(start),
                "{scan}"
            );

            // The other is kept after it expired, and dispatched in its turn
            state.cleanup_stale_domains(start + 60, None);
            assert!(state.domains.contains_key(&"www.b.com".to_string()));
            let task = fetch(&mut state, start + interval, scan).unwrap();
            assert_eq!(task.domain, "www.b.com");
        }
    }

    /// Orders given back for attempts that created none let the tasks that their registrant's
    /// budget held back meanwhile go right away, rather than at the times they were held back
    /// until
    #[test]
    fn test_held_back_tasks_go_when_orders_are_given_back() {
        let now = 1_000_000;
        let burst = OrderLimits::default().domain.burst as usize;
        let names: Vec<_> = (0..burst + 5)
            .map(|i| format!("x{i:02}.example.com"))
            .collect();
        for scan in [false, true] {
            let mut state = create_test_empty_state();
            for name in &names {
                state.try_add_task(issue_for(name, &[1]), now).unwrap();
            }

            // The burst of the registrable domain is dispatched, and the next tasks are held
            // back while those run
            let leased: Vec<_> = (0..burst)
                .map(|_| fetch(&mut state, now, scan).unwrap())
                .collect();
            assert_eq!(fetch(&mut state, now, scan), None);
            let at = now + 60;
            let held_back = |state: &CanisterState| {
                state
                    .domains
                    .iter()
                    .filter(|entry| entry.value().deferred_until.is_some_and(|until| until > at))
                    .count()
            };
            assert_eq!(held_back(&state), 5);

            // Their validations fail before any order is created, which lets them go
            for task in &leased {
                let outcome = TaskOutcome::Failure(TaskFailReason::ValidationFailed("no".into()));
                submit_order_result(&mut state, task, outcome, Some(false), None, at);
            }
            assert_eq!(held_back(&state), 0);
            let mut dispatched: Vec<_> = (0..5)
                .map(|_| fetch(&mut state, at, scan).unwrap().domain)
                .collect();
            dispatched.sort();
            assert_eq!(dispatched, names[burst..]);
            assert_eq!(state.domains.tasks().deferred, 0);
        }
    }

    /// Registrations that their registrant's budget would hold back until after they expire
    /// reserve none of its orders: once they're gone, the registrant's next registration waits
    /// only for the budget's next order, not behind them
    #[test]
    fn test_held_back_registrations_that_expire_reserve_nothing() {
        let start = 1_000_000;
        let interval = 10 * 3600;
        let unlimited = Rate {
            burst: u32::MAX,
            interval: 1,
        };
        let names: Vec<_> = (0..5).map(|i| format!("x{i}.a.com")).collect();
        for scan in [false, true] {
            let mut state = create_test_empty_state();
            state.order_budget = OrderBudget::new(OrderLimits {
                account: unlimited,
                domain: Rate { burst: 1, interval },
                canister: unlimited,
                ..OrderLimits::default()
            });
            for name in &names {
                state.try_add_task(issue_for(name, &[1]), start).unwrap();
            }

            // One order now, and then one every 10 hours: the third and the fourth held back
            // would get theirs after they expire
            let task = fetch(&mut state, start, scan).unwrap();
            assert_eq!(task.domain, names[0]);
            submit_order_result(&mut state, &task, issued(start), Some(true), None, start);
            assert_eq!(fetch(&mut state, start, scan), None);
            let deferred_until = |state: &CanisterState, name: &String| {
                state.domains.get(name).unwrap().deferred_until.unwrap()
            };
            assert_eq!(deferred_until(&state, &names[1]), start + interval);
            assert_eq!(deferred_until(&state, &names[2]), start + 2 * interval);
            for name in &names[1..3] {
                let at = deferred_until(&state, name);
                let task = fetch(&mut state, at, scan).unwrap();
                assert_eq!(&task.domain, name);
                submit_order_result(&mut state, &task, issued(at), Some(true), None, at);
            }
            let expired = start + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
            state.cleanup_stale_domains(expired, None);
            assert!(!state.domains.contains_key(&names[3]), "{scan}");
            assert!(!state.domains.contains_key(&names[4]), "{scan}");

            // A registration submitted then gets the next order
            let later = expired + 3600;
            let name = "y.a.com".to_string();
            state.try_add_task(issue_for(&name, &[1]), later).unwrap();
            assert_eq!(fetch(&mut state, later, scan), None);
            assert_eq!(deferred_until(&state, &name), start + 3 * interval);
            let task = fetch(&mut state, start + 3 * interval, scan).unwrap();
            assert_eq!(task.domain, name, "{scan}");
        }
    }

    /// The order budget is kept on the heap only, so it starts anew after an upgrade: the tasks
    /// that it held back before go in their turns, rather than at the times they were held back
    /// until, while a task that waits for the retry time of a rate limit of its names keeps
    /// waiting
    #[test]
    fn test_tasks_held_back_before_an_upgrade_go() {
        let now = 1_000_000;
        let burst = OrderLimits::default().domain.burst as usize;
        let names: Vec<_> = (0..burst + 5)
            .map(|i| format!("x{i:02}.example.com"))
            .collect();
        let rate_limited = "www.other.com".to_string();
        let retry_at = now + 3 * 3600;
        let memory = DefaultMemoryImpl::default();
        let mut state = CanisterState::new(&MemoryManager::init(memory.clone()));
        for name in &names {
            state.try_add_task(issue_for(name, &[1]), now).unwrap();
        }
        state
            .try_add_task(issue_for(&rate_limited, &[2]), now)
            .unwrap();

        // The burst of the registrable domain is issued, and the next tasks are held back
        let leased: Vec<_> = std::iter::from_fn(|| state.fetch_next_task(now).unwrap()).collect();
        assert_eq!(leased.len(), burst + 1);
        for task in &leased {
            if task.domain == rate_limited {
                let outcome = TaskOutcome::Failure(TaskFailReason::RateLimited);
                let limit = names_rate_limit(retry_at);
                submit_order_result(&mut state, task, outcome, Some(false), limit, now);
            } else {
                submit_order_result(&mut state, task, issued(now), Some(true), None, now);
            }
        }
        let at = now + 60;
        assert_eq!(state.fetch_next_task(at).unwrap(), None);
        assert!(!state.has_next_task(at).unwrap());

        // After an upgrade, they are dispatched within the new budget
        let mut state = CanisterState::new(&MemoryManager::init(memory));
        assert!(state.has_next_task(at).unwrap());
        let mut dispatched: Vec<_> = std::iter::from_fn(|| state.fetch_next_task(at).unwrap())
            .map(|task| task.domain)
            .collect();
        dispatched.sort();
        assert_eq!(dispatched, names[burst..]);
        assert!(!state.has_next_task(at).unwrap());
        let entry = state.domains.get(&rate_limited).unwrap();
        assert_eq!(entry.deferred_until, Some(retry_at));
        assert_eq!(state.domains.tasks().deferred, 0);
    }

    /// After an upgrade, a fetch goes through at most `MAX_HELD_BACK_PER_FETCH` of the tasks that
    /// the order budget held back before, also of those whose times came already: its work is
    /// bounded however many there are
    #[test]
    fn test_tasks_held_back_before_an_upgrade_go_in_bounded_steps() {
        let now = 1_000_000;
        let mut state = create_test_empty_state();
        state.domains.held_back_at_load = (0..2 * MAX_HELD_BACK_PER_FETCH + 50)
            .map(|i| (format!("x{i}.example.com"), now - 1))
            .collect();
        for left in [MAX_HELD_BACK_PER_FETCH + 50, 50, 0] {
            assert!(state.has_next_task(now).unwrap());
            assert_eq!(state.fetch_next_task(now).unwrap(), None);
            assert_eq!(state.domains.held_back_at_load.len(), left);
        }
        assert!(!state.has_next_task(now).unwrap());
    }

    /// A renewal orders the names of the stored certificate (see `order_need`): `wildcard`
    /// doesn't change while an entry has one, as an `Issue` for it is refused whatever the time
    /// and its task
    #[test]
    fn test_names_of_a_stored_certificate_do_not_change() {
        let mut state = create_test_empty_state();
        let renewal_at = 1_000_000;
        insert_registered(&mut state, "renewed.com", renewal_at);
        let (not_before, not_after) = (renewal_at - 6600, renewal_at + 3400);
        let issue = InputTask {
            wildcard: Some(true),
            ..issue_for("renewed.com", &[1])
        };
        let times = [
            not_before,
            renewal_at - 1,
            renewal_at,
            not_after - 1000,
            not_after - 1,
            not_after,
            not_after + 1000,
        ];
        let refused = |state: &mut CanisterState| {
            for now in times {
                assert!(state.try_add_task(issue.clone(), now).is_err(), "{now}");
            }
        };
        refused(&mut state);

        // With a renewal pending or failing, or a `Delete` that replaced it
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);
        refused(&mut state);
        submit_order_result(
            &mut state,
            &task,
            refused_by_the_ca(),
            Some(true),
            None,
            renewal_at,
        );
        refused(&mut state);
        state
            .try_add_task(
                input_task("renewed.com", TaskKind::Delete),
                not_after - 1000,
            )
            .unwrap();
        refused(&mut state);
        assert!(
            !state
                .domains
                .get(&"renewed.com".to_string())
                .unwrap()
                .wildcard
        );
    }

    #[test]
    fn test_renewal_needed_from() {
        let mut rng = Rng(7);
        for _ in 0..100_000 {
            let not_before = rng.below(2_000_000_000);
            let not_after = match rng.below(10) {
                0 => not_before.saturating_sub(rng.below(1000)),
                _ => not_before + rng.below(100_000_000),
            };
            let from = renewal_needed_from(not_before, not_after);
            for now in [
                from.saturating_sub(1 + rng.below(1000)),
                from.saturating_sub(1),
                from,
                from + rng.below(1000),
                rng.below(2_200_000_000),
            ] {
                assert_eq!(
                    renewal_needed(not_before, not_after, now),
                    now >= from,
                    "{not_before} {not_after} {now}"
                );
            }
        }
    }

    /// Checks that `schedule_of` mirrors `next_pending_task` and how `fetch_next_task` treats a
    /// pending task (see `requeue_expired_lease`), for random entries at random times
    #[test]
    fn test_schedule_mirrors_next_pending_task() {
        let mut rng = Rng(11);
        let canisters: Vec<_> = (0..2u8).map(|i| Principal::from_slice(&[i])).collect();
        let base = 1_000_000;
        let around = |rng: &mut Rng| base + rng.below(400_000);
        let mut states = HashMap::new();

        for _ in 0..250_000 {
            let mut entry = DomainEntry::new(
                [
                    None,
                    Some(TaskKind::Issue),
                    Some(TaskKind::Renew),
                    Some(TaskKind::Update),
                    Some(TaskKind::Delete),
                ][rng.below(5) as usize],
                around(&mut rng),
            );
            entry.task_created_at = (rng.below(8) > 0).then(|| around(&mut rng));
            entry.taken_at = (rng.below(3) == 0).then(|| around(&mut rng));
            entry.last_fail_time = (rng.below(2) == 0).then(|| around(&mut rng));
            entry.failures_count = rng.pick(&[0, 1, 5, 18, 19, 20, 21]);
            entry.rate_limit_failures_count = rng.pick(&[0, 0, 1, 19, 20]);
            entry.order_failures_count = rng.pick(&[0, 0, 0, 1, 4, 5, 6]);
            entry.deferred_until = (rng.below(8) == 0).then(|| around(&mut rng));
            if rng.below(2) == 0 {
                let not_before = around(&mut rng).saturating_sub(200_000);
                entry.not_before = Some(not_before);
                entry.not_after = Some(not_before + 1 + rng.below(400_000));
            }
            entry.canister_id = (rng.below(2) == 0).then(|| rng.pick(&canisters));
            entry.validated_canister_id = (rng.below(2) == 0).then(|| rng.pick(&canisters));
            let schedule = schedule_of(&entry);

            for _ in 0..8 {
                let now = around(&mut rng) + rng.below(200_000);
                let dispatching = match rng.below(3) {
                    0 => None,
                    _ => {
                        let since = around(&mut rng) + rng.below(100_000);
                        Some(DispatchPeriod {
                            since,
                            last: (since + rng.below(200_000)).min(now),
                        })
                    }
                }
                .filter(|period| period.since <= period.last);
                let pending = super::next_pending_task(&entry, now, dispatching.as_ref());
                let context = format!("{entry:?} {now} {dispatching:?} {schedule:?}");

                let Schedule::Task(task) = &schedule else {
                    // Only a renewal is ever created for an entry without a task
                    assert_eq!(entry.task, None, "{context}");
                    let renewal_at = match schedule {
                        Schedule::Renewal(at) => Some(at),
                        _ => None,
                    };
                    assert_eq!(
                        pending == Some(TaskKind::Renew),
                        renewal_at.is_some_and(|at| at <= now),
                        "{context}"
                    );
                    assert!(pending.is_none() || pending == Some(TaskKind::Renew));
                    continue;
                };

                assert_eq!(task.group, task_group(&entry), "{context}");
                let state = task.state_at(now, dispatching.as_ref());
                *states.entry(format!("{state:?}")).or_insert(0) += 1;
                match pending {
                    // A renewal replaces the task
                    Some(TaskKind::Renew) if entry.task != Some(TaskKind::Renew) => {
                        assert_eq!(state, TaskState::Renewal, "{context}");
                    }
                    // The task waits, if it was ever queued
                    Some(kind) => {
                        assert_eq!(Some(kind), entry.task, "{context}");
                        let mut requeued = entry.clone();
                        requeue_expired_lease(&mut requeued, now);
                        assert_eq!(task.queued_at, requeued.task_created_at, "{context}");
                        let critical = renewal_critical(&requeued, now);
                        match requeued.task_created_at {
                            Some(_) if registration_expired(&entry, now) => {
                                assert_eq!(state, TaskState::Starved, "{context}");
                                assert!(!critical, "{context}");
                            }
                            Some(_) => {
                                assert_eq!(state, TaskState::Waiting { critical }, "{context}")
                            }
                            // Never dispatched
                            None => assert!(
                                matches!(state, TaskState::Later | TaskState::Abandoned),
                                "{context}"
                            ),
                        }
                    }
                    None => assert!(
                        matches!(state, TaskState::Later | TaskState::Abandoned),
                        "{context}"
                    ),
                }

                // An abandoned task (that was queued) is never dispatched again
                if state == TaskState::Abandoned && task.queued_at.is_some() {
                    assert!(registration_abandoned(&entry, now, dispatching.as_ref()));
                }
                // Until the next change, the task is treated the same
                let next = task.changes().filter(|at| *at > now).min();
                if let Some(next) = next
                    && next > now + 1
                    && state != TaskState::Starved
                {
                    let later = now + 1 + rng.below(next - now - 1);
                    assert_eq!(
                        task.state_at(later, dispatching.as_ref()),
                        state,
                        "{context} {later}"
                    );
                }
            }
        }

        // All states were seen many times
        for state in ["Renewal", "Starved", "Later", "Abandoned"] {
            assert!(states.get(state).is_some_and(|n| *n > 1000), "{states:?}");
        }
        for critical in [true, false] {
            let state = format!("{:?}", TaskState::Waiting { critical });
            assert!(states.get(&state).is_some_and(|n| *n > 1000), "{states:?}");
        }
    }

    #[test]
    fn test_starved_registration_waiting_for_its_turn_expires_once_dispatches_stop() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let timeout = TASK_TIMEOUT.as_secs();
        state.try_add_task(issue_for("x.com", b"x"), start).unwrap();
        state
            .try_add_task(issue_for("s.com", b"s"), start + 1)
            .unwrap();
        insert_registered(&mut state, "r.com", start + 1 + day);

        // Another registration is dispatched shortly before the window of `s.com` ends, and a
        // renewal afterwards, while `s.com` is starved
        let task = state.fetch_next_task(start + day - 10).unwrap().unwrap();
        assert_eq!(task.domain, "x.com");
        let expired = start + 1 + day;
        let task = state.fetch_next_task(expired).unwrap().unwrap();
        assert_eq!(
            (task.domain.as_str(), task.kind),
            ("r.com", TaskKind::Renew)
        );
        assert!(state.has_next_task(expired).unwrap());

        // No task is dispatched for a lease's time: `s.com` expires, while the leases of the
        // others expire, and only the renewal is dispatched again
        let stopped = expired + timeout;
        assert!(state.has_next_task(stopped).unwrap());
        let task = state.fetch_next_task(stopped).unwrap().unwrap();
        assert_eq!(
            (task.domain.as_str(), task.kind),
            ("r.com", TaskKind::Renew)
        );
        assert!(!state.has_next_task(stopped).unwrap());
        assert!(state.fetch_next_task(stopped).unwrap().is_none());
        assert_eq!(state.domains.tasks().deferred, 0);
        state.cleanup_stale_domains(stopped, None);
        assert!(!state.domains.contains_key(&"s.com".to_string()));
    }

    #[test]
    fn test_resubmission_keeps_the_place_of_a_starved_registration() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        state.try_add_task(issue_for("a.com", b"a"), start).unwrap();
        // Two registrations of another canister
        for (i, name) in (1..).zip(["b1.com", "b2.com"]) {
            state
                .try_add_task(issue_for(name, b"b"), start + i)
                .unwrap();
        }

        // A worker took the task of the oldest one shortly before the windows end
        let dispatched_at = start + day - 10;
        let task = state.fetch_next_task(dispatched_at).unwrap().unwrap();
        assert_eq!(task.domain, "a.com");

        // Once their windows ended, the others are starved. Submitting the older one again is
        // refused, as within its window, rather than queue it anew behind the other.
        let expired = start + 2 + day;
        let entry = state.domains.get(&"b1.com".to_string()).unwrap();
        assert!(registration_starved(
            &entry,
            expired,
            state.dispatching.as_ref()
        ));
        assert!(matches!(
            state.try_add_task(issue_for("b1.com", b"b"), expired),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        assert_eq!(state.domains.get(&"b1.com".to_string()).unwrap(), entry);

        // So it keeps its turn
        let task = state.fetch_next_task(expired).unwrap().unwrap();
        assert_eq!(task.domain, "b1.com");
    }

    #[test]
    fn test_registration_expiring_as_dispatches_start_is_not_starved() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        // Two registrations whose windows end a second apart, and a renewal due as the first
        // one ends
        state.try_add_task(issue_for("a.com", b"a"), start).unwrap();
        state
            .try_add_task(issue_for("b.com", b"b"), start + 1)
            .unwrap();
        let expired = start + day;
        insert_registered(&mut state, "r.com", expired);

        // No task was dispatched before. The first dispatch, of the renewal, starts a period of
        // dispatches, but the first registration was excluded from it as expired already: it
        // didn't lose a dispatch while it was eligible, so it isn't starved.
        let task = state.fetch_next_task(expired).unwrap().unwrap();
        assert_eq!(task.domain, "r.com");
        let entry = state.domains.get(&"a.com".to_string()).unwrap();
        assert!(!registration_starved(
            &entry,
            expired,
            state.dispatching.as_ref()
        ));

        // Unlike the other, whose window ended during the period: it's dispatched in its turn,
        // while the first one is no longer dispatched, and removed by cleanup
        let later = expired + 1;
        let task = state.fetch_next_task(later).unwrap().unwrap();
        assert_eq!(task.domain, "b.com");
        assert!(!state.has_next_task(later).unwrap());
        state.cleanup_stale_domains(later, None);
        assert!(!state.domains.contains_key(&"a.com".to_string()));
        assert!(state.domains.contains_key(&"b.com".to_string()));
    }

    #[test]
    fn test_renewal_priority_budget_counts_rate_limited_attempts() {
        let renewal_at = 100_000;
        let now = renewal_at + 10 * MAX_TASK_RETRY_DELAY.as_secs();
        let half = MAX_TASK_FAILURES / 2;

        // (failures, rate-limited failures, whether the renewal is still prioritized)
        for (failures, rate_limited, prioritized) in [
            (0, MAX_TASK_FAILURES - 1, true),
            (0, MAX_TASK_FAILURES, false),
            (half, MAX_TASK_FAILURES - half - 1, true),
            (half, MAX_TASK_FAILURES - half, false),
        ] {
            let mut state = create_test_empty_state();
            // An older task of another domain
            state
                .try_add_task(input_task("new.com", TaskKind::Issue), renewal_at)
                .unwrap();
            // A due renewal that failed afterwards and may now be retried
            insert_registered(&mut state, "renewed.com", renewal_at);
            let mut entry = state.domains.get(&"renewed.com".to_string()).unwrap();
            entry.task = Some(TaskKind::Renew);
            entry.task_created_at = Some(renewal_at + 1);
            entry.last_fail_time = Some(renewal_at + 1);
            entry.failures_count = failures;
            entry.rate_limit_failures_count = rate_limited;
            state.domains.insert("renewed.com".to_string(), entry);

            let task = state.fetch_next_task(now).unwrap().unwrap();
            let expected = if prioritized {
                "renewed.com"
            } else {
                "new.com"
            };
            assert_eq!(
                task.domain, expected,
                "failures: {failures}, rate-limited: {rate_limited}"
            );
        }
    }

    #[test]
    fn test_delete_replacing_renewal_is_not_prioritized() {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        insert_registered(&mut state, "owner.com", renewal_at);
        state
            .try_add_task(input_task("new.com", TaskKind::Issue), renewal_at)
            .unwrap();

        // The renewal is prioritized, fails and backs off
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(
            (task.domain.as_str(), task.kind),
            ("owner.com", TaskKind::Renew)
        );
        fail_task(
            &mut state,
            &task,
            TaskFailReason::ValidationFailed("no".into()),
            renewal_at,
        );

        // A `Delete` replacing it waits for the older task of another domain
        state
            .try_add_task(input_task("owner.com", TaskKind::Delete), renewal_at + 1)
            .unwrap();
        let task = state.fetch_next_task(renewal_at + 2).unwrap().unwrap();
        assert_eq!(task.domain, "new.com");
        let task = state.fetch_next_task(renewal_at + 2).unwrap().unwrap();
        assert_eq!(
            (task.domain.as_str(), task.kind),
            ("owner.com", TaskKind::Delete)
        );

        // The same holds for a `Delete` resubmitted after the previous one failed
        state
            .try_add_task(input_task("late.com", TaskKind::Issue), renewal_at + 3)
            .unwrap();
        fail_task(
            &mut state,
            &task,
            TaskFailReason::ValidationFailed("no".into()),
            renewal_at + 4,
        );
        state
            .try_add_task(input_task("owner.com", TaskKind::Delete), renewal_at + 5)
            .unwrap();
        let task = state.fetch_next_task(renewal_at + 6).unwrap().unwrap();
        assert_eq!(task.domain, "late.com");
        let task = state.fetch_next_task(renewal_at + 6).unwrap().unwrap();
        assert_eq!(
            (task.domain.as_str(), task.kind),
            ("owner.com", TaskKind::Delete)
        );
    }

    #[test]
    fn test_expired_renewal_leases_do_not_starve_other_tasks() {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        insert_registered(&mut state, "stuck.com", renewal_at);
        state
            .try_add_task(input_task("new.com", TaskKind::Issue), renewal_at)
            .unwrap();

        // No result of the renewal ever arrives, so each of its leases expires. It gets no
        // more priority dispatches than one whose failures are all reported.
        let mut now = renewal_at;
        let mut dispatches = 0;
        loop {
            assert!(
                dispatches <= MAX_TASK_FAILURES,
                "the new registration was starved"
            );
            let task = state.fetch_next_task(now).unwrap().unwrap();
            dispatches += 1;
            if task.domain == "new.com" {
                break;
            }
            assert_eq!(
                (task.domain.as_str(), task.kind),
                ("stuck.com", TaskKind::Renew)
            );
            now += TASK_TIMEOUT.as_secs();
        }

        // The renewal is still dispatched afterwards
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(
            (task.domain.as_str(), task.kind),
            ("stuck.com", TaskKind::Renew)
        );
    }

    #[test]
    fn test_expired_lease_requeues_renewal_behind_tasks_queued_during_it() {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        let timeout = TASK_TIMEOUT.as_secs();

        // A due renewal that already used up its priority budget
        insert_registered(&mut state, "stuck.com", renewal_at);
        let mut entry = state.domains.get(&"stuck.com".to_string()).unwrap();
        entry.task = Some(TaskKind::Renew);
        entry.task_created_at = Some(renewal_at);
        entry.failures_count = MAX_TASK_FAILURES;
        state.domains.insert("stuck.com".to_string(), entry);
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.domain, "stuck.com");

        // A task queued while the renewal's lease runs goes first once the lease expires
        state
            .try_add_task(input_task("new.com", TaskKind::Issue), renewal_at + 1)
            .unwrap();
        let task = state
            .fetch_next_task(renewal_at + timeout)
            .unwrap()
            .unwrap();
        assert_eq!(task.domain, "new.com");
        let task = state
            .fetch_next_task(renewal_at + timeout)
            .unwrap()
            .unwrap();
        assert_eq!(task.domain, "stuck.com");
    }

    #[test]
    fn test_expired_leases_of_early_renewal_count_toward_priority_budget() {
        let mut state = create_test_empty_state();
        let renewal_at = 1_000_000;
        let timeout = TASK_TIMEOUT.as_secs();

        // A registration whose renewal becomes due at `renewal_at`
        let mut entry = DomainEntry::new(None, 0);
        entry.not_before = Some(renewal_at - 660_000);
        entry.not_after = Some(renewal_at + 340_000);
        state.domains.insert("early.com".to_string(), entry);
        state
            .certificates
            .insert("early.com".to_string(), CertificateEntry::default());

        // A renewal submitted before it is due, all of whose leases expire
        let mut now = renewal_at - (MAX_TASK_FAILURES as u64 + 1) * timeout;
        state
            .try_add_task(input_task("early.com", TaskKind::Renew), now)
            .unwrap();
        for _ in 0..=MAX_TASK_FAILURES {
            let task = state.fetch_next_task(now).unwrap().unwrap();
            assert_eq!(task.domain, "early.com");
            now += timeout;
        }

        // Once due, it gets no fresh priority budget over an older task of another domain
        state
            .try_add_task(input_task("new.com", TaskKind::Issue), now - 1)
            .unwrap();
        let task = state.fetch_next_task(now + 1000).unwrap().unwrap();
        assert_eq!(task.domain, "new.com");
    }

    #[test]
    fn test_rate_limited_never_issued_entry_is_abandoned() {
        let mut state = create_test_empty_state();
        let mut now = 1000;
        state
            .try_add_task(input_task("limited.com", TaskKind::Issue), now)
            .unwrap();

        for _ in 0..MAX_TASK_FAILURES {
            let task = state.fetch_next_task(now).unwrap().unwrap();
            fail_task(&mut state, &task, TaskFailReason::RateLimited, now);
            // Retries are backed off
            assert!(
                state
                    .fetch_next_task(now + MIN_TASK_RETRY_DELAY.as_secs() - 1)
                    .unwrap()
                    .is_none()
            );
            now += MAX_TASK_RETRY_DELAY.as_secs();
        }

        assert!(state.fetch_next_task(now).unwrap().is_none());
        assert!(state.fetch_next_task(now + 1_000_000).unwrap().is_none());
        assert_eq!(
            state.domains.get(&"limited.com".to_string()).unwrap().task,
            None
        );
    }

    #[test]
    fn test_submissions_do_not_replace_or_defer_renewal() {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        let near_expiry = renewal_at + 2000;

        // Older task of another domain
        state
            .try_add_task(input_task("other.com", TaskKind::Issue), 1000)
            .unwrap();

        // Pending, untaken, near-expiry renewal
        insert_registered(&mut state, "pending.com", renewal_at);
        let mut entry = state.domains.get(&"pending.com".to_string()).unwrap();
        entry.task = Some(TaskKind::Renew);
        entry.task_created_at = Some(renewal_at);
        state
            .domains
            .insert("pending.com".to_string(), entry.clone());
        assert!(entry.is_nearing_expiration(near_expiry));

        // Renewal due, but not yet created by `fetch_next_task`
        insert_registered(&mut state, "due.com", renewal_at);

        for _ in 0..3 {
            for domain in ["pending.com", "due.com"] {
                for kind in [TaskKind::Update, TaskKind::Issue] {
                    assert!(matches!(
                        state.try_add_task(input_task(domain, kind), near_expiry),
                        Err(TryAddTaskError::AnotherTaskInProgress(_))
                    ));
                }
            }
        }
        assert_eq!(
            state.domains.get(&"pending.com".to_string()).unwrap(),
            entry
        );

        // Both renewals are handed out first
        let mut renewed: Vec<_> = (0..2)
            .map(|_| state.fetch_next_task(near_expiry).unwrap().unwrap())
            .inspect(|task| assert_eq!(task.kind, TaskKind::Renew))
            .map(|task| task.domain)
            .collect();
        renewed.sort();
        assert_eq!(renewed, ["due.com", "pending.com"]);
    }

    #[test]
    fn test_explicit_renew_accepted_when_renewal_due() {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        insert_registered(&mut state, "due.com", renewal_at);

        state
            .try_add_task(input_task("due.com", TaskKind::Renew), renewal_at)
            .expect("explicit renewal of a due domain should be accepted");

        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);
        assert_eq!(task.domain, "due.com");
    }

    /// A `Renew` of a registration that never got a certificate (e.g. as its `Issue` was given up
    /// on) is refused: the workers would take its order for a renewal. It's submitted again with
    /// `Issue`. A `Renew` of a registered domain is accepted, also if its certificate isn't
    /// stored (as one too large to send with the task may not be).
    #[test]
    fn test_explicit_renew_refused_without_issued_certificate() {
        let mut state = create_test_empty_state();
        state.order_budget = unlimited_order_budget();
        let name = "x.example.com".to_string();
        let mut now = 1_000_000;
        state.try_add_task(issue_for(&name, &[1]), now).unwrap();
        let renew = |state: &mut CanisterState, name: &str, now| {
            state.try_add_task(input_task(name, TaskKind::Renew), now)
        };
        assert!(matches!(
            renew(&mut state, &name, now),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));

        // Its `Issue` is given up on after orders that the CA failed
        for _ in 0..MAX_ORDER_FAILURES {
            let task = state.fetch_next_task(now).unwrap().unwrap();
            submit_order_result(
                &mut state,
                &task,
                refused_by_the_ca(),
                Some(true),
                None,
                now,
            );
            let entry = state.domains.get(&name).unwrap();
            now = entry.last_fail_time.unwrap() + retry_delay(&entry);
        }
        let entry = state.domains.get(&name).unwrap();
        assert_eq!((entry.task, entry.not_after), (None, None));
        assert!(matches!(
            renew(&mut state, &name, now),
            Err(TryAddTaskError::MissingCertificateForUpdate(domain)) if domain == name
        ));
        assert_eq!(state.domains.get(&name).unwrap().task, None);
        assert_eq!(state.fetch_next_task(now).unwrap(), None);
        state.try_add_task(issue_for(&name, &[1]), now).unwrap();
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!((task.kind, task.domain), (TaskKind::Issue, name));

        // A registered domain, without a stored certificate
        insert_registered(&mut state, "registered.com", now + 100_000);
        assert!(state.remove_certificate(&"registered.com".to_string()));
        renew(&mut state, "registered.com", now).unwrap();
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);
        assert_eq!(
            (task.domain.as_str(), task.enc_cert),
            ("registered.com", None)
        );
    }

    #[test]
    fn test_cleanup_drops_exhausted_pending_tasks() {
        let created_at = 1000;
        let domain = "stuck.com".to_string();

        // Entry rate-limited beyond the cap before the cap existed: still has a pending task
        let mut stuck = DomainEntry::new(Some(TaskKind::Issue), created_at);
        stuck.task_created_at = Some(created_at + 100);
        stuck.last_fail_time = Some(created_at + 100);
        stuck.rate_limit_failures_count = MAX_TASK_FAILURES + 5;
        stuck.last_failure_reason = Some(TaskFailReason::RateLimited);

        // Within the unregistered expiration window: task is dropped, entry is kept
        {
            let mut state = create_test_empty_state();
            state.domains.insert(domain.clone(), stuck.clone());
            let now = created_at + 1000;

            assert!(state.fetch_next_task(now).unwrap().is_none());
            assert!(matches!(
                state.try_add_task(input_task(&domain, TaskKind::Issue), now),
                Err(TryAddTaskError::AnotherTaskInProgress(_))
            ));

            state.cleanup_stale_domains(now, None);
            assert_eq!(state.domains.get(&domain).unwrap().task, None);

            state
                .try_add_task(input_task(&domain, TaskKind::Issue), now)
                .expect("resubmission should be accepted after cleanup");
            assert_eq!(state.fetch_next_task(now).unwrap().unwrap().domain, domain);
        }

        // Past the unregistered expiration window: entry is removed
        {
            let mut state = create_test_empty_state();
            state.domains.insert(domain.clone(), stuck.clone());
            let now = created_at + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();

            state.cleanup_stale_domains(now, None);
            assert!(state.domains.get(&domain).is_none());
        }

        // In-flight tasks are left alone
        {
            let mut state = create_test_empty_state();
            let mut taken = stuck.clone();
            taken.taken_at = Some(created_at + 200);
            state.domains.insert(domain.clone(), taken.clone());

            state.cleanup_stale_domains(created_at + 1000, None);
            assert_eq!(state.domains.get(&domain).unwrap(), taken);
        }
    }

    #[test]
    fn test_try_add_task_new_domain() {
        let mut state = create_test_empty_state();
        let now = 1000;

        // Test Issue task can create new domain
        let domain_name = "test.example.com".to_string();
        {
            let task = InputTask {
                domain: domain_name.clone(),
                kind: TaskKind::Issue,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            assert!(result.is_ok());

            let entry = state.domains.get(&domain_name).unwrap();
            assert_eq!(entry.task, Some(TaskKind::Issue));
            assert_eq!(entry.created_at, now);
            assert_eq!(entry.failures_count, 0);
            assert_eq!(entry.rate_limit_failures_count, 0);
            assert!(entry.last_fail_time.is_none());
            assert!(entry.last_failure_reason.is_none());
        }

        // Test e.g. Update task cannot create new domain entry
        {
            let task = InputTask {
                domain: "new.example.com".to_string(),
                kind: TaskKind::Update,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            assert!(matches!(result, Err(TryAddTaskError::DomainNotFound(_))));
        }
    }

    #[test]
    fn test_try_add_task_wildcard_intent() {
        let mut state = create_test_empty_state();
        let now = 1000;

        // Issuing with wildcard = true stores the intent on a new entry.
        let domain = "wildcard.example.com".to_string();
        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Issue,
                    wildcard: Some(true),
                    canister_id: None,
                    validated_canister_id: None,
                },
                now,
            )
            .expect("issue task should be accepted");
        assert!(state.domains.get(&domain).unwrap().wildcard);

        // A later Update (which the backend submits with wildcard = Some(false)) must
        // NOT clobber the stored wildcard intent, otherwise a subsequent canister-
        // generated Renew would re-issue without the wildcard SAN.
        let mut entry = state.domains.get(&domain).unwrap();
        entry.task = None; // simulate the issue task having completed
        entry.not_after = Some(9999); // Update requires an existing certificate
        state.domains.insert(domain.clone(), entry);

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Update,
                    wildcard: Some(false),
                    canister_id: None,
                    validated_canister_id: None,
                },
                now,
            )
            .expect("update task should be accepted");
        assert!(
            state.domains.get(&domain).unwrap().wildcard,
            "Update must preserve the stored wildcard intent"
        );
    }

    #[test]
    fn test_try_add_task_sets_bypass_validation_and_canister_id_on_issue() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let bypass_canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        // Issuing with a caller-supplied canister ID (the bypass path) flags the domain
        // for bypass and records the canister ID immediately, before the task even runs.
        let domain = "bypass.example.com".to_string();
        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Issue,
                    wildcard: None,
                    canister_id: Some(bypass_canister_id),
                    validated_canister_id: None,
                },
                now,
            )
            .expect("issue task should be accepted");

        let entry = state.domains.get(&domain).unwrap();
        assert!(entry.bypass_validation);
        assert_eq!(entry.canister_id, Some(bypass_canister_id));
    }

    #[test]
    fn test_try_add_task_issue_without_canister_id_does_not_set_bypass() {
        let mut state = create_test_empty_state();
        let now = 1000;

        let domain = "normal.example.com".to_string();
        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Issue,
                    wildcard: None,
                    canister_id: None,
                    validated_canister_id: None,
                },
                now,
            )
            .expect("issue task should be accepted");

        let entry = state.domains.get(&domain).unwrap();
        assert!(!entry.bypass_validation);
        assert_eq!(entry.canister_id, None);
    }

    #[test]
    fn test_try_add_task_bypass_update_changes_canister_id() {
        // A bypass domain's canister_id must be changeable by a later bypass Update
        // (e.g. migrating the domain to a different canister) -- the worker needs the
        // NEW target, not the one recorded at creation.
        let mut state = create_test_empty_state();
        let now = 1000;
        let original_canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let new_canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let domain = "bypass.example.com".to_string();

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Issue,
                    wildcard: None,
                    canister_id: Some(original_canister_id),
                    validated_canister_id: None,
                },
                now,
            )
            .expect("issue task should be accepted");

        let mut entry = state.domains.get(&domain).unwrap();
        entry.task = None; // simulate the issue task having completed
        entry.not_after = Some(9999); // Update requires an existing certificate
        state.domains.insert(domain.clone(), entry);

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Update,
                    wildcard: None,
                    canister_id: Some(new_canister_id),
                    validated_canister_id: None,
                },
                now,
            )
            .expect("update task should be accepted");

        let entry = state.domains.get(&domain).unwrap();
        assert!(entry.bypass_validation);
        assert_eq!(entry.canister_id, Some(new_canister_id));
    }

    #[test]
    fn test_try_add_task_non_bypass_update_does_not_clear_bypass_validation() {
        // Bypass is one-way: a plain (non-bypass) Update must not be able to downgrade
        // a bypassed domain back to full validation, otherwise anyone without the
        // bypass token could revoke it. The only way to clear it is to delete and
        // re-create the domain.
        let mut state = create_test_empty_state();
        let now = 1000;
        let bypass_canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let domain = "bypass.example.com".to_string();

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Issue,
                    wildcard: None,
                    canister_id: Some(bypass_canister_id),
                    validated_canister_id: None,
                },
                now,
            )
            .expect("issue task should be accepted");

        let mut entry = state.domains.get(&domain).unwrap();
        entry.task = None; // simulate the issue task having completed
        entry.not_after = Some(9999); // Update requires an existing certificate
        state.domains.insert(domain.clone(), entry);

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Update,
                    wildcard: None,
                    canister_id: None,
                    validated_canister_id: None,
                },
                now,
            )
            .expect("update task should be accepted");

        let entry = state.domains.get(&domain).unwrap();
        assert!(
            entry.bypass_validation,
            "a non-bypass submission must not be able to clear bypass_validation"
        );
        assert_eq!(entry.canister_id, Some(bypass_canister_id));
    }

    #[test]
    fn test_try_add_task_delete_and_recreate_clears_bypass_validation() {
        // The only sanctioned way to clear bypass_validation: delete the domain
        // entirely (dropping its DomainEntry) and re-create it via a fresh, non-bypass
        // Issue.
        let mut state = create_test_empty_state();
        let now = 1000;
        let bypass_canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let domain = "bypass.example.com".to_string();

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Issue,
                    wildcard: None,
                    canister_id: Some(bypass_canister_id),
                    validated_canister_id: None,
                },
                now,
            )
            .expect("issue task should be accepted");
        assert!(state.domains.get(&domain).unwrap().bypass_validation);

        // Simulate the domain having actually been deleted (Delete task succeeded).
        state.domains.remove(&domain);

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Issue,
                    wildcard: None,
                    canister_id: None,
                    validated_canister_id: None,
                },
                now,
            )
            .expect("issue task on the re-created domain should be accepted");

        let entry = state.domains.get(&domain).unwrap();
        assert!(!entry.bypass_validation);
        assert_eq!(entry.canister_id, None);
    }

    #[test]
    fn test_try_add_task_delete_does_not_disturb_bypass_validation() {
        // A Delete's canister_id only signals bypass authorization; it must not clear or
        // retarget bypass_validation for a domain it fails to actually delete (e.g. DNS
        // validation rejects it later).
        let mut state = create_test_empty_state();
        let now = 1000;
        let bypass_canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let domain = "bypass.example.com".to_string();

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Issue,
                    wildcard: None,
                    canister_id: Some(bypass_canister_id),
                    validated_canister_id: None,
                },
                now,
            )
            .expect("issue task should be accepted");

        let mut entry = state.domains.get(&domain).unwrap();
        entry.task = None; // simulate the issue task having completed
        entry.not_after = Some(9999);
        state.domains.insert(domain.clone(), entry);

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Delete,
                    wildcard: None,
                    canister_id: Some(Principal::anonymous()),
                    validated_canister_id: None,
                },
                now,
            )
            .expect("delete task should be accepted");

        let entry = state.domains.get(&domain).unwrap();
        assert!(entry.bypass_validation);
        assert_eq!(entry.canister_id, Some(bypass_canister_id));
    }

    #[test]
    fn test_try_add_task_delete_of_bypass_domain_requires_bypass_authorization() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let bypass_canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let delete = |domain: &str, canister_id| InputTask {
            domain: domain.to_string(),
            kind: TaskKind::Delete,
            wildcard: None,
            canister_id,
            validated_canister_id: None,
        };

        // A bypass-registered and a fully validated domain, each with a near-expiry
        // certificate and a pending Renew.
        for (domain, canister_id) in [
            ("bypass.example.com", Some(bypass_canister_id)),
            ("full.example.com", None),
        ] {
            state
                .try_add_task(
                    InputTask {
                        domain: domain.to_string(),
                        kind: TaskKind::Issue,
                        wildcard: None,
                        canister_id,
                        validated_canister_id: None,
                    },
                    0,
                )
                .unwrap();
            let mut entry = state.domains.get(&domain.to_string()).unwrap();
            entry.task = Some(TaskKind::Renew);
            entry.not_before = Some(0);
            entry.not_after = Some(now + 1);
            state.domains.insert(domain.to_string(), entry);
        }

        // Without the bypass authorization the Delete is rejected and nothing changes,
        // in particular it does not replace the pending Renew.
        let before = state
            .domains
            .get(&"bypass.example.com".to_string())
            .unwrap();
        assert!(matches!(
            state.try_add_task(delete("bypass.example.com", None), now),
            Err(TryAddTaskError::Unauthorized)
        ));
        assert_eq!(
            state
                .domains
                .get(&"bypass.example.com".to_string())
                .unwrap(),
            before
        );

        // With it, the Delete is accepted.
        state
            .try_add_task(
                delete("bypass.example.com", Some(Principal::anonymous())),
                now,
            )
            .expect("authorized delete should be accepted");
        let entry = state
            .domains
            .get(&"bypass.example.com".to_string())
            .unwrap();
        assert_eq!(entry.task, Some(TaskKind::Delete));

        // A fully validated domain is still deletable without it.
        state
            .try_add_task(delete("full.example.com", None), now)
            .expect("delete of a fully validated domain should be accepted");
    }

    #[test]
    fn test_try_add_task_concurrent_tasks_prevention() {
        let mut state = create_test_empty_state();
        let now = 1000;

        // Add a domain with an existing pending task
        let domain_with_task = DomainEntry::new(Some(TaskKind::Issue), now);
        let domain = "pending-domain.com".to_string();
        state.domains.insert(domain.clone(), domain_with_task);

        // Test that adding another task fails
        {
            let task = InputTask {
                domain: domain.clone(),
                kind: TaskKind::Update,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            assert!(matches!(
                result,
                Err(TryAddTaskError::AnotherTaskInProgress(domain)) if domain == "pending-domain.com"
            ));
        }

        // Test different task types all fail
        for task_kind in [
            TaskKind::Issue,
            TaskKind::Update,
            TaskKind::Delete,
            TaskKind::Renew,
        ] {
            let task = InputTask {
                domain: domain.clone(),
                kind: task_kind,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            assert!(matches!(
                result,
                Err(TryAddTaskError::AnotherTaskInProgress(domain))  if domain == "pending-domain.com"
            ));
        }
    }

    #[test]
    fn test_try_add_task_failure_state_reset() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        // Add a domain with previous failures
        let domain = "example.com".to_string();
        let mut domain_with_failures = DomainEntry::new(None, now);
        domain_with_failures.not_after = Some(now + 9999);
        domain_with_failures.canister_id = Some(canister_id);
        domain_with_failures.failures_count = 5;
        domain_with_failures.rate_limit_failures_count = 3;
        domain_with_failures.last_fail_time = Some(now - 100);
        domain_with_failures.last_failure_reason =
            Some(TaskFailReason::GenericFailure("Internal error".to_string()));
        state.domains.insert(domain.clone(), domain_with_failures);

        // Add a task and verify all failure state is reset
        {
            let task = InputTask {
                domain: domain.clone(),
                kind: TaskKind::Update,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            assert!(result.is_ok());

            let entry = state.domains.get(&domain).unwrap();
            assert_eq!(entry.task, Some(TaskKind::Update));
            assert_eq!(entry.failures_count, 0);
            assert_eq!(entry.rate_limit_failures_count, 0);
            assert!(entry.last_fail_time.is_none());
            assert!(entry.last_failure_reason.is_none());
        }
    }

    #[test]
    fn test_try_add_task_all_task_types() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        // Test Issue task on new domain
        {
            let task = InputTask {
                domain: "issue.com".to_string(),
                kind: TaskKind::Issue,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            assert!(result.is_ok());

            let entry = state.domains.get(&"issue.com".to_string()).unwrap();
            assert_eq!(entry.task, Some(TaskKind::Issue));
        }

        // Test Update task on domain with certificate
        {
            let mut domain_for_update = DomainEntry::new(None, now);
            domain_for_update.not_after = Some(now + 9999);
            domain_for_update.canister_id = Some(canister_id);
            state
                .domains
                .insert("update.com".to_string(), domain_for_update);

            let task = InputTask {
                domain: "update.com".to_string(),
                kind: TaskKind::Update,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            assert!(result.is_ok());

            let entry = state.domains.get(&"update.com".to_string()).unwrap();
            assert_eq!(entry.task, Some(TaskKind::Update));
        }

        // Test Delete task on domain with certificate
        {
            let mut domain_for_delete = DomainEntry::new(None, now);
            domain_for_delete.not_after = Some(now + 9999);
            domain_for_delete.canister_id = Some(canister_id);
            state
                .domains
                .insert("delete.com".to_string(), domain_for_delete);

            let task = InputTask {
                domain: "delete.com".to_string(),
                kind: TaskKind::Delete,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            assert!(result.is_ok());

            let entry = state.domains.get(&"delete.com".to_string()).unwrap();
            assert_eq!(entry.task, Some(TaskKind::Delete));
        }

        // Test Renew task on domain with certificate
        {
            let mut domain_for_renew = DomainEntry::new(None, now);
            domain_for_renew.not_after = Some(now + 9999);
            domain_for_renew.canister_id = Some(canister_id);
            state
                .domains
                .insert("renew.com".to_string(), domain_for_renew);

            let task = InputTask {
                domain: "renew.com".to_string(),
                kind: TaskKind::Renew,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            assert!(result.is_ok());

            let entry = state.domains.get(&"renew.com".to_string()).unwrap();
            assert_eq!(entry.task, Some(TaskKind::Renew));
        }
    }

    #[test]
    fn test_try_add_task_edge_cases() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        // Test Update task on domain with only canister_id (no certificate)
        {
            let mut domain_with_canister_only = DomainEntry::new(None, now);
            domain_with_canister_only.canister_id = Some(canister_id);
            state
                .domains
                .insert("update.com".to_string(), domain_with_canister_only);

            let task = InputTask {
                domain: "update.com".to_string(),
                kind: TaskKind::Update,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            // Should fail because certificate is required for Update
            assert!(matches!(
                result,
                Err(TryAddTaskError::MissingCertificateForUpdate(domain)) if domain == "update.com"
            ));
        }

        // Test Delete task on domain with only canister_id (no certificate)
        {
            let mut domain_with_canister_only = DomainEntry::new(None, now);
            domain_with_canister_only.canister_id = Some(canister_id);
            state
                .domains
                .insert("delete.com".to_string(), domain_with_canister_only);

            let task = InputTask {
                domain: "delete.com".to_string(),
                kind: TaskKind::Delete,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            // Should succeed as Delete can work with just canister_id
            assert!(result.is_ok());

            let entry = state.domains.get(&"delete.com".to_string()).unwrap();
            assert_eq!(entry.task, Some(TaskKind::Delete));
        }

        // Test Issue task on domain with existing certificate is not allowed
        {
            let mut domain_with_cert = DomainEntry::new(None, now);
            domain_with_cert.not_after = Some(now + 9999);
            domain_with_cert.canister_id = Some(canister_id);
            state
                .domains
                .insert("issue.com".to_string(), domain_with_cert);

            let task = InputTask {
                domain: "issue.com".to_string(),
                kind: TaskKind::Issue,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            // Should fail because Issue on already registered domain is not allowed
            assert!(matches!(
                result,
                Err(TryAddTaskError::CertificateAlreadyIssued(domain)) if domain == "issue.com"
            ));
        }

        // Test Renew task on domain with certificate should succeed
        {
            let mut domain_with_cert = DomainEntry::new(None, now);
            domain_with_cert.not_after = Some(now + 9999);
            domain_with_cert.canister_id = Some(canister_id);
            state
                .domains
                .insert("renew.com".to_string(), domain_with_cert);

            let task = InputTask {
                domain: "renew.com".to_string(),
                kind: TaskKind::Renew,
                wildcard: None,
                canister_id: None,
                validated_canister_id: None,
            };
            let result = state.try_add_task(task, now);
            // Should succeed because Renew on registered domain is allowed
            assert!(result.is_ok());

            let entry = state.domains.get(&"renew.com".to_string()).unwrap();
            assert_eq!(entry.task, Some(TaskKind::Renew));
        }
    }

    #[test]
    fn test_fetch_next_task_no_tasks() {
        // Arrange
        let mut state = create_test_empty_state();
        let now = 1000;

        // Act + Assert
        // No domains at all
        let result = state.fetch_next_task(now).unwrap();
        assert!(result.is_none());
        // Add a domain without any task
        let domain = DomainEntry::new(None, now);
        state.domains.insert("no-task.com".to_string(), domain);
        let result = state.fetch_next_task(now).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_fetch_next_task_returns_tasks() {
        // Arrange
        let mut state = create_test_empty_state();
        let now = 1000;

        // Add two domain with two tasks
        let task_1 = InputTask {
            domain: "task1.com".to_string(),
            kind: TaskKind::Issue,
            wildcard: None,
            canister_id: None,
            validated_canister_id: None,
        };
        let task_2 = InputTask {
            domain: "task2.com".to_string(),
            kind: TaskKind::Issue,
            wildcard: None,
            canister_id: None,
            validated_canister_id: None,
        };
        state
            .try_add_task(task_1, now)
            .expect("failed to add a task");
        state
            .try_add_task(task_2, now + 10)
            .expect("failed to add a task");

        // Act + Assert: fetch tasks one by one, the older comes first
        let task = state.fetch_next_task(now).unwrap();
        let expected_task = Some(ScheduledTask::new(
            TaskKindApi::Issue,
            "task1.com".to_string(),
            now + 1,
            None,
            Some(false),
            None,
        ));
        assert_eq!(task, expected_task);
        let task = state.fetch_next_task(now).unwrap();
        let expected_task = Some(ScheduledTask::new(
            TaskKindApi::Issue,
            "task2.com".to_string(),
            now + 1,
            None,
            Some(false),
            None,
        ));
        assert_eq!(task, expected_task);
        let task = state.fetch_next_task(now).unwrap();
        assert!(task.is_none())
    }

    #[test]
    fn test_fetch_next_task_renewal_task() {
        // Arrange
        let mut state = create_test_empty_state();
        let now = 10000;
        state.domains.insert("renewal.com".to_string(), {
            let mut domain = DomainEntry::new(None, now - 5000);
            domain.not_before = Some(0);
            domain.not_after = Some(now);
            domain
        });
        state.certificates.insert(
            "renewal.com".to_string(),
            CertificateEntry {
                enc_cert: b"cert_data".to_vec(),
                enc_priv_key: b"key_data".to_vec(),
            },
        );

        // Act
        let result = state.fetch_next_task(now - 4000).unwrap();
        assert!(result.is_none(), "No renewal needed yet");
        let result = state.fetch_next_task(now - 3000).unwrap();
        let expected_task = Some(ScheduledTask::new(
            TaskKindApi::Renew,
            "renewal.com".to_string(),
            now - 3000 + 1,
            Some(b"cert_data".to_vec()),
            Some(false),
            None,
        ));
        assert_eq!(result, expected_task);
    }

    #[test]
    fn test_fetch_next_task_propagates_canister_id_when_bypass_validation_is_set() {
        // Arrange: a task submitted through the bypass path (with a caller-supplied
        // canister ID) must hand that canister ID to the worker via `ScheduledTask`, so
        // the worker knows to trust it (`validate_limited`) instead of re-deriving and
        // re-verifying ownership from DNS (`validate`).
        let mut state = create_test_empty_state();
        let now = 1000;
        let bypass_canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        state
            .try_add_task(
                InputTask {
                    domain: "bypass.com".to_string(),
                    kind: TaskKind::Issue,
                    wildcard: None,
                    canister_id: Some(bypass_canister_id),
                    validated_canister_id: None,
                },
                now,
            )
            .expect("failed to add a task");

        // Act
        let task = state.fetch_next_task(now).unwrap();

        // Assert
        let expected_task = Some(ScheduledTask::new(
            TaskKindApi::Issue,
            "bypass.com".to_string(),
            now + 1,
            None,
            Some(false),
            Some(bypass_canister_id),
        ));
        assert_eq!(task, expected_task);
    }

    #[test]
    fn test_fetch_next_task_does_not_propagate_canister_id_without_bypass_validation() {
        // A domain's `canister_id` may already be confirmed (from a past successful
        // task), but without `bypass_validation` set the worker must still re-derive and
        // re-verify ownership from DNS rather than trust the stored value outright.
        let mut state = create_test_empty_state();
        let now = 1000;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        let mut domain = DomainEntry::new(Some(TaskKind::Update), now);
        domain.task_created_at = Some(now);
        domain.canister_id = Some(canister_id);
        domain.not_after = Some(9999); // Update requires an existing certificate
        domain.bypass_validation = false;
        state.domains.insert("normal.com".to_string(), domain);

        // Act
        let task = state.fetch_next_task(now).unwrap();

        // Assert
        let expected_task = Some(ScheduledTask::new(
            TaskKindApi::Update,
            "normal.com".to_string(),
            now + 1,
            None,
            Some(false),
            None,
        ));
        assert_eq!(task, expected_task);
    }

    #[test]
    fn test_renewal_inherits_canister_id_when_bypass_validation_is_set() {
        // Arrange: register a domain via the bypass path (caller-supplied canister ID,
        // skipping ownership verification) and let that task succeed.
        let mut state = create_test_empty_state();
        let now = 1000;
        let task_id = now + 1;
        let bypass_canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let domain = "bypass-renew.com".to_string();

        state
            .try_add_task(
                InputTask {
                    domain: domain.clone(),
                    kind: TaskKind::Issue,
                    wildcard: None,
                    canister_id: Some(bypass_canister_id),
                    validated_canister_id: None,
                },
                now,
            )
            .expect("failed to add a task");
        assert_eq!(
            state.fetch_next_task(now).unwrap().unwrap().canister_id,
            Some(bypass_canister_id),
            "sanity check: the Issue task must be handed the bypass canister id"
        );

        let not_before = 0;
        let not_after = now + 100; // due for renewal shortly
        state
            .submit_task_result(
                TaskResult {
                    domain: domain.clone(),
                    task_id,
                    task_kind: TaskKind::Issue,
                    outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                        canister_id: bypass_canister_id,
                        enc_cert: b"cert".to_vec(),
                        enc_priv_key: b"key".to_vec(),
                        not_before,
                        not_after,
                    })),
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                now,
            )
            .expect("failed to submit task result");

        let entry = state.domains.get(&domain).unwrap();
        assert!(
            entry.bypass_validation,
            "bypass_validation is a sticky, per-domain decision and must survive task completion"
        );
        assert_eq!(entry.canister_id, Some(bypass_canister_id));

        // Act: fast-forward to when the certificate is nearing expiration, so the
        // canister auto-schedules a `Renew` task for this domain.
        let renewal_time = not_after - 1;
        let task = state.fetch_next_task(renewal_time).unwrap();

        // Assert: the internally-generated Renew task must inherit the domain's bypass
        // canister id -- it never goes through `try_add_task` itself, so it relies
        // entirely on the sticky `bypass_validation`/`canister_id` set by the Issue.
        let expected_task = Some(ScheduledTask::new(
            TaskKindApi::Renew,
            domain,
            renewal_time + 1,
            Some(b"cert".to_vec()),
            Some(false),
            Some(bypass_canister_id),
        ));
        assert_eq!(task, expected_task);
    }

    #[test]
    fn test_submit_task_result_failure_preserves_bypass_validation_and_canister_id() {
        // A retried attempt of the same task must keep trusting the same bypass
        // canister ID -- `submit_task_result` no longer touches either field on failure.
        let mut state = create_test_empty_state();
        let now = 1000;
        let task_id = 2u64;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        let mut domain = DomainEntry::new(Some(TaskKind::Issue), now);
        domain.taken_at = Some(task_id);
        domain.bypass_validation = true;
        domain.canister_id = Some(canister_id);
        state.domains.insert("test.com".to_string(), domain);

        let task_result = TaskResult {
            domain: "test.com".to_string(),
            task_id,
            task_kind: TaskKind::Issue,
            outcome: TaskOutcome::Failure(TaskFailReason::GenericFailure("boom".to_string())),
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };

        // Act
        state.submit_task_result(task_result, now).unwrap();

        // Assert
        let entry = state.domains.get(&"test.com".to_string()).unwrap();
        assert_eq!(
            entry.task,
            Some(TaskKind::Issue),
            "task should still be retried"
        );
        assert!(entry.bypass_validation);
        assert_eq!(entry.canister_id, Some(canister_id));
    }

    #[test]
    fn test_submit_task_result_failure_reason_is_bounded() {
        let mut state = create_test_empty_state();
        let now = 1000;
        // 3-byte chars, so that the limit falls inside one of them
        let long = "€".repeat(100_000);
        let msg = |reason: &TaskFailReason| match reason {
            TaskFailReason::ValidationFailed(m) | TaskFailReason::GenericFailure(m) => m.clone(),
            _ => panic!("unexpected reason"),
        };

        for (domain, reason) in [
            ("a.com", TaskFailReason::ValidationFailed(long.clone())),
            ("b.com", TaskFailReason::GenericFailure(long.clone())),
        ] {
            state
                .try_add_task(input_task(domain, TaskKind::Issue), now)
                .unwrap();
            let task = state.fetch_next_task(now).unwrap().unwrap();
            fail_task(&mut state, &task, reason, now);

            let stored = state.domains.get(&domain.to_string()).unwrap();
            let stored = msg(stored.last_failure_reason.as_ref().unwrap());
            assert!(stored.len() <= MAX_FAILURE_REASON_LEN && stored.len() > 500);
            assert!(long.starts_with(&stored));

            let api = state.get_domain_entry(domain.to_string()).unwrap().unwrap();
            assert_eq!(msg(api.last_failure_reason.as_ref().unwrap()), stored);
        }

        let page = state
            .list_domains_page(ListDomainsPageInput {
                start_key: None,
                limit: None,
            })
            .unwrap();
        assert_eq!(page.items.len(), 2);
        for item in page.items {
            assert!(
                msg(item.last_failure_reason.as_ref().unwrap()).len() <= MAX_FAILURE_REASON_LEN
            );
        }

        // A failing renewal shows the bounded reason in the status
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        insert_registered(&mut state, "c.com", renewal_at);
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);
        let reason = TaskFailReason::GenericFailure(long.clone());
        fail_task(&mut state, &task, reason, renewal_at);
        let status = state
            .get_domain_status("c.com".to_string(), renewal_at)
            .unwrap()
            .unwrap()
            .status;
        let RegistrationStatus::Failed(status) = status else {
            panic!("unexpected status {status:?}");
        };
        assert!(status.len() <= MAX_FAILURE_REASON_LEN + "generic_failure: ".len());

        // An oversized reason stored before the limit applied is not copied aside a `Delete`
        let mut entry = state.domains.get(&"c.com".to_string()).unwrap();
        entry.last_failure_reason = Some(TaskFailReason::GenericFailure(long.clone()));
        state.domains.insert("c.com".to_string(), entry);
        state
            .try_add_task(input_task("c.com", TaskKind::Delete), renewal_at)
            .unwrap();
        let entry = state.domains.get(&"c.com".to_string()).unwrap();
        let kept = entry.replaced_renewal.unwrap().last_failure_reason.unwrap();
        assert!(msg(&kept).len() <= MAX_FAILURE_REASON_LEN);

        // Nor restored as is when the `Delete` fails
        let mut entry = state.domains.get(&"c.com".to_string()).unwrap();
        let renewal = entry.replaced_renewal.as_mut().unwrap();
        renewal.last_failure_reason = Some(TaskFailReason::GenericFailure(long.clone()));
        state.domains.insert("c.com".to_string(), entry);
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Delete);
        fail_task(&mut state, &task, TaskFailReason::RateLimited, renewal_at);
        let entry = state.domains.get(&"c.com".to_string()).unwrap();
        assert_eq!(entry.task, Some(TaskKind::Renew));
        assert!(msg(entry.last_failure_reason.as_ref().unwrap()).len() <= MAX_FAILURE_REASON_LEN);

        // Oversized reasons stored before the limit applied are shortened by the cleanup
        let mut entry = state.domains.get(&"c.com".to_string()).unwrap();
        let legacy = Some(TaskFailReason::ValidationFailed(long.clone()));
        entry.last_failure_reason = legacy.clone();
        entry.replaced_renewal = Some(RetryState {
            task_created_at: None,
            last_fail_time: None,
            last_failure_reason: legacy,
            failures_count: 0,
            rate_limit_failures_count: 0,
            order_failures_count: 0,
            deferred_until: None,
        });
        state.domains.insert("c.com".to_string(), entry.clone());
        state.cleanup_stale_domains(renewal_at, None);
        let cleaned = state.domains.get(&"c.com".to_string()).unwrap();
        let reason = msg(cleaned.last_failure_reason.as_ref().unwrap());
        assert!(reason.len() <= MAX_FAILURE_REASON_LEN && long.starts_with(&reason));
        let renewal = cleaned.replaced_renewal.as_ref().unwrap();
        assert_eq!(renewal.last_failure_reason, cleaned.last_failure_reason);
        // Nothing else changes
        assert_eq!(
            DomainEntry {
                last_failure_reason: None,
                replaced_renewal: None,
                ..cleaned
            },
            DomainEntry {
                last_failure_reason: None,
                replaced_renewal: None,
                ..entry
            }
        );
    }

    #[test]
    fn test_replies_bound_legacy_failure_reasons() {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        // 3-byte chars, so that the limit falls inside one of them
        let legacy = "€".repeat(100_000);
        insert_registered(&mut state, "a.com", renewal_at);
        let mut entry = state.domains.get(&"a.com".to_string()).unwrap();
        entry.task = Some(TaskKind::Renew);
        entry.last_failure_reason = Some(TaskFailReason::ValidationFailed(legacy.clone()));
        state.domains.insert("a.com".to_string(), entry);
        let bounded = |reason: Option<TaskFailReason>| match reason {
            Some(TaskFailReason::ValidationFailed(m)) => {
                m.len() <= MAX_FAILURE_REASON_LEN && legacy.starts_with(&m)
            }
            _ => false,
        };

        let api = state
            .get_domain_entry("a.com".to_string())
            .unwrap()
            .unwrap();
        assert!(bounded(api.last_failure_reason));
        let page = state
            .list_domains_page(ListDomainsPageInput {
                start_key: None,
                limit: None,
            })
            .unwrap();
        assert!(bounded(page.items[0].last_failure_reason.clone()));
        let status = state
            .get_domain_status("a.com".to_string(), renewal_at)
            .unwrap()
            .unwrap()
            .status;
        let RegistrationStatus::Failed(status) = status else {
            panic!("unexpected status {status:?}");
        };
        assert!(status.len() <= MAX_FAILURE_REASON_LEN + "validation_failed: ".len());
    }

    #[test]
    fn test_cleanup_bounds_a_limited_number_of_legacy_failure_reasons_per_run() {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        let total = MAX_UPDATED_ENTRIES_PER_CLEANUP + 5;
        let legacy = "x".repeat(MAX_FAILURE_REASON_LEN + 1);
        for i in 0..total {
            let domain = format!("d{i}.com");
            insert_registered(&mut state, &domain, renewal_at);
            let mut entry = state.domains.get(&domain).unwrap();
            entry.last_failure_reason = Some(TaskFailReason::GenericFailure(legacy.clone()));
            state.domains.insert(domain, entry);
        }
        let oversized = |state: &CanisterState| {
            state
                .domains
                .iter()
                .filter(|e| {
                    matches!(e.value().last_failure_reason,
                        Some(TaskFailReason::GenericFailure(m)) if m.len() > MAX_FAILURE_REASON_LEN)
                })
                .count()
        };

        state.cleanup_stale_domains(renewal_at, None);
        assert_eq!(oversized(&state), total - MAX_UPDATED_ENTRIES_PER_CLEANUP);
        state.cleanup_stale_domains(renewal_at, None);
        assert_eq!(oversized(&state), 0);
        assert_eq!(state.domains.len(), total as u64);
    }

    #[test]
    fn test_cleanup_drops_a_limited_number_of_exhausted_tasks_per_run() {
        let mut state = create_test_empty_state();
        let renewal_at = 100_000;
        let total = MAX_UPDATED_ENTRIES_PER_CLEANUP + 5;
        for i in 0..total {
            let domain = format!("d{i}.com");
            insert_registered(&mut state, &domain, renewal_at);
            let mut entry = state.domains.get(&domain).unwrap();
            entry.task = Some(TaskKind::Update);
            entry.failures_count = MAX_TASK_FAILURES;
            state.domains.insert(domain, entry);
        }
        let with_task = |state: &CanisterState| {
            state
                .domains
                .iter()
                .filter(|e| e.value().task.is_some())
                .count()
        };

        let next_key = state.cleanup_stale_domains(renewal_at, None);
        assert!(next_key.is_some());
        assert_eq!(with_task(&state), total - MAX_UPDATED_ENTRIES_PER_CLEANUP);
        assert_eq!(state.cleanup_stale_domains(renewal_at, next_key), None);
        assert_eq!(with_task(&state), 0);
        assert_eq!(state.domains.len(), total as u64);
    }

    #[test]
    fn test_submit_task_result_max_failures_preserves_bypass_validation_and_canister_id() {
        // Bypass is a domain-level property, not per-task state: exhausting retries
        // drops the task itself, but must not disturb the sticky decision.
        let mut state = create_test_empty_state();
        let now = 1000;
        let task_id = 2u64;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        let mut domain = DomainEntry::new(Some(TaskKind::Issue), now);
        domain.taken_at = Some(task_id);
        domain.bypass_validation = true;
        domain.canister_id = Some(canister_id);
        domain.failures_count = MAX_TASK_FAILURES - 1;
        state.domains.insert("test.com".to_string(), domain);

        let task_result = TaskResult {
            domain: "test.com".to_string(),
            task_id,
            task_kind: TaskKind::Issue,
            outcome: TaskOutcome::Failure(TaskFailReason::GenericFailure("boom".to_string())),
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };

        // Act: this failure pushes failures_count to MAX_TASK_FAILURES, dropping the task
        state.submit_task_result(task_result, now).unwrap();

        // Assert
        let entry = state.domains.get(&"test.com".to_string()).unwrap();
        assert_eq!(entry.task, None);
        assert!(entry.bypass_validation);
        assert_eq!(entry.canister_id, Some(canister_id));
    }

    #[test]
    fn test_renewal_respects_failure_backoff_after_task_reset() {
        // A domain whose cert is expiring right now (so renewal is always
        // needed) and whose `Renew` task has already failed
        // `MAX_TASK_FAILURES - 1` times.
        let mut state = create_test_empty_state();
        let now = 100_000u64;
        let task_id = 7u64;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        let mut domain = DomainEntry::new(Some(TaskKind::Renew), now - 5000);
        domain.taken_at = Some(task_id);
        domain.canister_id = Some(canister_id);
        domain.not_before = Some(0);
        domain.not_after = Some(now);
        domain.failures_count = MAX_TASK_FAILURES - 1;
        state.domains.insert("flaky.com".to_string(), domain);

        // Failures past `MAX_TASK_FAILURES` keep the `Renew` task: renewals are only backed off.
        let (mut task_id, mut fail_time) = (task_id, now);
        for i in 0..3 {
            let task_result = TaskResult {
                domain: "flaky.com".to_string(),
                task_id,
                task_kind: TaskKind::Renew,
                outcome: TaskOutcome::Failure(TaskFailReason::GenericFailure("boom".to_string())),
                duration_secs: 1,
                order_created: None,
                rate_limit: None,
            };
            state.submit_task_result(task_result, fail_time).unwrap();
            state.cleanup_stale_domains(fail_time, None);

            let domain_entry = state.domains.get(&"flaky.com".to_string()).unwrap();
            assert_eq!(domain_entry.task, Some(TaskKind::Renew));
            assert_eq!(domain_entry.failures_count, MAX_TASK_FAILURES + i);
            assert_eq!(domain_entry.last_fail_time, Some(fail_time));

            // A worker fetching again immediately must not get the task before the back-off
            let retry_at = fail_time + MAX_TASK_RETRY_DELAY.as_secs();
            assert!(state.fetch_next_task(fail_time).unwrap().is_none());
            assert!(state.fetch_next_task(retry_at - 1).unwrap().is_none());

            // But once the back-off elapsed, the renewal is retried
            let task = state.fetch_next_task(retry_at).unwrap().unwrap();
            assert_eq!(task.kind, TaskKind::Renew);
            (task_id, fail_time) = (task.id, retry_at);
        }
    }

    #[test]
    fn test_abandoned_task_does_not_suppress_renewal() {
        let renewal_at = 100_000;

        // Exhausted entries, as left by an abandoned `Update`/`Delete`, or by a `Renew`
        // abandoned before renewals were exempt from the failure cap
        for kind in [TaskKind::Update, TaskKind::Delete, TaskKind::Renew] {
            let mut state = create_test_empty_state();
            insert_registered(&mut state, "victim.com", renewal_at);
            let mut entry = state.domains.get(&"victim.com".to_string()).unwrap();
            entry.task = Some(kind);
            entry.task_created_at = Some(renewal_at - 100);
            entry.taken_at = Some(renewal_at - 100);
            entry.failures_count = MAX_TASK_FAILURES - 1;
            state.domains.insert("victim.com".to_string(), entry);
            let task = ScheduledTask::new(
                kind,
                "victim.com".to_string(),
                renewal_at - 100,
                None,
                None,
                None,
            );
            fail_task(
                &mut state,
                &task,
                TaskFailReason::ValidationFailed("x".into()),
                renewal_at - 10,
            );

            let entry = state.domains.get(&"victim.com".to_string()).unwrap();
            if kind == TaskKind::Renew {
                // Simulate the legacy state left by an abandoned `Renew`
                let mut entry = entry;
                entry.task = None;
                state.domains.insert("victim.com".to_string(), entry);
            } else {
                assert_eq!(entry.task, None);
                assert_eq!(entry.failures_count, MAX_TASK_FAILURES);
            }

            // Not yet due: nothing to do
            assert!(state.fetch_next_task(renewal_at - 1).unwrap().is_none());

            // Due: the renewal is offered right away, with a fresh retry budget
            let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
            assert_eq!(task.kind, TaskKind::Renew);
            let entry = state.domains.get(&"victim.com".to_string()).unwrap();
            assert_eq!(entry.failures_count, 0);
            assert_eq!(entry.last_fail_time, None);
        }
    }

    #[test]
    fn test_failing_update_does_not_change_renewal_schedule() {
        let renewal_at = 100_000;
        let mut state = create_test_empty_state();
        insert_registered(&mut state, "victim.com", renewal_at);

        // Updates submitted (by anyone) right before the renewal is due, whose validation fails
        let now = renewal_at - 20;
        for _ in 0..3 {
            state
                .try_add_task(input_task("victim.com", TaskKind::Update), now)
                .unwrap();
            let task = state.fetch_next_task(now).unwrap().unwrap();
            assert_eq!(task.kind, TaskKind::Update);
            let mut entry = state.domains.get(&"victim.com".to_string()).unwrap();
            entry.failures_count = MAX_TASK_FAILURES - 1;
            state.domains.insert("victim.com".to_string(), entry);
            fail_task(
                &mut state,
                &task,
                TaskFailReason::ValidationFailed("x".into()),
                now,
            );
        }
        let entry = state.domains.get(&"victim.com".to_string()).unwrap();
        assert_eq!(entry.task, None);
        assert_eq!(entry.failures_count, MAX_TASK_FAILURES);
        state
            .try_add_task(input_task("victim.com", TaskKind::Update), now)
            .unwrap();
        let task = state.fetch_next_task(now).unwrap().unwrap();
        fail_task(
            &mut state,
            &task,
            TaskFailReason::ValidationFailed("x".into()),
            now,
        );

        // Still registered, as the failing update does not affect the certificate
        assert_eq!(
            state
                .get_domain_status("victim.com".to_string(), now)
                .unwrap()
                .unwrap()
                .status,
            RegistrationStatus::Registered
        );

        // Exactly when due, the renewal takes over from the failing update
        assert!(state.fetch_next_task(renewal_at - 1).unwrap().is_none());
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);

        // Further updates are refused while the renewal is pending
        assert!(matches!(
            state.try_add_task(input_task("victim.com", TaskKind::Update), renewal_at),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));

        // A failing renewal is visible in the status while the certificate is still valid
        fail_task(
            &mut state,
            &task,
            TaskFailReason::GenericFailure("boom".into()),
            renewal_at,
        );
        assert_eq!(
            state
                .get_domain_status("victim.com".to_string(), renewal_at)
                .unwrap()
                .unwrap()
                .status,
            RegistrationStatus::Failed("generic_failure: boom".into())
        );

        // Before it is near expiry, the renewal can only be replaced by a `Delete` once it
        // failed (as it is never given up on)
        let failed = state.domains.get(&"victim.com".to_string()).unwrap();
        assert!(!failed.is_nearing_expiration(renewal_at));
        let mut fresh = failed.clone();
        fresh.last_fail_time = None;
        fresh.last_failure_reason = None;
        fresh.failures_count = 0;
        state.domains.insert("victim.com".to_string(), fresh);
        assert!(matches!(
            state.try_add_task(input_task("victim.com", TaskKind::Delete), renewal_at),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        state.domains.insert("victim.com".to_string(), failed);
        state
            .try_add_task(input_task("victim.com", TaskKind::Delete), renewal_at)
            .unwrap();

        // A failed `Delete` gives way to the renewal, restored with its retry state: the
        // renewal is retried exactly when its back-off elapses
        let delete_entry = state.domains.get(&"victim.com".to_string()).unwrap();
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Delete);
        fail_task(
            &mut state,
            &task,
            TaskFailReason::ValidationFailed("y".into()),
            renewal_at + 5,
        );
        let entry = state.domains.get(&"victim.com".to_string()).unwrap();
        assert_eq!(entry.task, Some(TaskKind::Renew));
        assert_eq!(entry.replaced_renewal, None);
        assert_eq!(entry.task_created_at, Some(renewal_at));
        assert_eq!(entry.last_fail_time, Some(renewal_at));
        assert_eq!(entry.failures_count, 1);
        assert_eq!(
            entry.last_failure_reason,
            Some(TaskFailReason::GenericFailure("boom".into()))
        );
        assert!(delete_entry.replaced_renewal.is_some());
        let retry_at = renewal_at + MIN_TASK_RETRY_DELAY.as_secs();
        assert!(state.fetch_next_task(retry_at - 1).unwrap().is_none());

        // Once its back-off elapsed, a `Delete` can't take the renewal's turn
        assert!(matches!(
            state.try_add_task(input_task("victim.com", TaskKind::Delete), retry_at),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        let task = state.fetch_next_task(retry_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);

        // The owner can retry the deletion as soon as the renewal fails again
        fail_task(
            &mut state,
            &task,
            TaskFailReason::ValidationFailed("x".into()),
            retry_at,
        );
        state
            .try_add_task(input_task("victim.com", TaskKind::Delete), retry_at + 1)
            .unwrap();
    }

    /// A renewal whose names the CA rate-limited can't be attempted before the retry time it
    /// said, so its owner's `Delete` may replace it until then, as during its back-off
    #[test]
    fn test_delete_replaces_renewal_waiting_for_rate_limit() {
        let mut state = create_test_empty_state();
        let day = 24 * 3600;
        let not_before = 10 * day;
        let not_after = not_before + 90 * day;
        let renewal_at = renewal_needed_from(not_before, not_after);
        let mut entry = DomainEntry::new(None, 0);
        entry.not_before = Some(not_before);
        entry.not_after = Some(not_after);
        entry.canister_id = Some(Principal::from_slice(&[1]));
        state.domains.insert("owner.com".to_string(), entry);
        state
            .certificates
            .insert("owner.com".to_string(), CertificateEntry::default());

        // The CA rate-limits the renewal's names for 34 hours, long before its certificate is
        // near expiry
        let task = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);
        let retry_at = renewal_at + 34 * 3600;
        let rate_limit = Some(RateLimit {
            account_wide: false,
            retry_at: Some(retry_at),
        });
        let rate_limited = TaskOutcome::Failure(TaskFailReason::RateLimited);
        submit_order_result(
            &mut state,
            &task,
            rate_limited,
            Some(false),
            rate_limit,
            renewal_at,
        );
        let failed = state.domains.get(&"owner.com".to_string()).unwrap();
        assert_eq!(failed.deferred_until, Some(retry_at));
        assert!(!failed.is_nearing_expiration(retry_at));

        // Its back-off is over, but it isn't attempted before the retry time: a `Delete`
        // replaces it
        let now = renewal_at + MAX_TASK_RETRY_DELAY.as_secs();
        assert!(retry_allowed(&failed, now));
        assert_eq!(state.fetch_next_task(now).unwrap(), None);
        state
            .try_add_task(input_task("owner.com", TaskKind::Delete), now)
            .unwrap();

        // If it fails, the renewal is restored, still waiting for the retry time
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Delete);
        fail_task(
            &mut state,
            &task,
            TaskFailReason::ValidationFailed("x".into()),
            now,
        );
        let entry = state.domains.get(&"owner.com".to_string()).unwrap();
        assert_eq!(entry.task, Some(TaskKind::Renew));
        assert_eq!(entry.deferred_until, Some(retry_at));
        assert_eq!(state.fetch_next_task(retry_at - 1).unwrap(), None);

        // Once it may be attempted, a `Delete` can't take its turn
        assert!(matches!(
            state.try_add_task(input_task("owner.com", TaskKind::Delete), retry_at),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        let task = state.fetch_next_task(retry_at).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);
        assert_eq!(state.domains.tasks().deferred, 0);
    }

    #[test]
    fn test_stale_result_of_replaced_task_is_rejected() {
        let renewal_at = 100_000;
        let mut state = create_test_empty_state();
        insert_registered(&mut state, "victim.com", renewal_at);

        // A failed update is replaced by a renewal fetched in the same second
        let mut entry = state.domains.get(&"victim.com".to_string()).unwrap();
        entry.task = Some(TaskKind::Update);
        entry.task_created_at = Some(renewal_at);
        entry.taken_at = Some(renewal_at);
        state.domains.insert("victim.com".to_string(), entry);
        let stale = TaskResult {
            domain: "victim.com".to_string(),
            outcome: TaskOutcome::Failure(TaskFailReason::ValidationFailed("x".into())),
            task_id: renewal_at,
            task_kind: TaskKind::Update,
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };
        state.submit_task_result(stale.clone(), renewal_at).unwrap();
        let renew = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(renew.kind, TaskKind::Renew);
        assert_eq!(renew.id, renewal_at + 1);

        // A retried submission of the update's result must not touch the renewal
        let before = state.domains.get(&"victim.com".to_string()).unwrap();
        assert!(matches!(
            state.submit_task_result(stale, renewal_at),
            Err(SubmitTaskError::NonExistingTaskSubmitted(_))
        ));
        assert_eq!(
            state.domains.get(&"victim.com".to_string()).unwrap(),
            before
        );

        // Renew -> Delete -> Renew within the same second can't happen, so the renewal's
        // stale result can't match a later attempt: the restored renewal keeps its back-off
        let renew_failure = TaskResult {
            domain: "victim.com".to_string(),
            outcome: TaskOutcome::Failure(TaskFailReason::ValidationFailed("x".into())),
            task_id: renew.id,
            task_kind: TaskKind::Renew,
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };
        state
            .submit_task_result(renew_failure.clone(), renewal_at)
            .unwrap();
        state
            .try_add_task(input_task("victim.com", TaskKind::Delete), renewal_at)
            .unwrap();
        let delete = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(delete.kind, TaskKind::Delete);
        fail_task(
            &mut state,
            &delete,
            TaskFailReason::ValidationFailed("x".into()),
            renewal_at,
        );
        assert!(state.fetch_next_task(renewal_at).unwrap().is_none());
        assert!(matches!(
            state.submit_task_result(renew_failure, renewal_at),
            Err(SubmitTaskError::NonExistingTaskSubmitted(_))
        ));

        // Delete -> Renew -> Delete within the same second: each dispatch gets its own ID, so
        // a retried result of the first deletion can't cancel the second one
        state
            .try_add_task(input_task("victim.com", TaskKind::Delete), renewal_at)
            .unwrap();
        let delete2 = state.fetch_next_task(renewal_at).unwrap().unwrap();
        assert_eq!(delete2.kind, TaskKind::Delete);
        assert!(delete2.id > delete.id);
        let delete_failure = TaskResult {
            domain: "victim.com".to_string(),
            outcome: TaskOutcome::Failure(TaskFailReason::ValidationFailed("x".into())),
            task_id: delete.id,
            task_kind: TaskKind::Delete,
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };
        let before = state.domains.get(&"victim.com".to_string()).unwrap();
        assert!(matches!(
            state.submit_task_result(delete_failure, renewal_at),
            Err(SubmitTaskError::NonExistingTaskSubmitted(_))
        ));
        assert_eq!(
            state.domains.get(&"victim.com".to_string()).unwrap(),
            before
        );
        let success = TaskResult {
            domain: "victim.com".to_string(),
            outcome: TaskOutcome::Success(TaskOutput::Delete),
            task_id: delete2.id,
            task_kind: TaskKind::Delete,
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };
        state.submit_task_result(success, renewal_at).unwrap();
        assert!(state.domains.get(&"victim.com".to_string()).is_none());
    }

    #[test]
    fn test_expired_lease_of_failed_task_is_replaced_by_due_renewal() {
        let renewal_at = 100_000;
        let mut state = create_test_empty_state();
        insert_registered(&mut state, "victim.com", renewal_at);

        // A previously failed update is taken again, and its worker disappears
        let mut entry = state.domains.get(&"victim.com".to_string()).unwrap();
        entry.task = Some(TaskKind::Update);
        entry.task_created_at = Some(renewal_at - 100);
        entry.last_fail_time = Some(renewal_at - 200);
        entry.failures_count = 1;
        entry.taken_at = Some(renewal_at - 100);
        state.domains.insert("victim.com".to_string(), entry);

        // An older renewal of another domain is dispatched first
        insert_registered(&mut state, "other.com", renewal_at);
        let mut other = state.domains.get(&"other.com".to_string()).unwrap();
        other.task = Some(TaskKind::Renew);
        other.task_created_at = Some(renewal_at - 1000);
        state.domains.insert("other.com".to_string(), other);

        let expiry = renewal_at - 100 + TASK_TIMEOUT.as_secs();
        let entry = state.domains.get(&"victim.com".to_string()).unwrap();
        assert_eq!(next_pending_task(&entry, expiry - 1), None);

        // The replacing renewal is pending (not taken) until dispatched
        let task = state.fetch_next_task(expiry).unwrap().unwrap();
        assert_eq!(task.domain, "other.com");
        let entry = state.domains.get(&"victim.com".to_string()).unwrap();
        assert_eq!(entry.task, Some(TaskKind::Renew));
        assert_eq!(entry.taken_at, None);
        let task = state.fetch_next_task(expiry).unwrap().unwrap();
        assert_eq!(task.kind, TaskKind::Renew);
        assert_eq!(task.domain, "victim.com");
    }

    #[test]
    fn test_task_ids_are_unique_and_leases_keep_dispatch_time() {
        let now = 50_000;
        let mut state = create_test_empty_state();
        insert_registered(&mut state, "d.com", now + 100_000);
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let update_success = |task_id| TaskResult {
            domain: "d.com".to_string(),
            outcome: TaskOutcome::Success(TaskOutput::Update(canister_id)),
            task_id,
            task_kind: TaskKind::Update,
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };

        // A task taken before IDs were tracked has its `taken_at` timestamp as ID
        let mut entry = state.domains.get(&"d.com".to_string()).unwrap();
        entry.task = Some(TaskKind::Update);
        entry.task_created_at = Some(now);
        entry.taken_at = Some(now);
        state.domains.insert("d.com".to_string(), entry);
        state.submit_task_result(update_success(now), now).unwrap();

        // Further tasks dispatched within the same second get IDs distinct from it and from
        // each other, while their lease still starts at the actual dispatch time
        let mut ids = vec![now];
        for _ in 0..5 {
            state
                .try_add_task(input_task("d.com", TaskKind::Update), now)
                .unwrap();
            let task = state.fetch_next_task(now).unwrap().unwrap();
            assert!(task.id > *ids.last().unwrap());
            assert_eq!(
                state.domains.get(&"d.com".to_string()).unwrap().taken_at,
                Some(now)
            );

            // Retried results of earlier attempts are rejected
            for &id in &ids {
                assert!(matches!(
                    state.submit_task_result(update_success(id), now),
                    Err(SubmitTaskError::NonExistingTaskSubmitted(_))
                ));
            }
            ids.push(task.id);
            state
                .submit_task_result(update_success(task.id), now)
                .unwrap();
        }

        // A lease is reclaimed exactly `TASK_TIMEOUT` after its dispatch
        state
            .try_add_task(input_task("d.com", TaskKind::Update), now)
            .unwrap();
        state.fetch_next_task(now).unwrap().unwrap();
        let expiry = now + TASK_TIMEOUT.as_secs();
        assert!(state.fetch_next_task(expiry - 1).unwrap().is_none());
        assert_eq!(
            state.fetch_next_task(expiry).unwrap().unwrap().kind,
            TaskKind::Update
        );
    }

    #[test]
    fn test_renewal_without_certificate_is_still_capped() {
        let now = 100_000;
        let mut state = create_test_empty_state();
        let mut entry = DomainEntry::new(Some(TaskKind::Renew), now - 100);
        entry.taken_at = Some(now - 100);
        entry.failures_count = MAX_TASK_FAILURES - 1;
        state.domains.insert("never-issued.com".to_string(), entry);
        let task = ScheduledTask::new(
            TaskKind::Renew,
            "never-issued.com".to_string(),
            now - 100,
            None,
            None,
            None,
        );
        fail_task(
            &mut state,
            &task,
            TaskFailReason::GenericFailure("x".into()),
            now,
        );
        let entry = state.domains.get(&"never-issued.com".to_string()).unwrap();
        assert_eq!(entry.task, None);
    }

    #[test]
    fn test_cleanup_advances_last_change_only_when_removing_listed_domains() {
        let mut state = create_test_empty_state();
        let now = 1_000_000;

        // Removing a registration that never got a certificate changes nothing listed
        let stale = DomainEntry::new(None, now - UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs());
        state.domains.insert("unregistered.com".to_string(), stale);
        state.cleanup_stale_domains(now, None);
        assert!(state.domains.get(&"unregistered.com".to_string()).is_none());
        assert_eq!(*state.last_change.get(), 0);

        // Removing a listed domain whose certificate expired long ago does
        let renewal_at = now - EXPIRED_DOMAIN_EXPIRATION_TIME.as_secs() - 3400;
        insert_registered(&mut state, "expired.com", renewal_at);
        state.cleanup_stale_domains(now, None);
        assert!(state.domains.get(&"expired.com".to_string()).is_none());
        assert_eq!(*state.last_change.get(), now);
    }

    #[test]
    fn test_cleanup_stale_domains() {
        let mut state = create_test_empty_state();
        let now = 1_000_000;
        let expiration_time = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        // Scenario 1: Domain with valid certificate should NOT be removed
        {
            let mut domain_with_cert = DomainEntry::new(None, now - expiration_time - 3600);
            domain_with_cert.canister_id = Some(canister_id);
            domain_with_cert.not_after = Some(now + 3600); // Expires in 1 hour
            state
                .domains
                .insert("has-cert.com".to_string(), domain_with_cert);
        }

        // Scenario 2: Old unregistered domain with a pending (queued or backing off) task
        // should be removed, a pending task must not hold a registry slot indefinitely
        {
            let domain_with_task =
                DomainEntry::new(Some(TaskKind::Issue), now - expiration_time - 3600);
            state
                .domains
                .insert("has-task.com".to_string(), domain_with_task);

            let mut backing_off =
                DomainEntry::new(Some(TaskKind::Issue), now - expiration_time - 3600);
            backing_off.failures_count = 5;
            backing_off.last_fail_time = Some(now - 10);
            backing_off.taken_at = Some(now - TASK_TIMEOUT.as_secs()); // Lease timed out
            state
                .domains
                .insert("backing-off.com".to_string(), backing_off);

            // ... unless its task is being executed by a worker right now
            let mut in_flight =
                DomainEntry::new(Some(TaskKind::Issue), now - expiration_time - 3600);
            in_flight.taken_at = Some(now - 10);
            state.domains.insert("in-flight.com".to_string(), in_flight);
        }

        // Scenario 3: Fresh unregistered domain should NOT be removed
        {
            let fresh_domain = DomainEntry::new(None, now - 3600); // Created 1 hour ago
            state.domains.insert("fresh.com".to_string(), fresh_domain);
        }

        // Scenario 4: Old unregistered domain should be removed
        {
            let mut old_domain = DomainEntry::new(None, now - expiration_time - 3600); // Expired expiration time + 1 hour ago
            old_domain.failures_count = 2; // Some failures, but no cert or task
            old_domain.last_fail_time = Some(now - 2000);
            old_domain.last_failure_reason =
                Some(TaskFailReason::GenericFailure("Some error".to_string()));
            state.domains.insert("old.com".to_string(), old_domain);
        }

        // Scenario 5: Unregistered domain exactly at expiration threshold should be removed
        {
            let expired_domain = DomainEntry::new(None, now - expiration_time);
            state
                .domains
                .insert("just-expired.com".to_string(), expired_domain);
        }

        // Scenario 6: Domain with certificate that expired more than 7 days ago should be removed
        {
            let expired_grace = EXPIRED_DOMAIN_EXPIRATION_TIME.as_secs();
            let mut expired_cert_domain = DomainEntry::new(Some(TaskKind::Renew), now - 10000);
            expired_cert_domain.canister_id = Some(canister_id);
            expired_cert_domain.not_before = Some(now - 900_000);
            expired_cert_domain.not_after = Some(now - expired_grace - 3600); // Expired >7 days ago
            state
                .domains
                .insert("expired-cert.com".to_string(), expired_cert_domain);
            state.certificates.insert(
                "expired-cert.com".to_string(),
                CertificateEntry {
                    enc_cert: b"cert_data".to_vec(),
                    enc_priv_key: b"key_data".to_vec(),
                },
            );
        }

        // Scenario 7: Domain with certificate that expired less than 7 days ago should NOT be removed
        {
            let mut recent_expired = DomainEntry::new(None, now - 10000);
            recent_expired.canister_id = Some(canister_id);
            recent_expired.not_before = Some(now - 10000);
            recent_expired.not_after = Some(now - 3600); // Expired 1 hour ago (< 7 days)
            state
                .domains
                .insert("recently-expired-cert.com".to_string(), recent_expired);
        }

        // Verify state
        assert_eq!(state.domains.len(), 9);

        // Run cleanup
        state.cleanup_stale_domains(now, None);

        // Verify results - 4 domains remain (has-cert, in-flight, fresh, recently-expired-cert)
        assert_eq!(state.domains.len(), 4);

        // Remaining domains
        assert!(state.domains.get(&"has-cert.com".to_string()).is_some());
        assert!(state.domains.get(&"in-flight.com".to_string()).is_some());
        assert!(state.domains.get(&"fresh.com".to_string()).is_some());
        assert!(
            state
                .domains
                .get(&"recently-expired-cert.com".to_string())
                .is_some()
        );

        // Removed domains
        assert!(state.domains.get(&"has-task.com".to_string()).is_none());
        assert!(state.domains.get(&"backing-off.com".to_string()).is_none());
        assert!(state.domains.get(&"old.com".to_string()).is_none());
        assert!(state.domains.get(&"just-expired.com".to_string()).is_none());
        assert!(state.domains.get(&"expired-cert.com".to_string()).is_none());

        // The certificate for a removed domain must not linger orphaned
        assert!(
            state
                .certificates
                .get(&"expired-cert.com".to_string())
                .is_none()
        );
    }

    #[test]
    fn test_successful_task_regroups_the_domain_by_its_confirmed_canister() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let old = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let new = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();

        // Registered for `old`, the domain was since repointed to `new`, which the worker's
        // validation derives when executing the task
        let mut entry = DomainEntry::new(Some(TaskKind::Renew), now);
        entry.canister_id = Some(old);
        entry.validated_canister_id = Some(old);
        entry.taken_at = Some(now);
        state.domains.insert("test.com".to_string(), entry);

        state
            .submit_task_result(
                TaskResult {
                    domain: "test.com".to_string(),
                    task_id: now,
                    task_kind: TaskKind::Renew,
                    outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                        canister_id: new,
                        enc_cert: b"certificate_data".to_vec(),
                        enc_priv_key: b"private_key_data".to_vec(),
                        not_before: 1000,
                        not_after: 2000,
                    })),
                    duration_secs: 30,
                    order_created: None,
                    rate_limit: None,
                },
                now,
            )
            .unwrap();

        let entry = state.domains.get(&"test.com".to_string()).unwrap();
        assert_eq!(task_group(&entry), TaskGroup::Canister(new));
    }

    #[test]
    fn test_submit_task_result_domain_not_found() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let task_id = 1;

        let task_result = TaskResult {
            domain: "nonexistent.com".to_string(),
            task_id,
            task_kind: TaskKind::Issue,
            outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                canister_id: Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap(),
                enc_cert: b"certificate_data".to_vec(),
                enc_priv_key: b"private_key_data".to_vec(),
                not_before: 1000,
                not_after: 2000,
            })),
            duration_secs: 30,
            order_created: None,
            rate_limit: None,
        };

        let result = state.submit_task_result(task_result, now);
        assert!(matches!(
            result,
            Err(SubmitTaskError::DomainNotFound(domain)) if domain == "nonexistent.com"
        ));
    }

    #[test]
    fn test_submit_task_result_invalid_task_id() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let wrong_task_id = 1;
        let correct_task_id = 2;

        // Create a domain with a taken task
        let mut domain = DomainEntry::new(Some(TaskKind::Issue), now);
        domain.taken_at = Some(correct_task_id);
        state.domains.insert("test.com".to_string(), domain);

        let task_result = TaskResult {
            domain: "test.com".to_string(),
            task_id: wrong_task_id,
            task_kind: TaskKind::Issue,
            outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                canister_id: Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap(),
                enc_cert: b"certificate_data".to_vec(),
                enc_priv_key: b"private_key_data".to_vec(),
                not_before: 1000,
                not_after: 2000,
            })),
            duration_secs: 30,
            order_created: None,
            rate_limit: None,
        };

        let result = state.submit_task_result(task_result, now);
        assert!(matches!(
            result,
            Err(SubmitTaskError::NonExistingTaskSubmitted(task_id)) if task_id == wrong_task_id
        ));

        // Verify domain state unchanged
        let domain_entry = state.domains.get(&"test.com".to_string()).unwrap();
        assert_eq!(domain_entry.taken_at, Some(correct_task_id));
        assert_eq!(domain_entry.task, Some(TaskKind::Issue));
    }

    #[test]
    fn test_submit_task_result_success_issue_new_certificate() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let task_id = 2u64;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        // Create a domain with an Issue task
        let mut domain = DomainEntry::new(Some(TaskKind::Issue), now);
        domain.taken_at = Some(task_id);
        domain.canister_id = Some(canister_id);
        state.domains.insert("test.com".to_string(), domain);

        let certificate_data = b"certificate_data".to_vec();
        let private_key_data = b"private_key_data".to_vec();
        let not_before = 1000u64;
        let not_after = 2000u64;
        let task_result = TaskResult {
            domain: "test.com".to_string(),
            task_id,
            task_kind: TaskKind::Issue,
            outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                canister_id,
                enc_cert: certificate_data.clone(),
                enc_priv_key: private_key_data.clone(),
                not_before,
                not_after,
            })),
            duration_secs: 30,
            order_created: None,
            rate_limit: None,
        };

        let result = state.submit_task_result(task_result, now);
        assert!(result.is_ok());

        // Verify domain state updated correctly
        let domain_entry = state.domains.get(&"test.com".to_string()).unwrap();
        assert_eq!(domain_entry.not_before, Some(not_before));
        assert_eq!(domain_entry.not_after, Some(not_after));
        assert_eq!(domain_entry.canister_id, Some(canister_id));
        assert_eq!(domain_entry.task, None);
        assert_eq!(domain_entry.taken_at, None);
        assert_eq!(domain_entry.failures_count, 0);
        assert_eq!(domain_entry.rate_limit_failures_count, 0);
        assert_eq!(domain_entry.last_fail_time, None);
        assert_eq!(domain_entry.last_failure_reason, None);

        // Verify the certificate landed in the certificates map, not the domain entry
        let cert = state.certificates.get(&"test.com".to_string()).unwrap();
        assert_eq!(cert.enc_cert, certificate_data);
        assert_eq!(cert.enc_priv_key, private_key_data);

        // Verify last_change timestamp updated
        assert_eq!(*state.last_change.get(), now);
    }

    #[test]
    fn test_submit_task_result_success_update_certificate() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let task_id = 2u64;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let new_canister_id = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();

        // Create a domain with an Update task and existing certificate
        let mut domain = DomainEntry::new(Some(TaskKind::Update), now);
        domain.taken_at = Some(task_id);
        domain.canister_id = Some(canister_id);
        domain.not_after = Some(now + 1000);
        state.domains.insert("test.com".to_string(), domain);
        state.certificates.insert(
            "test.com".to_string(),
            CertificateEntry {
                enc_cert: b"old_certificate".to_vec(),
                enc_priv_key: b"old_private_key".to_vec(),
            },
        );
        sync_listing(&mut state);

        let task_result = TaskResult {
            domain: "test.com".to_string(),
            task_id,
            task_kind: TaskKind::Update,
            outcome: TaskOutcome::Success(TaskOutput::Update(new_canister_id)),
            duration_secs: 30,
            order_created: None,
            rate_limit: None,
        };

        let result = state.submit_task_result(task_result, now);
        assert!(result.is_ok());

        // Verify domain state updated correctly
        let domain_entry = state.domains.get(&"test.com".to_string()).unwrap();
        assert_eq!(domain_entry.canister_id, Some(new_canister_id));
        assert_eq!(domain_entry.task, None);
        assert_eq!(domain_entry.taken_at, None);
        assert_eq!(domain_entry.failures_count, 0);
        assert_eq!(domain_entry.rate_limit_failures_count, 0);
        assert_eq!(domain_entry.last_fail_time, None);
        assert_eq!(domain_entry.last_failure_reason, None);
        // Certificate and private key should remain unchanged
        let cert = state.certificates.get(&"test.com".to_string()).unwrap();
        assert_eq!(cert.enc_cert, b"old_certificate");
        assert_eq!(cert.enc_priv_key, b"old_private_key");

        // Verify last_change timestamp updated
        assert_eq!(*state.last_change.get(), now);
    }

    #[test]
    fn test_submit_task_result_success_delete_domain() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let task_id = 2u64;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        // Create a registered domain with a Delete task
        let mut domain = DomainEntry::new(Some(TaskKind::Delete), now);
        domain.taken_at = Some(task_id);
        domain.canister_id = Some(canister_id);
        domain.not_after = Some(now + 1000);
        state.domains.insert("test.com".to_string(), domain);
        state.certificates.insert(
            "test.com".to_string(),
            CertificateEntry {
                enc_cert: b"certificate_data".to_vec(),
                enc_priv_key: b"private_key_data".to_vec(),
            },
        );
        sync_listing(&mut state);

        let task_result = TaskResult {
            domain: "test.com".to_string(),
            task_id,
            task_kind: TaskKind::Delete,
            outcome: TaskOutcome::Success(TaskOutput::Delete),
            duration_secs: 30,
            order_created: None,
            rate_limit: None,
        };

        let result = state.submit_task_result(task_result, now);
        assert!(result.is_ok());

        // Verify domain was completely removed
        assert!(state.domains.get(&"test.com".to_string()).is_none());

        // The certificate must not linger orphaned in the certificates map
        assert!(state.certificates.get(&"test.com".to_string()).is_none());

        // Verify last_change timestamp updated
        assert_eq!(*state.last_change.get(), now);
    }

    #[test]
    fn test_submit_task_result_success_renew_certificate() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let task_id = 42u64;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        // Create a domain with a Renew task
        let mut domain = DomainEntry::new(Some(TaskKind::Renew), now);
        domain.taken_at = Some(task_id);
        domain.canister_id = Some(canister_id);
        domain.not_before = Some(500);
        domain.not_after = Some(1500);
        state.domains.insert("test.com".to_string(), domain);
        state.certificates.insert(
            "test.com".to_string(),
            CertificateEntry {
                enc_cert: b"old_certificate".to_vec(),
                enc_priv_key: b"old_private_key".to_vec(),
            },
        );

        let new_certificate_data = b"new_certificate_data".to_vec();
        let new_private_key_data = b"new_private_key_data".to_vec();
        let new_not_before = 1000u64;
        let new_not_after = 2500u64;
        let task_result = TaskResult {
            domain: "test.com".to_string(),
            task_id,
            task_kind: TaskKind::Renew,
            outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                canister_id,
                enc_cert: new_certificate_data.clone(),
                enc_priv_key: new_private_key_data.clone(),
                not_before: new_not_before,
                not_after: new_not_after,
            })),
            duration_secs: 45,
            order_created: None,
            rate_limit: None,
        };

        let result = state.submit_task_result(task_result, now);
        assert!(result.is_ok());

        // Verify domain state updated correctly
        let domain_entry = state.domains.get(&"test.com".to_string()).unwrap();
        assert_eq!(domain_entry.not_before, Some(new_not_before));
        assert_eq!(domain_entry.not_after, Some(new_not_after));
        assert_eq!(domain_entry.task, None);
        assert_eq!(domain_entry.taken_at, None);
        assert_eq!(domain_entry.failures_count, 0);
        assert_eq!(domain_entry.rate_limit_failures_count, 0);
        assert_eq!(domain_entry.last_fail_time, None);
        assert_eq!(domain_entry.last_failure_reason, None);

        // Verify the certificate was replaced with the new one
        let cert = state.certificates.get(&"test.com".to_string()).unwrap();
        assert_eq!(cert.enc_cert, new_certificate_data);
        assert_eq!(cert.enc_priv_key, new_private_key_data);

        // Verify last_change timestamp updated
        assert_eq!(*state.last_change.get(), now);
    }

    #[test]
    fn test_last_change_only_advances_when_listed_data_changes() {
        let mut state = create_test_empty_state();
        let now = 50_000;
        insert_registered(&mut state, "d.com", now + 100_000);
        let stored = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let other = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let run_update = |state: &mut CanisterState, canister_id, now| {
            state.try_add_task(input_task("d.com", TaskKind::Update), now)?;
            let task = state.fetch_next_task(now).unwrap().unwrap();
            let result = TaskResult {
                domain: "d.com".to_string(),
                task_id: task.id,
                task_kind: TaskKind::Update,
                outcome: TaskOutcome::Success(TaskOutput::Update(canister_id)),
                duration_secs: 1,
                order_created: None,
                rate_limit: None,
            };
            state.submit_task_result(result, now).unwrap();
            Ok::<_, TryAddTaskError>(())
        };

        // Repeated updates reporting the stored canister change nothing, nor delay a real one
        for t in now..now + 5 {
            run_update(&mut state, stored, t).unwrap();
            assert_eq!(*state.last_change.get(), 0);
        }

        // A changed mapping advances it, and further updates are refused for a while
        run_update(&mut state, other, now + 10).unwrap();
        assert_eq!(*state.last_change.get(), now + 10);
        let entry = state.domains.get(&"d.com".to_string()).unwrap();
        assert_eq!(entry.canister_id, Some(other));
        let next_allowed = now + 10 + MIN_CANISTER_UPDATE_INTERVAL.as_secs();
        assert!(matches!(
            run_update(&mut state, stored, next_allowed - 1),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        run_update(&mut state, stored, next_allowed).unwrap();
        assert_eq!(*state.last_change.get(), next_allowed);

        // Deleting a domain that was never listed changes nothing either
        let mut entry = DomainEntry::new(Some(TaskKind::Delete), now);
        entry.taken_at = Some(now);
        state.domains.insert("pending.com".to_string(), entry);
        let result = TaskResult {
            domain: "pending.com".to_string(),
            task_id: now,
            task_kind: TaskKind::Delete,
            outcome: TaskOutcome::Success(TaskOutput::Delete),
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };
        state.submit_task_result(result, next_allowed + 1).unwrap();
        assert_eq!(*state.last_change.get(), next_allowed);
    }

    #[test]
    fn test_bypass_retarget_advances_last_change_when_submitted() {
        let mut state = create_test_empty_state();
        let now = 50_000;
        insert_registered(&mut state, "d.com", now + 100_000);
        let other = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let mut task = input_task("d.com", TaskKind::Update);
        task.canister_id = Some(other);

        // The mapping changes on submission, so that is when consumers are signalled, even if
        // another change was already signalled within the same second
        state.last_change.set(now);
        state.try_add_task(task.clone(), now).unwrap();
        assert_eq!(*state.last_change.get(), now + 1);
        let scheduled = state.fetch_next_task(now).unwrap().unwrap();
        let result = TaskResult {
            domain: "d.com".to_string(),
            task_id: scheduled.id,
            task_kind: TaskKind::Update,
            outcome: TaskOutcome::Success(TaskOutput::Update(other)),
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };
        state.submit_task_result(result, now + 1).unwrap();
        assert_eq!(*state.last_change.get(), now + 1);

        // Retargeting is bound by the same interval (back to the canister of
        // `insert_registered`, as one to `other` again would change nothing)
        task.canister_id = Some(Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap());
        assert!(matches!(
            state.try_add_task(task, now + 2),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
    }

    #[test]
    fn test_renewal_changing_mapping_is_bound_by_update_interval() {
        let mut state = create_test_empty_state();
        let now = 50_000;
        insert_registered(&mut state, "d.com", now + 100_000);
        let other = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let mut entry = state.domains.get(&"d.com".to_string()).unwrap();
        entry.task = Some(TaskKind::Renew);
        entry.taken_at = Some(now);
        state.domains.insert("d.com".to_string(), entry);

        // A renewal that revalidates to another canister changes the mapping
        let result = TaskResult {
            domain: "d.com".to_string(),
            task_id: now,
            task_kind: TaskKind::Renew,
            outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                canister_id: other,
                enc_cert: b"cert".to_vec(),
                enc_priv_key: b"key".to_vec(),
                not_before: now,
                not_after: now + 200_000,
            })),
            duration_secs: 1,
            order_created: None,
            rate_limit: None,
        };
        state.submit_task_result(result, now).unwrap();
        let entry = state.domains.get(&"d.com".to_string()).unwrap();
        assert_eq!(entry.canister_changed_at, Some(now));
        assert!(matches!(
            state.try_add_task(input_task("d.com", TaskKind::Update), now + 1),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
    }

    /// An `Update` of `domain` validated against `canister_id`
    fn update_to(domain: &str, canister_id: Principal) -> InputTask {
        InputTask {
            validated_canister_id: Some(canister_id),
            ..input_task(domain, TaskKind::Update)
        }
    }

    #[test]
    fn test_update_keeping_the_mapping_takes_no_task_slot() {
        let mut state = create_test_empty_state();
        let now = 50_000;
        let stored = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let other = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        insert_registered(&mut state, "d.com", now + 100_000);
        let entry = state.domains.get(&"d.com".to_string()).unwrap();

        // An `Update` validated against the stored canister, submitted again and again, is
        // accepted but changes nothing: it's neither queued nor dispatched
        for i in 0..3 {
            state
                .try_add_task(update_to("d.com", stored), now + i)
                .unwrap();
            assert_eq!(state.domains.get(&"d.com".to_string()).unwrap(), entry);
        }
        assert!(!state.has_next_task(now + 3).unwrap());
        assert!(state.fetch_next_task(now + 3).unwrap().is_none());
        assert!(state.group_queue.groups.is_empty());

        // The owner's `Update` or `Delete` sent right afterwards is accepted
        state
            .try_add_task(update_to("d.com", other), now + 3)
            .unwrap();
        let entry = state.domains.get(&"d.com".to_string()).unwrap();
        assert_eq!(
            (entry.task, entry.validated_canister_id),
            (Some(TaskKind::Update), Some(other))
        );
        let mut state = create_test_empty_state();
        insert_registered(&mut state, "d.com", now + 100_000);
        state.try_add_task(update_to("d.com", stored), now).unwrap();
        state
            .try_add_task(input_task("d.com", TaskKind::Delete), now)
            .unwrap();
        assert_eq!(
            state.domains.get(&"d.com".to_string()).unwrap().task,
            Some(TaskKind::Delete)
        );

        // An `Update` from a client that doesn't send the validated canister is queued, as it
        // isn't known to keep the mapping
        let mut state = create_test_empty_state();
        insert_registered(&mut state, "d.com", now + 100_000);
        state
            .try_add_task(input_task("d.com", TaskKind::Update), now)
            .unwrap();
        assert_eq!(
            state.domains.get(&"d.com".to_string()).unwrap().task,
            Some(TaskKind::Update)
        );

        // Neither is an `Update` of a bypass-registered domain that keeps its canister, with
        // the bypass token or without it (then a worker keeps the stored canister anyway)
        let mut state = create_test_empty_state();
        let mut issue = input_task("bypass.com", TaskKind::Issue);
        issue.canister_id = Some(other);
        state.try_add_task(issue, now).unwrap();
        let task = state.fetch_next_task(now).unwrap().unwrap();
        issue_certificate(&mut state, &task, now);
        let entry = state.domains.get(&"bypass.com".to_string()).unwrap();
        let bypass_canister = entry.canister_id.unwrap();
        let mut bypass_update = input_task("bypass.com", TaskKind::Update);
        bypass_update.canister_id = Some(bypass_canister);
        bypass_update.validated_canister_id = Some(bypass_canister);
        for task in [
            bypass_update.clone(),
            update_to("bypass.com", stored),
            input_task("bypass.com", TaskKind::Update),
        ] {
            state.try_add_task(task, now + 1).unwrap();
            assert_eq!(state.domains.get(&"bypass.com".to_string()).unwrap(), entry);
        }
        // ... unlike one that retargets it
        bypass_update.canister_id = Some(stored);
        state.try_add_task(bypass_update, now + 1).unwrap();
        let entry = state.domains.get(&"bypass.com".to_string()).unwrap();
        assert_eq!(
            (entry.task, entry.canister_id),
            (Some(TaskKind::Update), Some(stored))
        );

        // A domain without a certificate still can't be updated
        let mut state = create_test_empty_state();
        state
            .try_add_task(input_task("new.com", TaskKind::Issue), now)
            .unwrap();
        let mut entry = state.domains.get(&"new.com".to_string()).unwrap();
        entry.task = None;
        entry.canister_id = Some(stored);
        state.domains.insert("new.com".to_string(), entry);
        assert!(matches!(
            state.try_add_task(update_to("new.com", stored), now),
            Err(TryAddTaskError::MissingCertificateForUpdate(_))
        ));
    }

    #[test]
    fn test_delete_replaces_update_not_being_executed() {
        let now = 50_000;
        let other = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        // (whether the queued `Update` failed and backs off, whether its lease expired)
        for (failed, lease_expired) in [(false, false), (true, false), (false, true)] {
            let mut state = create_test_empty_state();
            insert_registered(&mut state, "d.com", now + 100_000);

            // An `Update` that anyone may have submitted, queued, backing off after a failed
            // attempt (with a long back-off), or with an expired lease
            state.try_add_task(update_to("d.com", other), now).unwrap();
            let mut late_result = None;
            if failed || lease_expired {
                let task = state.fetch_next_task(now).unwrap().unwrap();
                if failed {
                    let mut entry = state.domains.get(&"d.com".to_string()).unwrap();
                    entry.failures_count = 10;
                    state.domains.insert("d.com".to_string(), entry);
                    fail_task(
                        &mut state,
                        &task,
                        TaskFailReason::ValidationFailed("no".into()),
                        now,
                    );
                }
                late_result = Some(task);
            }
            let at = if lease_expired {
                now + TASK_TIMEOUT.as_secs()
            } else {
                now + 1
            };

            // The owner's `Delete` replaces it, and is dispatched right away
            state
                .try_add_task(input_task("d.com", TaskKind::Delete), at)
                .unwrap();
            let entry = state.domains.get(&"d.com".to_string()).unwrap();
            assert_eq!(
                (entry.task, entry.taken_at, entry.failures_count),
                (Some(TaskKind::Delete), None, 0)
            );
            let task = state.fetch_next_task(at).unwrap().unwrap();
            assert_eq!(
                (task.domain.as_str(), task.kind),
                ("d.com", TaskKind::Delete)
            );

            // A late result of the replaced `Update` isn't taken for it
            if let Some(update) = late_result {
                assert!(matches!(
                    state.submit_task_result(
                        TaskResult {
                            domain: "d.com".to_string(),
                            outcome: TaskOutcome::Success(TaskOutput::Update(other)),
                            task_id: update.id,
                            task_kind: TaskKind::Update,
                            duration_secs: 1,
                            order_created: None,
                            rate_limit: None,
                        },
                        at,
                    ),
                    Err(SubmitTaskError::NonExistingTaskSubmitted(_))
                ));
            }

            // The deletion completes
            state
                .submit_task_result(
                    TaskResult {
                        domain: "d.com".to_string(),
                        outcome: TaskOutcome::Success(TaskOutput::Delete),
                        task_id: task.id,
                        task_kind: TaskKind::Delete,
                        duration_secs: 1,
                        order_created: None,
                        rate_limit: None,
                    },
                    at,
                )
                .unwrap();
            assert!(!state.domains.contains_key(&"d.com".to_string()));
        }
    }

    #[test]
    fn test_update_being_executed_holds_the_task_slot() {
        let mut state = create_test_empty_state();
        let now = 50_000;
        let other = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let third = Principal::from_text("rno2w-sqaaa-aaaaa-aaacq-cai").unwrap();
        insert_registered(&mut state, "d.com", now + 100_000);
        state.try_add_task(update_to("d.com", other), now).unwrap();

        // Another `Update` replaces a queued one
        state
            .try_add_task(update_to("d.com", third), now + 1)
            .unwrap();
        let entry = state.domains.get(&"d.com".to_string()).unwrap();
        assert_eq!(
            (
                entry.task,
                entry.validated_canister_id,
                entry.task_created_at
            ),
            (Some(TaskKind::Update), Some(third), Some(now + 1))
        );

        // Neither replaces one that a worker is executing, until its lease expires
        let task = state.fetch_next_task(now + 1).unwrap().unwrap();
        for submitted in [
            update_to("d.com", other),
            input_task("d.com", TaskKind::Delete),
        ] {
            assert!(matches!(
                state.try_add_task(submitted, now + 2),
                Err(TryAddTaskError::AnotherTaskInProgress(_))
            ));
        }
        state
            .try_add_task(
                input_task("d.com", TaskKind::Delete),
                now + 1 + TASK_TIMEOUT.as_secs(),
            )
            .unwrap();
        assert!(matches!(
            state.submit_task_result(
                TaskResult {
                    domain: "d.com".to_string(),
                    outcome: TaskOutcome::Success(TaskOutput::Update(third)),
                    task_id: task.id,
                    task_kind: TaskKind::Update,
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                now + 1 + TASK_TIMEOUT.as_secs(),
            ),
            Err(SubmitTaskError::NonExistingTaskSubmitted(_))
        ));

        // ... and neither replaces a queued `Delete`
        assert!(matches!(
            state.try_add_task(update_to("d.com", other), now + 2 + TASK_TIMEOUT.as_secs()),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
    }

    #[test]
    fn test_update_keeping_the_mapping_does_not_hide_a_pending_task() {
        let now = 50_000;
        let stored = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let other = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let refused = |result| matches!(result, Err(TryAddTaskError::AnotherTaskInProgress(_)));

        // An `Update` to another canister that a worker is executing could still change the
        // mapping, so one keeping it (see `insert_registered`) is refused rather than accepted
        let mut state = create_test_empty_state();
        insert_registered(&mut state, "d.com", now + 100_000);
        state.try_add_task(update_to("d.com", other), now).unwrap();
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert!(refused(
            state.try_add_task(update_to("d.com", stored), now + 1)
        ));

        // Once no worker is executing it, it replaces it, so that the other's late result is
        // rejected and the mapping is kept
        let at = now + TASK_TIMEOUT.as_secs();
        state.try_add_task(update_to("d.com", stored), at).unwrap();
        let entry = state.domains.get(&"d.com".to_string()).unwrap();
        assert_eq!(
            (entry.task, entry.validated_canister_id, entry.taken_at),
            (Some(TaskKind::Update), Some(stored), None)
        );
        assert!(matches!(
            state.submit_task_result(
                TaskResult {
                    domain: "d.com".to_string(),
                    outcome: TaskOutcome::Success(TaskOutput::Update(other)),
                    task_id: task.id,
                    task_kind: TaskKind::Update,
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                at,
            ),
            Err(SubmitTaskError::NonExistingTaskSubmitted(_))
        ));
        assert_eq!(
            state.domains.get(&"d.com".to_string()).unwrap().canister_id,
            Some(stored)
        );

        // Neither is a pending `Delete`, which would remove the domain, nor a renewal, which
        // could change the mapping too, hidden by one: a renewal that is due (created by the
        // next dispatch) or being executed
        let mut state = create_test_empty_state();
        insert_registered(&mut state, "d.com", now + 100_000);
        state
            .try_add_task(input_task("d.com", TaskKind::Delete), now)
            .unwrap();
        insert_registered(&mut state, "r.com", now);
        let entry = state.domains.get(&"r.com".to_string()).unwrap();
        assert_eq!(entry.task, None);
        assert!(refused(state.try_add_task(update_to("r.com", stored), now)));
        assert_eq!(state.domains.get(&"r.com".to_string()).unwrap(), entry);
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(
            (task.domain.as_str(), task.kind),
            ("r.com", TaskKind::Renew)
        );
        for domain in ["d.com", "r.com"] {
            let entry = state.domains.get(&domain.to_string()).unwrap();
            assert!(refused(
                state.try_add_task(update_to(domain, stored), now + 1)
            ));
            assert_eq!(state.domains.get(&domain.to_string()).unwrap(), entry);
        }
    }

    #[test]
    fn test_resubmitted_update_keeps_its_place_and_back_off() {
        let mut state = create_test_empty_state();
        let now = 50_000;
        let target = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let third = Principal::from_text("rno2w-sqaaa-aaaaa-aaacq-cai").unwrap();
        let entry_of = |state: &CanisterState| state.domains.get(&"a.com".to_string()).unwrap();

        // Two `Update`s to the same canister, queued one after the other
        insert_registered(&mut state, "a.com", now + 100_000);
        insert_registered(&mut state, "b.com", now + 100_000);
        state.try_add_task(update_to("a.com", target), now).unwrap();
        state
            .try_add_task(update_to("b.com", target), now + 1)
            .unwrap();

        // Submitting the older one again changes nothing, so it keeps its place
        let entry = entry_of(&state);
        state
            .try_add_task(update_to("a.com", target), now + 2)
            .unwrap();
        assert_eq!(entry_of(&state), entry);
        let task = state.fetch_next_task(now + 2).unwrap().unwrap();
        assert_eq!(task.domain, "a.com");

        // ... and its back-off once it failed: it isn't retried before the other is
        // dispatched, nor before its back-off ends
        fail_task(
            &mut state,
            &task,
            TaskFailReason::ValidationFailed("no".into()),
            now + 3,
        );
        let entry = entry_of(&state);
        state
            .try_add_task(update_to("a.com", target), now + 4)
            .unwrap();
        assert_eq!(entry_of(&state), entry);
        let task = state.fetch_next_task(now + 4).unwrap().unwrap();
        assert_eq!(task.domain, "b.com");
        assert!(state.fetch_next_task(now + 4).unwrap().is_none());

        // One from a client that doesn't send the validated canister can't be told apart from
        // it, so it's refused rather than replace it
        assert!(matches!(
            state.try_add_task(input_task("a.com", TaskKind::Update), now + 5),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        assert_eq!(entry_of(&state), entry);

        // One to another canister replaces it
        state
            .try_add_task(update_to("a.com", third), now + 6)
            .unwrap();
        let entry = entry_of(&state);
        assert_eq!(
            (
                entry.validated_canister_id,
                entry.task_created_at,
                entry.failures_count
            ),
            (Some(third), Some(now + 6), 0)
        );

        // A retarget with the bypass token, submitted again, changes nothing either
        let mut bypass = update_to("a.com", target);
        bypass.canister_id = Some(target);
        state.try_add_task(bypass.clone(), now + 7).unwrap();
        let entry = entry_of(&state);
        assert_eq!(
            (entry.canister_id, entry.task_created_at),
            (Some(target), Some(now + 7))
        );
        state.try_add_task(bypass, now + 8).unwrap();
        assert_eq!(entry_of(&state), entry);
    }

    #[test]
    fn test_resubmitted_update_does_not_hide_an_outstanding_attempt() {
        let mut state = create_test_empty_state();
        let now = 50_000;
        let stored = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
        let target = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let third = Principal::from_text("rno2w-sqaaa-aaaaa-aaacq-cai").unwrap();
        let entry_of = |state: &CanisterState| state.domains.get(&"d.com".to_string()).unwrap();
        insert_registered(&mut state, "d.com", now + 100_000);
        state.try_add_task(update_to("d.com", target), now).unwrap();

        // A worker executing the `Update` validates the domain again, and may resolve another
        // canister than the one it was submitted for (e.g. if its DNS records changed since).
        // So while the attempt is leased, the same `Update` is refused rather than accepted.
        let task = state.fetch_next_task(now).unwrap().unwrap();
        let entry = entry_of(&state);
        assert!(matches!(
            state.try_add_task(update_to("d.com", target), now + 1),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        assert_eq!(entry_of(&state), entry);

        // Once its lease expired, it replaces the attempt, whose late result is rejected
        let at = now + TASK_TIMEOUT.as_secs();
        state.try_add_task(update_to("d.com", target), at).unwrap();
        let entry = entry_of(&state);
        assert_eq!(
            (entry.task, entry.taken_at, entry.task_created_at),
            (Some(TaskKind::Update), None, Some(at))
        );
        assert!(matches!(
            state.submit_task_result(
                TaskResult {
                    domain: "d.com".to_string(),
                    outcome: TaskOutcome::Success(TaskOutput::Update(third)),
                    task_id: task.id,
                    task_kind: TaskKind::Update,
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                at,
            ),
            Err(SubmitTaskError::NonExistingTaskSubmitted(_))
        ));
        assert_eq!(entry_of(&state).canister_id, Some(stored));

        // ... and it's attempted again
        let task = state.fetch_next_task(at).unwrap().unwrap();
        assert_eq!(
            (task.domain.as_str(), task.kind),
            ("d.com", TaskKind::Update)
        );
    }

    #[test]
    fn test_resubmitted_update_does_not_hide_a_due_renewal() {
        let mut state = create_test_empty_state();
        let now = 50_000;
        let renewal_at = now + 1000;
        let target = Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap();
        let entry_of =
            |state: &CanisterState, domain: &str| state.domains.get(&domain.to_string()).unwrap();
        insert_registered(&mut state, "d.com", renewal_at);
        insert_registered(&mut state, "q.com", renewal_at);
        state.try_add_task(update_to("d.com", target), now).unwrap();
        state.try_add_task(update_to("q.com", target), now).unwrap();

        // An `Update` that failed, submitted again before a renewal is due, changes nothing
        let task = state.fetch_next_task(now).unwrap().unwrap();
        assert_eq!(task.domain, "d.com");
        fail_task(
            &mut state,
            &task,
            TaskFailReason::ValidationFailed("no".into()),
            now + 1,
        );
        let entry = entry_of(&state, "d.com");
        state
            .try_add_task(update_to("d.com", target), now + 2)
            .unwrap();
        assert_eq!(entry_of(&state, "d.com"), entry);

        // Once the renewal is due, it takes the failed `Update`'s place, so the same `Update`
        // is refused rather than accepted and then dropped
        assert!(matches!(
            state.try_add_task(update_to("d.com", target), renewal_at),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        assert_eq!(entry_of(&state, "d.com"), entry);

        // Unlike one that didn't fail yet, which a renewal doesn't replace
        let entry = entry_of(&state, "q.com");
        state
            .try_add_task(update_to("q.com", target), renewal_at)
            .unwrap();
        assert_eq!(entry_of(&state, "q.com"), entry);
        let mut dispatched = Vec::new();
        while let Some(task) = state.fetch_next_task(renewal_at).unwrap() {
            dispatched.push((task.domain, task.kind));
        }
        dispatched.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            dispatched,
            [
                ("d.com".to_string(), TaskKind::Renew),
                ("q.com".to_string(), TaskKind::Update)
            ]
        );
    }

    #[test]
    fn test_submit_task_result_clears_previous_failure_state() {
        let mut state = create_test_empty_state();
        let now = 1000;
        let task_id = 42u64;
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        // Create a domain with previous failures and a new task
        let mut domain = DomainEntry::new(Some(TaskKind::Issue), now);
        domain.taken_at = Some(task_id);
        domain.canister_id = Some(canister_id);
        domain.failures_count = 5;
        domain.rate_limit_failures_count = 3;
        domain.last_fail_time = Some(now - 100);
        domain.last_failure_reason =
            Some(TaskFailReason::GenericFailure("Previous error".to_string()));
        state.domains.insert("test.com".to_string(), domain);

        let certificate_data = b"certificate_data".to_vec();
        let private_key_data = b"private_key_data".to_vec();
        let task_result = TaskResult {
            domain: "test.com".to_string(),
            task_id,
            task_kind: TaskKind::Issue,
            outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                canister_id,
                enc_cert: certificate_data.clone(),
                enc_priv_key: private_key_data.clone(),
                not_before: 1000,
                not_after: 2000,
            })),
            duration_secs: 40,
            order_created: None,
            rate_limit: None,
        };

        let result = state.submit_task_result(task_result, now);
        assert!(result.is_ok());

        // Verify all failure state was cleared on success
        let domain_entry = state.domains.get(&"test.com".to_string()).unwrap();
        let cert = state.certificates.get(&"test.com".to_string()).unwrap();
        assert_eq!(cert.enc_cert, certificate_data);
        assert_eq!(cert.enc_priv_key, private_key_data);
        assert_eq!(domain_entry.task, None);
        assert_eq!(domain_entry.taken_at, None);
        assert_eq!(domain_entry.failures_count, 0);
        assert_eq!(domain_entry.rate_limit_failures_count, 0);
        assert_eq!(domain_entry.last_fail_time, None);
        assert_eq!(domain_entry.last_failure_reason, None);

        // Verify last_change timestamp updated
        assert_eq!(*state.last_change.get(), now);
    }

    #[test]
    fn test_canister_max_domains_storage() {
        let mut state = create_test_empty_state();
        state.max_domains = 1;
        let now = 1000;

        let task1 = InputTask {
            domain: "example.com".to_string(),
            kind: TaskKind::Issue,
            wildcard: None,
            canister_id: None,
            validated_canister_id: None,
        };
        let task2 = InputTask {
            domain: "example1.com".to_string(),
            kind: TaskKind::Issue,
            wildcard: None,
            canister_id: None,
            validated_canister_id: None,
        };

        // First task should succeed
        state.try_add_task(task1, now).unwrap();
        // Second task should fail due to max domains limit
        let result = state.try_add_task(task2, now);
        assert!(
            matches!(result, Err(TryAddTaskError::InternalError(err) ) if err == "Maximum domains count reached")
        );
    }

    #[test]
    fn test_full_registry_accepts_tasks_for_existing_domains() {
        let mut state = create_test_empty_state();
        state.max_domains = 3;
        let now = 1000;

        insert_registered(&mut state, "update.com", now + 100_000);
        insert_registered(&mut state, "delete.com", now + 100_000);
        // A never-issued entry whose `Issue` task ran out of retries
        state
            .domains
            .insert("retry.com".to_string(), DomainEntry::new(None, now - 100));
        assert_eq!(state.domains.len(), state.max_domains);

        // New entries are refused
        assert!(matches!(
            state.try_add_task(input_task("new.com", TaskKind::Issue), now),
            Err(TryAddTaskError::InternalError(err)) if err == "Maximum domains count reached"
        ));

        // Tasks for existing entries are subject to the normal checks only
        state
            .try_add_task(input_task("update.com", TaskKind::Update), now)
            .unwrap();
        state
            .try_add_task(input_task("delete.com", TaskKind::Delete), now)
            .unwrap();
        state
            .try_add_task(input_task("retry.com", TaskKind::Issue), now)
            .unwrap();
        assert!(matches!(
            state.try_add_task(input_task("delete.com", TaskKind::Delete), now),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));

        // The resubmitted registration gets a fresh expiration window
        assert_eq!(
            state
                .domains
                .get(&"retry.com".to_string())
                .unwrap()
                .created_at,
            now
        );
    }

    #[test]
    fn test_full_registry_of_pending_registrations_expires() {
        let mut state = create_test_empty_state();
        state.max_domains = 5;
        let start = 1000;

        for i in 0..state.max_domains {
            state
                .try_add_task(
                    input_task(&format!("pending-{i}.com"), TaskKind::Issue),
                    start,
                )
                .unwrap();
        }
        assert!(
            state
                .try_add_task(input_task("new.com", TaskKind::Issue), start)
                .is_err()
        );

        // No task is ever executed: entries are kept within the expiration window...
        let expiry = start + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        state.cleanup_stale_domains(expiry - 1, None);
        assert_eq!(state.domains.len(), state.max_domains);

        // ... and neither dispatched nor reclaimed later than that, although their tasks are
        // still queued (so re-leasing can't keep them alive)
        assert!(!state.has_next_task(expiry).unwrap());
        assert!(state.fetch_next_task(expiry).unwrap().is_none());
        state.cleanup_stale_domains(expiry, None);
        assert_eq!(state.domains.len(), 0);
        state
            .try_add_task(input_task("new.com", TaskKind::Issue), expiry)
            .unwrap();
    }

    #[test]
    fn test_unissued_registrations_are_bounded_per_registrant() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let day = UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let refused = |result| matches!(result, Err(TryAddTaskError::AnotherTaskInProgress(_)));

        // A registrant fills its share under its registrable domain (whatever client addresses
        // it submits from, which the canister doesn't see)
        let names: Vec<_> = (0..MAX_UNISSUED_PER_DOMAIN)
            .map(|i| format!("n{i}.attacker.com"))
            .collect();
        for name in &names {
            state.try_add_task(issue_for(name, b"a"), start).unwrap();
        }

        // Further names under it are refused, also with another canister
        for canister in [b"a", b"b"] {
            assert!(refused(
                state.try_add_task(issue_for("more.attacker.com", canister), start)
            ));
        }
        // ... but not names of another registrant
        state
            .try_add_task(issue_for("victim.com", b"v"), start)
            .unwrap();

        // The share of its canister is bounded too, however many registrable domains it uses
        let others = MAX_UNISSUED_PER_CANISTER - MAX_UNISSUED_PER_DOMAIN;
        for i in 0..others {
            state
                .try_add_task(issue_for(&format!("attacker-{i}.com"), b"a"), start)
                .unwrap();
        }
        assert!(refused(
            state.try_add_task(issue_for("attacker-more.com", b"a"), start)
        ));
        // ... and moving one of its registrations to it counts as well
        assert!(refused(
            state.try_add_task(issue_for("victim.com", b"a"), start + day)
        ));
        assert_eq!(
            state
                .domains
                .get(&"victim.com".to_string())
                .unwrap()
                .validated_canister_id,
            Some(Principal::from_slice(b"v"))
        );

        // Resubmitting its registrations once their window ended holds them again, without
        // making room for more
        let resubmitted = start + day;
        for name in &names {
            state
                .try_add_task(issue_for(name, b"a"), resubmitted)
                .unwrap();
        }
        assert!(refused(state.try_add_task(
            issue_for("more.attacker.com", b"c"),
            resubmitted
        )));
        assert!(refused(state.try_add_task(
            issue_for("attacker-more.com", b"a"),
            resubmitted
        )));
        state
            .try_add_task(issue_for("victim-2.com", b"v"), resubmitted)
            .unwrap();

        // Registrations that got their certificate don't count
        let task = loop {
            let task = state.fetch_next_task(resubmitted).unwrap().unwrap();
            if task.domain == names[0] {
                break task;
            }
        };
        issue_certificate(&mut state, &task, resubmitted);
        state
            .try_add_task(issue_for("more.attacker.com", b"c"), resubmitted)
            .unwrap();

        // Nor those that were removed once they expired
        state.cleanup_stale_domains(start + 2 * day, None);
        state
            .try_add_task(issue_for("attacker-more.com", b"a"), start + 2 * day)
            .unwrap();

        // A submission with the bypass token isn't bound
        let mut bypass = input_task("bypass.attacker.com", TaskKind::Issue);
        bypass.canister_id = Some(Principal::from_slice(b"a"));
        state.try_add_task(bypass, resubmitted).unwrap();
    }

    #[test]
    fn test_cleanup_removes_a_limited_number_of_stale_domains_per_run() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let total = MAX_REMOVED_ENTRIES_PER_CLEANUP + 5;

        for i in 0..total {
            state.domains.insert(
                format!("pending-{i}.com"),
                DomainEntry::new(Some(TaskKind::Issue), start),
            );
        }

        let expiry = start + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let next_key = state.cleanup_stale_domains(expiry, None);
        assert!(next_key.is_some());
        assert_eq!(state.domains.len(), 5);
        assert!(state.cleanup_stale_domains(expiry, next_key).is_none());
        assert_eq!(state.domains.len(), 0);
    }

    #[test]
    fn test_cleanup_scans_a_limited_number_of_domains_per_run() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let expiry = start + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();

        // Registered entries ordered before a stale one
        for i in 0..MAX_SCANNED_ENTRIES_PER_CLEANUP {
            let mut entry = DomainEntry::new(None, start);
            entry.not_after = Some(expiry * 2);
            state.domains.insert(format!("a-{i:06}.com"), entry);
        }
        state.domains.insert(
            "b-stale.com".to_string(),
            DomainEntry::new(Some(TaskKind::Issue), start),
        );

        // The first run stops before the stale entry, the next one resumes there
        let next_key = state.cleanup_stale_domains(expiry, None);
        assert_eq!(next_key.as_deref(), Some("b-stale.com"));
        assert!(state.domains.contains_key(&"b-stale.com".to_string()));
        assert!(state.cleanup_stale_domains(expiry, next_key).is_none());
        assert!(!state.domains.contains_key(&"b-stale.com".to_string()));
        assert_eq!(state.domains.len(), MAX_SCANNED_ENTRIES_PER_CLEANUP as u64);
    }

    #[test]
    fn test_expired_registration_can_be_resubmitted_before_cleanup() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let expiry = start + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();

        state
            .try_add_task(input_task("queued.com", TaskKind::Issue), start)
            .unwrap();
        state
            .try_add_task(input_task("leased.com", TaskKind::Issue), start)
            .unwrap();
        // Both had an attempt, so neither is starved once its window ends (see
        // `registration_starved`)
        for _ in 0..2 {
            let task = state.fetch_next_task(start).unwrap().unwrap();
            fail_task(
                &mut state,
                &task,
                TaskFailReason::Timeout { duration_secs: 1 },
                start,
            );
        }
        let lease_start = expiry - 60;
        let leased = state.fetch_next_task(lease_start).unwrap().unwrap();
        let lease_timeout = lease_start + TASK_TIMEOUT.as_secs();
        let queued = if leased.domain == "queued.com" {
            "leased.com"
        } else {
            "queued.com"
        };

        // A queued task of an expired registration doesn't block its resubmission...
        state
            .try_add_task(input_task(queued, TaskKind::Issue), expiry)
            .unwrap();
        assert_eq!(
            state.domains.get(&queued.to_string()).unwrap().created_at,
            expiry
        );
        assert_eq!(
            state.fetch_next_task(expiry).unwrap().unwrap().domain,
            queued
        );

        // ... but one being executed by a worker does, until its lease expires
        assert!(matches!(
            state.try_add_task(input_task(&leased.domain, TaskKind::Issue), expiry),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        state
            .try_add_task(input_task(&leased.domain, TaskKind::Issue), lease_timeout)
            .unwrap();

        // A late result of the expired lease isn't taken for the resubmitted task's
        assert!(matches!(
            state.submit_task_result(
                TaskResult {
                    domain: leased.domain.clone(),
                    outcome: TaskOutcome::Failure(TaskFailReason::RateLimited),
                    task_id: leased.id,
                    task_kind: leased.kind,
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                lease_timeout,
            ),
            Err(SubmitTaskError::NonExistingTaskSubmitted(_))
        ));
    }

    #[test]
    fn test_delete_of_expired_registration_is_completed_immediately() {
        let mut state = create_test_empty_state();
        let start = 1000;
        let expiry = start + UNREGISTERED_DOMAIN_EXPIRATION_TIME.as_secs();
        let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();

        for domain in ["queued.com", "leased.com"] {
            state
                .try_add_task(input_task(domain, TaskKind::Issue), start)
                .unwrap();
        }
        let mut bypass = input_task("bypass.com", TaskKind::Issue);
        bypass.canister_id = Some(canister_id);
        state.try_add_task(bypass, start).unwrap();
        state.domains.insert("leased.com".to_string(), {
            let mut entry = state.domains.get(&"leased.com".to_string()).unwrap();
            entry.taken_at = Some(expiry - 60);
            entry
        });

        // Within the expiration window a `Delete` doesn't replace the pending `Issue`
        assert!(matches!(
            state.try_add_task(input_task("queued.com", TaskKind::Delete), expiry - 1),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));

        // Afterwards it removes the entry right away, as its task would never be dispatched
        state
            .try_add_task(input_task("queued.com", TaskKind::Delete), expiry)
            .unwrap();
        assert!(state.domains.get(&"queued.com".to_string()).is_none());

        // ... still requiring the bypass token for a bypass-registered domain
        assert!(matches!(
            state.try_add_task(input_task("bypass.com", TaskKind::Delete), expiry),
            Err(TryAddTaskError::Unauthorized)
        ));
        let mut delete = input_task("bypass.com", TaskKind::Delete);
        delete.canister_id = Some(canister_id);
        state.try_add_task(delete, expiry).unwrap();
        assert!(state.domains.get(&"bypass.com".to_string()).is_none());

        // ... and not while a worker is executing its task
        assert!(matches!(
            state.try_add_task(input_task("leased.com", TaskKind::Delete), expiry),
            Err(TryAddTaskError::AnotherTaskInProgress(_))
        ));
        assert!(state.domains.get(&"leased.com".to_string()).is_some());
    }

    // ---------------------------------------------------------------------------------------
    // Certified listing
    // ---------------------------------------------------------------------------------------

    use ic_custom_domains_canister_api::certification::{
        CertifiedStateInfo, decode_tree, verify_changes, verify_page,
    };

    /// Deterministic pseudo-random numbers (xorshift64*)
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        fn pick<T: Copy>(&mut self, v: &[T]) -> T {
            v[self.below(v.len() as u64) as usize]
        }
    }

    const PROP_DOMAINS: &[&str] = &[
        "a.com", "a.com.x", "b.org", "c.net", "d.io", "E.dev", "f.app", "zz.top",
    ];

    fn prop_canisters() -> [Principal; 3] {
        [1, 2, 3].map(|n| Principal::from_slice(&[n; 10]))
    }

    /// One random operation on the registry, through the canister's methods
    fn random_step(state: &mut CanisterState, rng: &mut Rng, now: &mut u64) {
        let canisters = prop_canisters();

        match rng.below(10) {
            0..=2 => {
                let kind = rng.pick(&[
                    TaskKind::Issue,
                    TaskKind::Issue,
                    TaskKind::Update,
                    TaskKind::Delete,
                ]);
                // Bypass registrations name their canister, and may retarget it
                let canister_id = (rng.below(4) == 0).then(|| rng.pick(&canisters));
                let _ = state.try_add_task(
                    InputTask {
                        kind,
                        domain: rng.pick(PROP_DOMAINS).to_string(),
                        wildcard: None,
                        canister_id,
                        validated_canister_id: None,
                    },
                    *now,
                );
            }

            3..=6 => {
                let Ok(Some(task)) = state.fetch_next_task(*now) else {
                    return;
                };

                let outcome = if rng.below(4) == 0 {
                    TaskOutcome::Failure(TaskFailReason::GenericFailure("x".into()))
                } else {
                    TaskOutcome::Success(match task.kind {
                        TaskKind::Issue | TaskKind::Renew => {
                            TaskOutput::Issue(IssueCertificateOutput {
                                canister_id: task.canister_id.unwrap_or(rng.pick(&canisters)),
                                enc_cert: vec![rng.below(3) as u8; 4],
                                enc_priv_key: vec![7; 2],
                                not_before: *now,
                                not_after: *now + 90 * 86_400,
                            })
                        }
                        TaskKind::Update => TaskOutput::Update(rng.pick(&canisters)),
                        TaskKind::Delete => TaskOutput::Delete,
                    })
                };

                let _ = state.submit_task_result(
                    TaskResult {
                        domain: task.domain,
                        task_id: task.id,
                        task_kind: task.kind,
                        outcome,
                        duration_secs: 1,
                        order_created: None,
                        rate_limit: None,
                    },
                    *now,
                );
            }

            7 => {
                // A sweep, then the drops of tombstones that follow it
                let _ = state.cleanup_stale_domains(*now, None);
                while state.prune_tombstones(*now) {}
            }

            _ => *now += rng.pick(&[1, 60, 3_600, 30 * 86_400, 80 * 86_400]),
        }
    }

    /// The listing as the registry defines it
    fn expected_listing(state: &CanisterState) -> Vec<(String, [u8; 32])> {
        state
            .domains
            .iter()
            .filter_map(|e| {
                let domain = e.key().clone();
                state.listed_leaf(&domain).map(|leaf| (domain, leaf))
            })
            .collect()
    }

    fn stored_listing(state: &CanisterState) -> Vec<(String, ListingEntry)> {
        state
            .listing
            .iter()
            .map(|e| (e.key().clone(), e.value()))
            .collect()
    }

    fn leaves(listing: &[(String, ListingEntry)]) -> Vec<(String, [u8; 32])> {
        listing.iter().map(|(d, e)| (d.clone(), e.leaf)).collect()
    }

    type Record = (String, Principal, Vec<u8>, Vec<u8>);

    fn records(items: Vec<RegisteredDomain>) -> Vec<Record> {
        items
            .into_iter()
            .map(|r| (r.domain, r.canister_id, r.enc_cert, r.enc_priv_key))
            .collect()
    }

    /// Pages through the certified listing, verifying every page as a client does
    fn verified_listing(state: &CanisterState, limit: u32) -> Vec<Record> {
        let certified_data = state.certified.certified_data(*state.last_change.get());
        let mut start = None;
        let mut out = vec![];

        loop {
            let page = state
                .list_certificates_page_certified(
                    ListCertificatesPageInput {
                        start_key: start.clone(),
                        limit: Some(limit),
                    },
                    vec![],
                )
                .unwrap();

            let witness = decode_tree(&page.witness).unwrap();
            let root = verify_page(
                &certified_data,
                &witness,
                start.as_deref(),
                &page.items,
                page.next_key.as_deref(),
                page.last_change,
            )
            .unwrap_or_else(|e| panic!("page from {start:?}: {e}"));
            assert_eq!(root, state.certified.root());

            out.extend(records(page.items));
            match page.next_key {
                Some(next) => start = Some(next),
                None => return out,
            }
        }
    }

    fn uncertified_listing(state: &CanisterState) -> Vec<Record> {
        let mut start = None;
        let mut out = vec![];

        loop {
            let page = state
                .list_certificates_page(ListCertificatesPageInput {
                    start_key: start.clone(),
                    limit: Some(3),
                })
                .unwrap();

            out.extend(records(page.items));
            match page.next_key {
                Some(next) => start = Some(next),
                None => return out,
            }
        }
    }

    /// Checks that the stored listing, the certified tree and the certified pages all match
    /// what the registry defines (and `list_certificates_page` returns)
    fn check_listing(state: &CanisterState) {
        let expected = expected_listing(state);
        assert_eq!(leaves(&stored_listing(state)), expected, "stored listing");

        // The tree's root depends on its history, so compare its contents
        let certified = state
            .certified
            .iter()
            .map(|(d, l)| (d.to_string(), *l))
            .collect::<Vec<_>>();
        assert_eq!(certified, expected, "certified tree");

        let plain = uncertified_listing(state);
        for limit in [1, 2, 100] {
            assert_eq!(verified_listing(state, limit), plain, "limit {limit}");
        }

        check_log(state);
    }

    /// The log of changes as the stored listing and tombstones define it, in label order
    fn expected_log(state: &CanisterState) -> Vec<(Vec<u8>, [u8; 32])> {
        let mut log = stored_listing(state)
            .into_iter()
            .map(|(d, e)| (change_label(e.version, &d), e.leaf))
            .chain(state.tombstones.iter().map(|e| {
                (
                    change_label(e.value().version, e.key()),
                    tombstone_hash(e.key()),
                )
            }))
            .collect::<Vec<_>>();
        log.sort();
        log
    }

    /// Checks that the log of changes, its indexes and its certified pages match what the
    /// stored listing and tombstones define
    fn check_log(state: &CanisterState) {
        let expected = expected_log(state);
        let logged = state
            .certified
            .changes()
            .map(|(l, h)| (l.to_vec(), *h))
            .collect::<Vec<_>>();
        assert_eq!(logged, expected, "log of changes");

        let index = state
            .change_index
            .iter()
            .map(|(v, d)| change_label(*v, d))
            .collect::<Vec<_>>();
        assert_eq!(
            index,
            expected.iter().map(|(l, _)| l.clone()).collect::<Vec<_>>(),
            "index of the log"
        );

        let tombstones = state
            .tombstones
            .iter()
            .map(|e| (e.value().removed_at, e.value().version, e.key().clone()))
            .collect::<BTreeSet<_>>();
        assert_eq!(state.tombstone_index, tombstones, "index of the tombstones");
        for (_, _, domain) in &tombstones {
            assert!(state.listing.get(domain).is_none(), "{domain} is listed");
        }

        let floor = *state.log_floor.get();
        assert_eq!(state.certified.log_floor(), Some(floor));
        assert!(floor <= *state.last_change.get());
        assert!(tombstones.iter().all(|(_, v, _)| *v >= floor));

        // The whole log, page by page
        for limit in [1, 3, 100] {
            let changes = verified_changes(state, 0, limit);
            assert_eq!(changes.len(), expected.len(), "limit {limit}");
        }
    }

    /// Pages through the log of changes from after `since`, verifying every page as a client
    /// does
    fn verified_changes(state: &CanisterState, since: u64, limit: u32) -> Vec<RegistrationChange> {
        let certified_data = state.certified_data();
        let mut start = ChangeKey::after(since);
        let mut out = vec![];

        loop {
            let page = state
                .list_changes_certified(
                    ListChangesInput {
                        start: start.clone(),
                        limit: Some(limit),
                    },
                    vec![],
                )
                .unwrap();

            let witness = decode_tree(&page.witness).unwrap();
            let info = verify_changes(
                &certified_data,
                &witness,
                (start.version, &start.domain),
                &page.items,
                page.next_key
                    .as_ref()
                    .map(|k| (k.version, k.domain.as_str())),
                page.last_change,
            )
            .unwrap_or_else(|e| panic!("page from {start:?}: {e}"));
            assert_eq!(
                info,
                CertifiedStateInfo {
                    last_change: *state.last_change.get(),
                    root: state.certified.root(),
                    log_floor: Some(*state.log_floor.get()),
                }
            );

            out.extend(page.items);
            match page.next_key {
                Some(next) => start = next,
                None => return out,
            }
        }
    }

    /// What a client that read `base` (the listed registrations of the version `since`) has
    /// after applying the changes since
    fn apply_changes(
        state: &CanisterState,
        base: &[Record],
        since: u64,
        limit: u32,
    ) -> Vec<Record> {
        let mut records = base
            .iter()
            .map(|r| (r.0.clone(), r.clone()))
            .collect::<BTreeMap<_, _>>();

        for change in verified_changes(state, since, limit) {
            match change.registered_domain() {
                Some(r) => {
                    records.insert(
                        r.domain.clone(),
                        (r.domain, r.canister_id, r.enc_cert, r.enc_priv_key),
                    );
                }
                None => {
                    records.remove(&change.domain);
                }
            }
        }

        records.into_values().collect()
    }

    #[test]
    fn test_listing_follows_the_registry() {
        let mut changes = 0;
        let mut replayed = 0;
        let mut pruned = 0;

        for seed in 1..=40u64 {
            let mut state = create_test_empty_state();
            assert!(state.build_listing_step(u64::MAX, usize::MAX));
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut now = 1_000_000;
            // The listed registrations at each version, as clients read them
            let mut snapshots = vec![(*state.last_change.get(), vec![])];

            for step in 0..400 {
                let before = stored_listing(&state);
                let before_change = *state.last_change.get();

                random_step(&mut state, &mut rng, &mut now);

                let after = stored_listing(&state);
                let after_change = *state.last_change.get();
                let changed = leaves(&before) != leaves(&after);

                // Without upgrades, `last_change` moves exactly when the listing does, and
                // versions its changes
                assert_eq!(
                    after_change != before_change,
                    changed,
                    "seed {seed} step {step}"
                );
                if changed {
                    changes += 1;
                    assert!(after_change > before_change);
                    for (domain, entry) in &after {
                        let previous = before.iter().find(|(d, _)| d == domain);
                        if previous.map(|(_, e)| e.leaf) != Some(entry.leaf) {
                            assert_eq!(entry.version, after_change, "{domain}");
                        }
                    }
                }

                check_listing(&state);

                // A client that read the registrations of an earlier version catches up with
                // the changes since, as long as the log still holds them all
                let current = uncertified_listing(&state);
                if changed {
                    snapshots.push((after_change, current.clone()));
                }
                let (since, base) = &snapshots[rng.below(snapshots.len() as u64) as usize];
                if *since >= *state.log_floor.get() {
                    let limit = rng.pick(&[1, 2, 100]);
                    assert_eq!(
                        apply_changes(&state, base, *since, limit),
                        current,
                        "seed {seed} step {step}: changes since {since}"
                    );
                    replayed += 1;
                } else {
                    pruned += 1;
                }
            }
        }

        // The operations must have exercised the listing, and the log
        assert!(changes > 500, "only {changes} changes");
        assert!(replayed > 5_000, "only {replayed} replays");
        assert!(pruned > 500, "only {pruned} replays of pruned changes");
    }

    #[test]
    fn test_migration_records_removals_of_domains_it_did_not_reach() {
        let mut state = create_test_empty_state();
        let now = 1_000;
        let canister_id = Principal::from_slice(&[1; 10]);

        // Registered by a version that kept no listing, the second with a `Delete` underway
        for (domain, task) in [("a.com", None), ("b.com", Some(TaskKind::Delete))] {
            let mut entry = DomainEntry::new(task, now);
            entry.canister_id = Some(canister_id);
            entry.not_after = Some(now + 1_000);
            entry.taken_at = task.map(|_| 7);
            state.domains.insert(domain.to_string(), entry);
            state.certificates.insert(
                domain.to_string(),
                CertificateEntry {
                    enc_cert: domain.as_bytes().to_vec(),
                    enc_priv_key: vec![1],
                },
            );
        }

        // The migration only processes "a.com" for now: "b.com" isn't in the stored listing
        state.start_listing_build(0);
        assert!(!state.build_listing_step(u64::MAX, 1));
        assert!(state.listing.get(&"b.com".to_string()).is_none());
        let before = *state.last_change.get();

        // `list_certificates_page` listed "b.com": removing it is a change for its clients
        state
            .submit_task_result(
                TaskResult {
                    domain: "b.com".to_string(),
                    task_id: 7,
                    task_kind: TaskKind::Delete,
                    outcome: TaskOutcome::Success(TaskOutput::Delete),
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                now + 10,
            )
            .unwrap();
        assert!(
            *state.last_change.get() > before,
            "the removal must advance last_change"
        );

        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        check_listing(&state);
    }

    #[test]
    fn test_certified_data_matches_no_witness_while_building() {
        let mut state = create_test_empty_state();
        for i in 0..3 {
            insert_registered(&mut state, &format!("d{i}.com"), 50_000);
        }

        // The certified data of before the build must not stay: certify nothing meanwhile
        state.start_listing_build(0);
        assert!(!state.build_listing_step(u64::MAX, 1));
        assert_eq!(state.certified_data(), [0; 32]);

        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let certified_data = state.certified_data();
        assert_ne!(certified_data, [0; 32]);
        assert_eq!(
            certified_data,
            state.certified.certified_data(*state.last_change.get())
        );
    }

    #[test]
    fn test_listing_build_resumes_across_changes() {
        for seed in 1..=20u64 {
            let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
            let mut state = create_test_empty_state();
            assert!(state.build_listing_step(u64::MAX, usize::MAX));
            let mut now = 1_000_000;

            for _ in 0..300 {
                random_step(&mut state, &mut rng, &mut now);
            }

            for migrate in [false, true] {
                // An upgrade: the tree is rebuilt from the stored listing, or (if another
                // version ran since `pre_upgrade`) the listing from the registry
                let tombstones = state.tombstones.len();
                let floor = *state.log_floor.get();
                state.save_listing_watermark(10);
                state.start_listing_build(if migrate { 12 } else { 11 });
                if migrate {
                    assert_eq!(build_mode(&state), Some(ListingBuildMode::Migrate));
                    assert!(state.listing.is_empty());
                    assert!(state.tombstones.is_empty());
                    assert_eq!(*state.log_floor.get(), *state.last_change.get());
                } else {
                    assert_eq!(build_mode(&state), Some(ListingBuildMode::Rebuild));
                    assert_eq!(state.tombstones.len(), tombstones);
                    assert_eq!(*state.log_floor.get(), floor);
                }

                // The registry keeps changing while the build progresses in small steps
                while !state.build_listing_step(u64::MAX, 1 + rng.below(3) as usize) {
                    assert_eq!(
                        state.certified_listing_state(vec![]),
                        Err(CertifiedListingError::NotReady(vec![]))
                    );
                    random_step(&mut state, &mut rng, &mut now);
                }

                assert_eq!(*state.listing_version.get(), LISTING_VERSION);
                check_listing(&state);
            }
        }
    }

    fn registrant(n: u8) -> Principal {
        Principal::from_slice(&[n; 10])
    }

    /// Registers `domain` for `canister` with a certificate, through the methods that maintain
    /// the listing
    fn register(state: &mut CanisterState, domain: &str, canister: u8, now: UtcTimestamp) {
        let mut entry = DomainEntry::new(None, now);
        entry.canister_id = Some(registrant(canister));
        entry.not_before = Some(now);
        entry.not_after = Some(now + 90 * 86_400);
        state.put_domain(domain.to_string(), entry);
        state.put_certificate(
            domain.to_string(),
            CertificateEntry {
                enc_cert: format!("cert-{domain}").into_bytes(),
                enc_priv_key: vec![canister; 4],
            },
        );
        state.flush_listing(now);
    }

    /// A canister after an upgrade at `canister_version`, with the stable `memory` that the
    /// previous versions left (but none of their heap), as `post_upgrade` starts it
    fn upgraded(memory: &DefaultMemoryImpl, canister_version: u64) -> CanisterState {
        let mut state = CanisterState::new(&MemoryManager::init(memory.clone()));
        state.start_listing_build(canister_version);
        state
    }

    fn build_mode(state: &CanisterState) -> Option<ListingBuildMode> {
        state.listing_build.as_ref().map(|b| b.mode)
    }

    /// A canister that maintains the listing, with a few registrations, right after its
    /// `pre_upgrade` at canister version 10
    fn before_upgrade(memory: &DefaultMemoryImpl) -> CanisterState {
        let mut state = CanisterState::new(&MemoryManager::init(memory.clone()));
        state.start_listing_build(1);
        assert!(state.build_listing_step(u64::MAX, usize::MAX));

        let mut now = 1_000_000;
        for (i, domain) in ["a.com", "b.com", "c.com", "d.com", "e.com"]
            .iter()
            .enumerate()
        {
            now += 10;
            register(&mut state, domain, 1 + i as u8 % 2, now);
        }
        // Registered, but not listed
        state.put_domain(
            "pending.com".into(),
            DomainEntry::new(Some(TaskKind::Issue), now),
        );
        state.flush_listing(now);
        check_listing(&state);

        state.save_listing_watermark(10);
        state
    }

    /// Changes that a version which doesn't maintain the listing (any before certified
    /// queries) makes to the registry. Like those versions, some don't advance `last_change`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum LegacyChange {
        None,
        /// A new registration with a certificate
        Register,
        /// A canister retargeted by `try_add_task` of a bypass registration, which didn't
        /// advance `last_change`
        Retarget,
        /// A renewed certificate
        Renew,
        /// A deleted registration
        Delete,
        /// A registration removed by `cleanup_stale_domains`, which didn't advance
        /// `last_change`
        Cleanup,
        /// A registration removed, and another one added
        Replace,
    }

    fn apply_legacy_change(state: &mut CanisterState, change: LegacyChange) {
        let now = *state.last_change.get() + 60;
        let insert_registered = |state: &mut CanisterState, domain: &str| {
            let mut entry = DomainEntry::new(None, now);
            entry.canister_id = Some(registrant(3));
            entry.not_before = Some(now);
            entry.not_after = Some(now + 90 * 86_400);
            state.domains.insert(domain.to_string(), entry);
            state.certificates.insert(
                domain.to_string(),
                CertificateEntry {
                    enc_cert: b"legacy-cert".to_vec(),
                    enc_priv_key: b"legacy-key".to_vec(),
                },
            );
        };

        match change {
            LegacyChange::None => {}
            LegacyChange::Register => {
                insert_registered(state, "aa.com");
                state.last_change.set(now);
            }
            LegacyChange::Retarget => {
                let mut entry = state.domains.get(&"b.com".to_string()).unwrap();
                entry.canister_id = Some(registrant(3));
                entry.task = Some(TaskKind::Update);
                state.domains.insert("b.com".into(), entry);
            }
            LegacyChange::Renew => {
                state.certificates.insert(
                    "c.com".into(),
                    CertificateEntry {
                        enc_cert: b"renewed".to_vec(),
                        enc_priv_key: b"renewed-key".to_vec(),
                    },
                );
                state.last_change.set(now);
            }
            LegacyChange::Delete => {
                state.domains.remove(&"a.com".to_string());
                state.certificates.remove(&"a.com".to_string());
                state.last_change.set(now);
            }
            LegacyChange::Cleanup => {
                state.domains.remove(&"e.com".to_string());
                state.certificates.remove(&"e.com".to_string());
            }
            LegacyChange::Replace => {
                state.domains.remove(&"d.com".to_string());
                state.certificates.remove(&"d.com".to_string());
                insert_registered(state, "dd.com");
                state.last_change.set(now);
            }
        }
    }

    const LEGACY_CHANGES: [LegacyChange; 7] = [
        LegacyChange::None,
        LegacyChange::Register,
        LegacyChange::Retarget,
        LegacyChange::Renew,
        LegacyChange::Delete,
        LegacyChange::Cleanup,
        LegacyChange::Replace,
    ];

    #[test]
    fn test_listing_is_rebuilt_after_an_upgrade() {
        let memory = DefaultMemoryImpl::default();
        let state = before_upgrade(&memory);
        let stored = stored_listing(&state);
        drop(state);

        // The upgrade increments the canister version once
        let mut state = upgraded(&memory, 11);
        assert_eq!(build_mode(&state), Some(ListingBuildMode::Rebuild));
        assert_eq!(
            state.certified_listing_state(vec![]),
            Err(CertifiedListingError::NotReady(vec![]))
        );
        assert!(state.build_listing_step(u64::MAX, usize::MAX));

        // The stored listing is kept as it is, with the versions of its entries
        assert_eq!(stored_listing(&state), stored);
        check_listing(&state);
    }

    /// Removes `domain` from the registry through the methods that maintain the listing
    fn unregister(state: &mut CanisterState, domain: &str, now: UtcTimestamp) {
        state.remove_domain(&domain.to_string());
        state.remove_certificate(&domain.to_string());
        state.flush_listing(now);
    }

    /// The domains of the tombstones, with their version
    fn tombstones(state: &CanisterState) -> Vec<(String, UtcTimestamp)> {
        state
            .tombstones
            .iter()
            .map(|e| (e.key().clone(), e.value().version))
            .collect()
    }

    /// Pages through the log of changes from after `since` as a client does, with `limit` changes
    /// per page, while the registry changes between pages (`between` runs before every page but
    /// the first), verifying each page against the certified data of its own state. `None` if
    /// the log dropped some of the changes since `since` meanwhile.
    fn changes_across_states(
        state: &mut CanisterState,
        since: u64,
        limit: u32,
        mut between: impl FnMut(&mut CanisterState),
    ) -> Option<Vec<RegistrationChange>> {
        let mut start = ChangeKey::after(since);
        let mut min = 0;
        let mut out = vec![];

        loop {
            let page = state
                .list_changes_certified(
                    ListChangesInput {
                        start: start.clone(),
                        limit: Some(limit),
                    },
                    vec![],
                )
                .unwrap();
            let info = verify_changes(
                &state.certified_data(),
                &decode_tree(&page.witness).unwrap(),
                (start.version, &start.domain),
                &page.items,
                page.next_key
                    .as_ref()
                    .map(|k| (k.version, k.domain.as_str())),
                page.last_change,
            )
            .unwrap_or_else(|e| panic!("page from {start:?}: {e}"));
            if info.log_floor.is_none_or(|floor| floor > since) {
                return None;
            }
            assert!(page.last_change >= min);
            min = page.last_change;

            out.extend(page.items);
            match page.next_key {
                Some(next) => start = next,
                None => return Some(out),
            }
            between(state);
        }
    }

    /// What a client that read `base` has after applying `changes`
    fn applied(base: &[Record], changes: Vec<RegistrationChange>) -> Vec<Record> {
        let mut records = base
            .iter()
            .map(|r| (r.0.clone(), r.clone()))
            .collect::<BTreeMap<_, _>>();
        for change in changes {
            match change.registered_domain() {
                Some(r) => {
                    records.insert(
                        r.domain.clone(),
                        (r.domain, r.canister_id, r.enc_cert, r.enc_priv_key),
                    );
                }
                None => {
                    records.remove(&change.domain);
                }
            }
        }
        records.into_values().collect()
    }

    #[test]
    fn test_changes_read_across_states_end_at_the_last_state() {
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let since = *state.last_change.get();
        for (i, domain) in ["a.com", "b.com", "c.com"].iter().enumerate() {
            register(&mut state, domain, 1, 1_000 + i as u64);
        }

        // One change per page. After the first page (a.com): a.com, already read, is removed and
        // registered again, and b.com, where the next page starts, is removed. After the
        // second: b.com is registered again.
        let mut pages = 0;
        let changes = changes_across_states(&mut state, since, 1, |state| {
            pages += 1;
            match pages {
                1 => {
                    unregister(state, "a.com", 1_010);
                    unregister(state, "b.com", 1_011);
                    register(state, "a.com", 2, 1_012);
                }
                2 => register(state, "b.com", 3, 1_013),
                _ => {}
            }
        })
        .unwrap();

        assert_eq!(
            changes
                .iter()
                .map(|c| c.domain.as_str())
                .collect::<Vec<_>>(),
            ["a.com", "c.com", "a.com", "b.com"]
        );
        assert_eq!(applied(&[], changes), uncertified_listing(&state));
        check_listing(&state);
    }

    #[test]
    fn test_random_changes_read_across_states_end_at_the_last_state() {
        let mut replayed = 0;

        for seed in 1..=30u64 {
            let mut rng = Rng(seed.wrapping_mul(0xA24B_AED4_963E_E407));
            let mut state = create_test_empty_state();
            assert!(state.build_listing_step(u64::MAX, usize::MAX));
            let mut now = 1_000_000;

            for _ in 0..100 {
                random_step(&mut state, &mut rng, &mut now);
            }

            for _ in 0..20 {
                let since = *state.last_change.get();
                let base = uncertified_listing(&state);
                for _ in 0..rng.below(20) {
                    random_step(&mut state, &mut rng, &mut now);
                }

                let limit = rng.pick(&[1, 2, 3]) as u32;
                let changes = changes_across_states(&mut state, since, limit, |state| {
                    for _ in 0..rng.below(4) {
                        random_step(state, &mut rng, &mut now);
                    }
                });
                if let Some(changes) = changes {
                    assert_eq!(
                        applied(&base, changes),
                        uncertified_listing(&state),
                        "seed {seed}"
                    );
                    replayed += 1;
                }
            }
        }

        assert!(replayed > 300, "only {replayed} replays");
    }

    #[test]
    fn test_tombstones_are_kept_by_an_upgrade() {
        let memory = DefaultMemoryImpl::default();
        let mut state = before_upgrade(&memory);
        let now = *state.last_change.get() + 10;
        unregister(&mut state, "a.com", now);
        let removed_at = *state.last_change.get();
        assert_eq!(tombstones(&state), [("a.com".to_string(), removed_at)]);
        let floor = *state.log_floor.get();
        state.save_listing_watermark(20);
        drop(state);

        let mut state = upgraded(&memory, 21);
        assert_eq!(build_mode(&state), Some(ListingBuildMode::Rebuild));
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        assert_eq!(tombstones(&state), [("a.com".to_string(), removed_at)]);
        assert_eq!(*state.log_floor.get(), floor);
        check_listing(&state);

        // A client that read the registrations before the removal learns about it
        let changes = verified_changes(&state, removed_at - 1, 100);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].domain, "a.com");
        assert_eq!(changes[0].registration, None);
    }

    #[test]
    fn test_the_log_starts_anew_after_a_version_without_it() {
        // `None`: the first upgrade to a version with the log. `Some(10)`: a round trip
        // through a version without it, whose `pre_upgrade` recorded the listing only.
        for changes_watermark in [None, Some(10)] {
            let memory = DefaultMemoryImpl::default();
            let mut state = before_upgrade(&memory);
            let since = *state.last_change.get();

            // That version removes a registration, keeping the listing but leaving no tombstone
            unregister(&mut state, "a.com", since + 10);
            state.tombstones.remove(&"a.com".to_string());
            state.changes_watermark.set(changes_watermark);
            let watermark = state.listing_watermark_at(20);
            state.listing_watermark.set(Some(watermark));
            drop(state);

            // The listing is trusted, the log isn't: a client of before the removal can't
            // catch up with it, and has to read all registrations again
            let mut state = upgraded(&memory, 21);
            assert_eq!(build_mode(&state), Some(ListingBuildMode::Rebuild));
            assert_eq!(*state.log_floor.get(), *state.last_change.get());
            assert!(since < *state.log_floor.get());
            assert!(state.build_listing_step(u64::MAX, usize::MAX));
            check_listing(&state);
        }
    }

    #[test]
    fn test_old_tombstones_are_dropped_and_raise_the_log_floor() {
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let mut now = 1_000_000;
        for domain in ["a.com", "b.com", "c.com"] {
            now += 10;
            register(&mut state, domain, 1, now);
        }
        now += 10;
        unregister(&mut state, "a.com", now);
        let a_removed = *state.last_change.get();
        now += 3 * 86_400;
        unregister(&mut state, "b.com", now);
        let b_removed = *state.last_change.get();
        check_listing(&state);

        // Within the retention, nothing is dropped
        let retention = TOMBSTONE_RETENTION.as_secs();
        assert!(!state.prune_tombstones(a_removed + retention - 1));
        assert_eq!(state.tombstones.len(), 2);

        let certified_data = state.certified_data();
        let last_change = *state.last_change.get();
        assert!(!state.prune_tombstones(a_removed + retention));
        assert_eq!(tombstones(&state), [("b.com".to_string(), b_removed)]);
        assert_eq!(*state.log_floor.get(), a_removed);
        assert_ne!(state.certified_data(), certified_data);
        assert_eq!(*state.last_change.get(), last_change);
        check_listing(&state);

        // A client that read the registrations from the floor on still catches up
        let changes = verified_changes(&state, a_removed, 100);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].domain, "b.com");

        assert!(!state.prune_tombstones(b_removed + retention));
        assert!(state.tombstones.is_empty());
        assert_eq!(*state.log_floor.get(), b_removed);
        check_listing(&state);
    }

    #[test]
    fn test_tombstones_are_dropped_a_bounded_number_at_a_time() {
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let mut now = 1_000_000;
        let domains = (0..MAX_TOMBSTONES)
            .map(|i| format!("d{i}.com"))
            .collect::<Vec<_>>();
        for domain in &domains {
            now += 10;
            register(&mut state, domain, 1, now);
        }
        for domain in &domains {
            now += 10;
            unregister(&mut state, domain, now);
        }

        // Once all are due, each call drops `MAX_PRUNED_TOMBSTONES` and tells whether more are
        now += TOMBSTONE_RETENTION.as_secs();
        let mut calls = 1;
        while state.prune_tombstones(now) {
            assert_eq!(
                state.tombstones.len() as usize,
                domains.len() - calls * MAX_PRUNED_TOMBSTONES
            );
            calls += 1;
        }
        assert_eq!(calls, domains.len().div_ceil(MAX_PRUNED_TOMBSTONES));
        assert!(state.tombstones.is_empty());
        assert_eq!(*state.log_floor.get(), *state.last_change.get());
        check_listing(&state);

        // None while the listing is built, as its index of the tombstones is incomplete
        register(&mut state, "a.com", 1, now);
        unregister(&mut state, "a.com", now + 1);
        state.save_listing_watermark(10);
        state.start_listing_build(11);
        assert!(!state.prune_tombstones(now + 2 * TOMBSTONE_RETENTION.as_secs()));
        assert_eq!(state.tombstones.len(), 1);
    }

    /// Tombstones are kept `TOMBSTONE_RETENTION` from their removal, also when their versions ran
    /// ahead of the time, by changes that came faster than one per second
    #[test]
    fn test_tombstones_are_dropped_by_their_removal_time() {
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let now = 1_000_000;
        for i in 0..3 {
            register(&mut state, &format!("d{i}.com"), 1, now);
        }
        for i in 0..3 {
            unregister(&mut state, &format!("d{i}.com"), now);
        }
        // Six changes within the same second
        assert_eq!(*state.last_change.get(), now + 5);

        let retention = TOMBSTONE_RETENTION.as_secs();
        assert!(!state.prune_tombstones(now + retention - 1));
        assert_eq!(state.tombstones.len(), 3);
        while state.prune_tombstones(now + retention) {}
        assert!(state.tombstones.is_empty());
        assert_eq!(*state.log_floor.get(), now + 5);
        check_listing(&state);
    }

    #[test]
    fn test_tombstone_storable_round_trip() {
        let tombstone = Tombstone {
            version: 1_700_000_123,
            removed_at: 1_700_000_100,
        };
        let bytes = tombstone.to_bytes();
        assert_eq!(bytes.len(), TOMBSTONE_SIZE as usize);
        assert_eq!(Tombstone::from_bytes(bytes), tombstone);
    }

    #[test]
    fn test_tombstones_beyond_the_most_kept_are_dropped() {
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let mut now = 1_000_000;
        let domains = (0..MAX_TOMBSTONES + 2)
            .map(|i| format!("d{i}.com"))
            .collect::<Vec<_>>();
        for domain in &domains {
            now += 10;
            register(&mut state, domain, 1, now);
        }

        let mut removed = vec![];
        for domain in &domains {
            now += 10;
            unregister(&mut state, domain, now);
            removed.push(*state.last_change.get());
        }

        // The oldest two are dropped (after the cleanup sweep, which may add many)
        assert_eq!(state.tombstones.len(), MAX_TOMBSTONES + 2);
        while state.prune_tombstones(now) {}
        assert_eq!(state.tombstones.len(), MAX_TOMBSTONES);
        assert!(state.tombstones.get(&domains[1]).is_none());
        assert!(state.tombstones.get(&domains[2]).is_some());
        assert_eq!(*state.log_floor.get(), removed[1]);
        check_listing(&state);
    }

    #[test]
    fn test_a_registration_listed_again_replaces_its_tombstone() {
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        register(&mut state, "a.com", 1, 1_000);
        let since = *state.last_change.get();
        unregister(&mut state, "a.com", 1_010);
        register(&mut state, "a.com", 2, 1_020);

        assert!(state.tombstones.is_empty());
        check_listing(&state);
        let changes = verified_changes(&state, since, 100);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].version, *state.last_change.get());
        assert_eq!(
            changes[0].registration.as_ref().map(|r| r.canister_id),
            Some(registrant(2))
        );
    }

    #[test]
    fn test_pages_of_changes_are_cut_by_size() {
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        for (i, domain) in ["a.com", "b.com", "c.com"].iter().enumerate() {
            let now = 1_000 + i as u64;
            register(&mut state, domain, 1, now);
            state.put_certificate(
                domain.to_string(),
                CertificateEntry {
                    enc_cert: vec![1; MAX_PAGE_BYTES / 3],
                    enc_priv_key: vec![],
                },
            );
            state.flush_listing(now);
        }

        let page = state
            .list_changes_certified(
                ListChangesInput {
                    start: ChangeKey::after(0),
                    limit: Some(100),
                },
                vec![],
            )
            .unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.next_key.is_some());
        assert_eq!(verified_changes(&state, 0, 100).len(), 3);
    }

    #[test]
    fn test_listing_is_computed_anew_after_another_version_ran() {
        for change in LEGACY_CHANGES {
            let memory = DefaultMemoryImpl::default();
            let mut state = before_upgrade(&memory);
            let stored = stored_listing(&state);

            // A downgrade to a version that doesn't maintain the listing, which changes the
            // registry directly, then an upgrade back: the canister version was incremented by
            // both upgrades, and by every message in between
            apply_legacy_change(&mut state, change);
            drop(state);
            let mut state = upgraded(&memory, 15);

            assert_eq!(
                build_mode(&state),
                Some(ListingBuildMode::Migrate),
                "{change:?}"
            );
            assert!(state.listing.is_empty(), "{change:?}");
            assert!(state.build_listing_step(u64::MAX, usize::MAX));
            assert_eq!(*state.listing_version.get(), LISTING_VERSION);

            // Just like a listing computed from scratch from the registry
            check_listing(&state);
            if change != LegacyChange::None {
                assert_ne!(
                    leaves(&stored_listing(&state)),
                    leaves(&stored),
                    "{change:?}"
                );
            }
        }
    }

    #[test]
    fn test_last_change_set_back_by_another_version_is_restored() {
        let memory = DefaultMemoryImpl::default();
        let mut state = before_upgrade(&memory);
        let published = *state.last_change.get();

        // A version that sets `last_change` to the current time, which is behind the one that
        // `record_change` advanced past it
        apply_legacy_change(&mut state, LegacyChange::Register);
        state.last_change.set(published - 5);
        drop(state);

        let mut state = upgraded(&memory, 15);
        assert_eq!(*state.last_change.get(), published + 1);
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        check_listing(&state);
        assert_eq!(
            state.certified_listing_state(vec![]).unwrap().last_change,
            published + 1
        );

        // A later one is advanced past too
        let memory = DefaultMemoryImpl::default();
        let mut state = before_upgrade(&memory);
        let published = *state.last_change.get();
        apply_legacy_change(&mut state, LegacyChange::Register);
        let set = *state.last_change.get();
        drop(state);
        assert!(set > published);
        assert_eq!(*upgraded(&memory, 15).last_change.get(), set + 1);

        // A downgrade that skipped `pre_upgrade` leaves an older watermark: changes published
        // after it, then a retarget that doesn't advance `last_change`. The new state still
        // gets a later one than any published.
        let memory = DefaultMemoryImpl::default();
        let mut state = before_upgrade(&memory);
        let watermark = *state.last_change.get();
        register(&mut state, "f.com", 1, watermark + 100);
        let published = *state.last_change.get();
        assert!(published > watermark);
        apply_legacy_change(&mut state, LegacyChange::Retarget);
        assert_eq!(*state.last_change.get(), published);
        drop(state);

        let mut state = upgraded(&memory, 15);
        assert_eq!(*state.last_change.get(), published + 1);
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        check_listing(&state);
        assert_eq!(
            state.certified_listing_state(vec![]).unwrap().last_change,
            published + 1
        );

        // A downgrade that skipped `pre_upgrade`, then a legacy write that sets `last_change`
        // back below what was published (but above the watermark): the new state still gets a
        // later one than any published
        let memory = DefaultMemoryImpl::default();
        let mut state = before_upgrade(&memory);
        let watermark = *state.last_change.get();
        register(&mut state, "f.com", 1, watermark + 100);
        let published = *state.last_change.get();
        apply_legacy_change(&mut state, LegacyChange::Retarget);
        state.last_change.set(published - 1);
        assert!(published - 1 > watermark);
        drop(state);

        let mut state = upgraded(&memory, 15);
        assert_eq!(*state.last_change.get(), published + 1);
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        check_listing(&state);
        assert_eq!(
            state.certified_listing_state(vec![]).unwrap().last_change,
            published + 1
        );

        // An untrusted listing at the same `last_change` (a retarget, which didn't advance
        // it) gets a later one, so that pages of the state before can't pass for the new one
        let memory = DefaultMemoryImpl::default();
        let mut state = before_upgrade(&memory);
        let published = *state.last_change.get();
        apply_legacy_change(&mut state, LegacyChange::Retarget);
        assert_eq!(*state.last_change.get(), published);
        drop(state);

        let mut state = upgraded(&memory, 15);
        assert_eq!(*state.last_change.get(), published + 1);
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        check_listing(&state);
        assert_eq!(
            state.certified_listing_state(vec![]).unwrap().last_change,
            published + 1
        );

        // While a direct upgrade keeps it
        let memory = DefaultMemoryImpl::default();
        let state = before_upgrade(&memory);
        let published = *state.last_change.get();
        drop(state);
        assert_eq!(*upgraded(&memory, 11).last_change.get(), published);
    }

    #[test]
    fn test_listing_is_computed_anew_if_the_registry_changed_since_pre_upgrade() {
        // Whatever the canister version tells, a registry of another `last_change` or size
        // isn't trusted. (A retarget like those of earlier versions, which didn't advance
        // `last_change`, is noticed by the canister version only.)
        for change in LEGACY_CHANGES {
            if matches!(change, LegacyChange::None | LegacyChange::Retarget) {
                continue;
            }

            let memory = DefaultMemoryImpl::default();
            let mut state = before_upgrade(&memory);
            apply_legacy_change(&mut state, change);
            drop(state);

            let mut state = upgraded(&memory, 11);
            assert_eq!(
                build_mode(&state),
                Some(ListingBuildMode::Migrate),
                "{change:?}"
            );
            assert!(state.build_listing_step(u64::MAX, usize::MAX));
            check_listing(&state);
        }
    }

    #[test]
    fn test_listing_is_computed_anew_without_pre_upgrade() {
        // An upgrade that skips `pre_upgrade`, which leaves an earlier record: the registry
        // changed since, through the methods that maintain the listing
        let memory = DefaultMemoryImpl::default();
        let mut state = before_upgrade(&memory);
        let now = *state.last_change.get() + 5;
        register(&mut state, "f.com", 1, now);
        drop(state);

        let mut state = upgraded(&memory, 13);
        assert_eq!(build_mode(&state), Some(ListingBuildMode::Migrate));
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        check_listing(&state);

        // A fresh install has no record either
        let mut state = upgraded(&DefaultMemoryImpl::default(), 1);
        assert_eq!(build_mode(&state), Some(ListingBuildMode::Migrate));
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        assert_eq!(*state.listing_version.get(), LISTING_VERSION);
        check_listing(&state);
    }

    #[test]
    fn test_interrupted_listing_computation_resumes_after_an_upgrade() {
        let memory = DefaultMemoryImpl::default();
        let mut state = before_upgrade(&memory);
        apply_legacy_change(&mut state, LegacyChange::Delete);
        drop(state);

        // The computation from the registry is interrupted by another upgrade, after which
        // the registry is as `pre_upgrade` left it
        let mut state = upgraded(&memory, 15);
        assert!(!state.build_listing_step(u64::MAX, 2));
        let now = *state.last_change.get() + 5;
        register(&mut state, "f.com", 1, now);
        state.save_listing_watermark(20);
        drop(state);

        // The listing is completed, rather than trusted as it is
        let mut state = upgraded(&memory, 21);
        assert_eq!(build_mode(&state), Some(ListingBuildMode::Migrate));
        assert!(!state.listing.is_empty());
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        assert_eq!(*state.listing_version.get(), LISTING_VERSION);
        check_listing(&state);
    }

    #[test]
    fn test_listing_watermark_storable_round_trip() {
        let watermark = ListingWatermark {
            canister_version: 1,
            last_change: 2,
            domains: 3,
            certificates: u64::MAX,
        };
        let bytes = watermark.to_bytes();
        assert_eq!(bytes.len(), LISTING_WATERMARK_SIZE as usize);
        assert_eq!(&bytes[..8], &[0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(ListingWatermark::from_bytes(bytes), watermark);

        let stored = Some(watermark).to_bytes().into_owned();
        assert_eq!(
            Option::<ListingWatermark>::from_bytes(stored.into()),
            Some(watermark)
        );
    }

    #[test]
    fn test_certified_state_witness_matches_certified_data() {
        let mut state = create_test_populated_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let last_change = *state.last_change.get();

        let reply = state.certified_listing_state(b"cert".to_vec()).unwrap();
        assert_eq!(reply.last_change, last_change);
        assert_eq!(reply.certificate, b"cert");

        let witness = decode_tree(&reply.witness).unwrap();
        assert_eq!(
            ic_custom_domains_canister_api::certification::verify_state(
                &state.certified.certified_data(last_change),
                &witness
            ),
            Ok((last_change, state.certified.root()))
        );
    }

    /// A state with the registrations of the given names and sizes, as `certified_record_size`
    /// counts them
    fn state_with_sized_registrations(registrations: &[(&str, usize)]) -> CanisterState {
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let now = 1_000;

        for (domain, size) in registrations {
            let size = size - certified_record_size(domain.len(), 0, 0);
            let mut entry = DomainEntry::new(None, now);
            entry.canister_id = Some(Principal::management_canister());
            entry.not_after = Some(now + 1_000);
            state.put_domain(domain.to_string(), entry);
            state.put_certificate(
                domain.to_string(),
                CertificateEntry {
                    enc_cert: vec![1; size - size / 4],
                    enc_priv_key: vec![2; size / 4],
                },
            );
        }
        state.flush_listing(now);

        state
    }

    /// The domains of each certified page, however high the item limit, verified as a client
    /// does, with the `next_key` of each
    fn certified_pages(state: &CanisterState) -> Vec<(Vec<String>, Option<String>)> {
        let certified_data = state.certified.certified_data(*state.last_change.get());
        let mut start = None;
        let mut pages = vec![];

        loop {
            let page = state
                .list_certificates_page_certified(
                    ListCertificatesPageInput {
                        start_key: start.clone(),
                        limit: Some(MAX_PAGE_LIMIT),
                    },
                    vec![],
                )
                .unwrap();

            let witness = decode_tree(&page.witness).unwrap();
            verify_page(
                &certified_data,
                &witness,
                start.as_deref(),
                &page.items,
                page.next_key.as_deref(),
                page.last_change,
            )
            .unwrap_or_else(|e| panic!("page from {start:?}: {e}"));

            let size: usize = page
                .items
                .iter()
                .map(|r| {
                    certified_record_size(r.domain.len(), r.enc_cert.len(), r.enc_priv_key.len())
                })
                .sum();
            assert!(
                page.items.len() == 1 || size <= MAX_PAGE_BYTES,
                "page from {start:?} of {size} bytes"
            );
            // The whole reply, but the data certificate, takes little more, and any page fits
            // in a reply with it
            let encoded = candid::encode_one(&page).unwrap().len();
            assert!(
                page.items.len() == 1 || encoded <= MAX_PAGE_BYTES + 64 * 1024,
                "page from {start:?} of {encoded} bytes encoded"
            );
            assert!(
                encoded <= 3 * 1024 * 1024 - 64 * 1024,
                "page from {start:?} of {encoded} bytes encoded"
            );

            let domains = page.items.into_iter().map(|r| r.domain).collect();
            pages.push((domains, page.next_key.clone()));
            match page.next_key {
                Some(next) => start = Some(next),
                None => return pages,
            }
        }
    }

    fn page(domains: &[&str], next_key: Option<&str>) -> (Vec<String>, Option<String>) {
        (
            domains.iter().map(|d| d.to_string()).collect(),
            next_key.map(str::to_string),
        )
    }

    #[test]
    fn test_certified_pages_are_cut_by_size() {
        const MAX: usize = MAX_PAGE_BYTES;
        let min = certified_record_size("a.com".len(), 0, 0);
        let largest = certified_record_size("a.com".len(), MAX_CERTIFICATE_BYTES, 0);

        // A registration that would take a page over the limit starts the next page
        let state = state_with_sized_registrations(&[("a.com", largest), ("b.com", largest)]);
        assert_eq!(
            certified_pages(&state),
            [page(&["a.com"], Some("b.com")), page(&["b.com"], None)]
        );
        check_listing(&state);

        // Registrations of exactly the limit together fit in a page
        let state = state_with_sized_registrations(&[
            ("a.com", MAX / 2),
            ("b.com", MAX / 2),
            ("c.com", MAX / 3),
            ("d.com", MAX / 3),
            ("e.com", MAX / 3),
            ("f.com", min),
        ]);
        assert_eq!(
            certified_pages(&state),
            [
                page(&["a.com", "b.com"], Some("c.com")),
                page(&["c.com", "d.com", "e.com"], Some("f.com")),
                page(&["f.com"], None),
            ]
        );
        check_listing(&state);

        // Pages of a single registration each, while each is over half the limit
        let state = state_with_sized_registrations(&[
            ("a.com", MAX / 2 + 1),
            ("b.com", MAX / 2 + 1),
            ("c.com", MAX / 2 + 1),
            ("d.com", min + 17),
        ]);
        assert_eq!(
            certified_pages(&state),
            [
                page(&["a.com"], Some("b.com")),
                page(&["b.com"], Some("c.com")),
                page(&["c.com", "d.com"], None),
            ]
        );
        check_listing(&state);
    }

    #[test]
    fn test_certified_pages_count_the_names() {
        // Names of the longest length: their certificates alone fit in a page, but not with
        // their names (each is also a label of the witness), so pages are cut by size
        let names = (0..MAX_PAGE_LIMIT)
            .map(|i| format!("{i:04}.{}.com", "a".repeat(MAX_DOMAIN_LEN - 9)))
            .collect::<Vec<_>>();
        assert!(names.iter().all(|n| n.len() == MAX_DOMAIN_LEN));
        assert!(names.len() * 3_500 <= MAX_PAGE_BYTES);
        let registrations = names
            .iter()
            .map(|n| (n.as_str(), certified_record_size(n.len(), 3_500, 0)))
            .collect::<Vec<_>>();
        let state = state_with_sized_registrations(&registrations);

        // `certified_pages` checks the size of each page, encoded too
        let pages = certified_pages(&state);
        assert_eq!(pages.len(), 2);
        assert_eq!(
            pages.into_iter().flat_map(|(d, _)| d).collect::<Vec<_>>(),
            names
        );
        check_listing(&state);
    }

    #[test]
    fn test_names_over_the_limit_are_never_listed() {
        // As registered before the limit was enforced
        let longest = format!("b{}.com", "b".repeat(MAX_DOMAIN_LEN - 5));
        let too_long = format!("c{}.com", "c".repeat(MAX_DOMAIN_LEN - 4));
        assert_eq!(longest.len(), MAX_DOMAIN_LEN);
        let min = certified_record_size(too_long.len(), 1, 0);
        let state = state_with_sized_registrations(&[
            ("a.com", min),
            (&longest, min),
            (&too_long, min),
            ("d.com", min),
        ]);

        // Neither certified (nor plain, see `check_listing`) pages list it
        assert_eq!(
            certified_pages(&state),
            [page(&["a.com", &longest, "d.com"], None)]
        );
        check_listing(&state);
    }

    #[test]
    fn test_certificates_accepted_before_the_limit_are_still_listed() {
        // As accepted before `MAX_CERTIFICATE_BYTES` was enforced, e.g. up to the 2 MiB of an
        // ingress message: one that doesn't fit in a page with others takes a page alone, which
        // still fits in a reply (see `certified_pages`)
        let min = certified_record_size("a.com".len(), 1, 0);
        let over = certified_record_size("b.com".len(), MAX_CERTIFICATE_BYTES + 1, 0);
        let ingress = certified_record_size("c.com".len(), 2 * 1024 * 1024 - 1024, 0);
        let state = state_with_sized_registrations(&[
            ("a.com", min),
            ("b.com", over),
            ("c.com", ingress),
            ("d.com", min),
        ]);

        assert_eq!(
            certified_pages(&state),
            [
                page(&["a.com", "b.com"], Some("c.com")),
                page(&["c.com"], Some("d.com")),
                page(&["d.com"], None),
            ]
        );
        check_listing(&state);

        // Including in the pages of update calls: any registration that came in an ingress
        // message fits in their reply (see `MAX_UPDATE_PAGE_RECORD_BYTES`)
        assert_eq!(
            domains_of(&plain_page_replies(&state, MAX_PAGE_LIMIT, true)),
            ["a.com", "b.com", "c.com", "d.com"]
        );
    }

    /// The pages of `list_certificates_page` from the start, with `limit`, as a query or an
    /// update call returns them, and the length of each encoded reply
    fn plain_page_replies(
        state: &CanisterState,
        limit: u32,
        update: bool,
    ) -> Vec<(CertificatesPage, usize)> {
        let mut start_key = None;
        let mut pages = vec![];
        loop {
            let input = ListCertificatesPageInput {
                start_key: start_key.clone(),
                limit: Some(limit),
            };
            let reply = if update {
                state.list_certificates_page_for_update(input)
            } else {
                state.list_certificates_page(input)
            };
            let len = candid::encode_one(&reply).unwrap().len();
            let page = reply.unwrap();
            start_key = page.next_key.clone();
            pages.push((page, len));
            if start_key.is_none() {
                return pages;
            }
        }
    }

    /// Stores registrations with a certificate and key of `bytes` each, for the largest
    /// canister ID
    fn insert_sized_certificates(state: &mut CanisterState, registrations: &[(&str, usize)]) {
        let now = 1_000;
        for (domain, bytes) in registrations {
            let mut entry = DomainEntry::new(None, now);
            entry.canister_id = Some(Principal::from_slice(&[0xff; 29]));
            entry.not_after = Some(now + 1_000);
            state.put_domain(domain.to_string(), entry);
            state.put_certificate(
                domain.to_string(),
                CertificateEntry {
                    enc_cert: vec![1; bytes - bytes / 4],
                    enc_priv_key: vec![2; bytes / 4],
                },
            );
        }
        state.flush_listing(now);
    }

    /// The domains of all the pages
    fn domains_of(pages: &[(CertificatesPage, usize)]) -> Vec<&str> {
        pages
            .iter()
            .flat_map(|(page, _)| page.items.iter().map(|item| item.domain.as_str()))
            .collect()
    }

    #[test]
    fn test_update_pages_fit_in_an_update_reply() {
        const MAX_UPDATE_REPLY_BYTES: usize = 2 * 1024 * 1024;

        // The largest registration in the pages of update calls, with the shortest and longest
        // names, alone in a page with the longest next key
        let longest = |c: char| format!("{}.com", c.to_string().repeat(MAX_DOMAIN_LEN - 4));
        for (domain, next) in [
            ("a.com".to_string(), longest('b')),
            (longest('a'), longest('b')),
        ] {
            let mut state = create_test_empty_state();
            assert!(state.build_listing_step(u64::MAX, usize::MAX));
            insert_sized_certificates(
                &mut state,
                &[
                    (&domain, MAX_UPDATE_PAGE_RECORD_BYTES - domain.len()),
                    (&next, 1),
                ],
            );

            let pages = plain_page_replies(&state, MAX_PAGE_LIMIT, true);
            assert_eq!(pages.len(), 2);
            let (page, len) = &pages[0];
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.next_key.as_ref(), Some(&next));
            assert!(len <= &MAX_UPDATE_REPLY_BYTES, "{}: {len}", domain.len());
            check_listing(&state);
        }

        // A larger one is listed, and returned by queries, but left out of those pages
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        insert_sized_certificates(
            &mut state,
            &[("a.com", MAX_UPDATE_PAGE_RECORD_BYTES - 4), ("b.com", 1)],
        );
        assert_eq!(
            domains_of(&plain_page_replies(&state, MAX_PAGE_LIMIT, false)),
            ["a.com", "b.com"]
        );
        assert_eq!(
            domains_of(&plain_page_replies(&state, MAX_PAGE_LIMIT, true)),
            ["b.com"]
        );
        check_listing(&state);
    }

    #[test]
    fn test_plain_pages_of_accepted_registrations_fit_in_an_update_reply() {
        const MAX_UPDATE_REPLY_BYTES: usize = 2 * 1024 * 1024;

        // Registrations accepted since `MAX_CERTIFICATE_BYTES` is enforced: their pages are
        // bounded by size too, not only by count
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let names = (0..6).map(|i| format!("d{i}.com")).collect::<Vec<_>>();
        let registrations = names
            .iter()
            .map(|name| (name.as_str(), MAX_CERTIFICATE_BYTES))
            .collect::<Vec<_>>();
        insert_sized_certificates(&mut state, &registrations);

        let pages = plain_page_replies(&state, MAX_PAGE_LIMIT, true);
        assert_eq!(
            pages
                .iter()
                .map(|(page, _)| page.items.len())
                .collect::<Vec<_>>(),
            [1; 6]
        );
        assert_eq!(
            domains_of(&plain_page_replies(&state, MAX_PAGE_LIMIT, false)),
            domains_of(&pages)
        );
        for (_, len) in &pages {
            assert!(*len <= MAX_UPDATE_REPLY_BYTES, "{len}");
        }

        // Smaller ones share pages, up to `MAX_PAGE_BYTES`
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let registrations = names
            .iter()
            .map(|name| (name.as_str(), 400_000))
            .collect::<Vec<_>>();
        insert_sized_certificates(&mut state, &registrations);

        let pages = plain_page_replies(&state, MAX_PAGE_LIMIT, true);
        assert_eq!(
            pages
                .iter()
                .map(|(page, _)| page.items.len())
                .collect::<Vec<_>>(),
            [3, 3]
        );
        for (_, len) in &pages {
            assert!(*len <= MAX_UPDATE_REPLY_BYTES, "{len}");
        }
        check_listing(&state);
    }

    #[test]
    fn test_plain_pages_never_end_at_a_name_over_the_limit() {
        const MAX_UPDATE_REPLY_BYTES: usize = 2 * 1024 * 1024;

        // The largest registration in the pages of update calls, then enough entries without a
        // certificate for the page to end at a name over `MAX_DOMAIN_LEN` (registered before
        // it was enforced), then another registration
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let now = 1_000;
        insert_sized_certificates(&mut state, &[("a.com", MAX_UPDATE_PAGE_RECORD_BYTES - 5)]);
        insert_unissued(&mut state, "b", MAX_QUERY_SCANNED_ENTRIES - 1, now);
        let too_long = format!("c{}.com", "c".repeat(8 * 1024));
        state
            .domains
            .insert(too_long.clone(), DomainEntry::new(None, now));
        insert_sized_certificates(&mut state, &[("d.com", 1)]);

        // The page reads past it: its next key is the next name, and its reply fits
        for update in [false, true] {
            let pages = plain_page_replies(&state, MAX_PAGE_LIMIT, update);
            assert_eq!(pages.len(), 2);
            let (page, len) = &pages[0];
            assert_eq!(domains_of(&pages[..1]), ["a.com"]);
            assert_eq!(page.next_key.as_deref(), Some("d.com"));
            assert!(*len <= MAX_UPDATE_REPLY_BYTES, "{len}");
            assert_eq!(domains_of(&pages[1..]), ["d.com"]);
        }
        assert!(state.domains.contains_key(&too_long));
    }

    #[test]
    fn test_registrations_too_large_for_a_reply_are_not_listed() {
        // Stored before `MAX_CERTIFICATE_BYTES` was enforced, by an authorized canister: one
        // too large for any reply isn't listed (in any listing), but stays registered
        let min = certified_record_size("a.com".len(), 1, 0);
        let state = state_with_sized_registrations(&[
            ("a.com", min),
            ("b.com", MAX_LISTED_RECORD_BYTES),
            ("c.com", MAX_LISTED_RECORD_BYTES + 1),
            ("d.com", 10 * 1024 * 1024),
            ("e.com", min),
        ]);

        assert_eq!(
            certified_pages(&state),
            [
                page(&["a.com"], Some("b.com")),
                page(&["b.com"], Some("e.com")),
                page(&["e.com"], None),
            ]
        );
        check_listing(&state);
        for domain in ["c.com", "d.com"] {
            assert!(state.domains.contains_key(&domain.to_string()));
            assert!(state.certificates.contains_key(&domain.to_string()));
        }

        // The largest one listed fits in a query reply, but not in the reply to an update call,
        // whose pages leave it out
        assert_eq!(
            domains_of(&plain_page_replies(&state, MAX_PAGE_LIMIT, false)),
            ["a.com", "b.com", "e.com"]
        );
        assert_eq!(
            domains_of(&plain_page_replies(&state, MAX_PAGE_LIMIT, true)),
            ["a.com", "e.com"]
        );
    }

    #[test]
    fn test_tasks_leave_out_certificates_over_the_limit() {
        // Stored before `MAX_CERTIFICATE_BYTES` was enforced: a certificate over it isn't sent
        // with the domain's tasks, as it could make the reply too large. So the renewal of one
        // too large to be listed can replace it, and the registration is listed again.
        let mut state = create_test_empty_state();
        assert!(state.build_listing_step(u64::MAX, usize::MAX));
        let now = 1_000;
        let not_after = now + 90 * 24 * 3600;

        let sizes = [
            ("a.com", MAX_CERTIFICATE_BYTES),
            ("b.com", MAX_CERTIFICATE_BYTES + 1),
            ("c.com", 3 * 1024 * 1024),
        ];
        for (domain, size) in sizes {
            let mut entry = DomainEntry::new(None, now);
            entry.canister_id = Some(Principal::management_canister());
            entry.not_before = Some(now);
            entry.not_after = Some(not_after);
            state.put_domain(domain.to_string(), entry);
            state.put_certificate(
                domain.to_string(),
                CertificateEntry {
                    enc_cert: vec![1; size],
                    enc_priv_key: vec![2; 100],
                },
            );
        }
        state.flush_listing(now);
        assert_eq!(
            certified_pages(&state),
            [page(&["a.com"], Some("b.com")), page(&["b.com"], None),]
        );

        // Their renewals are due
        let later = not_after - 24 * 3600;
        let mut tasks = (0..sizes.len())
            .map(|_| state.fetch_next_task(later).unwrap().unwrap())
            .collect::<Vec<_>>();
        tasks.sort_by(|a, b| a.domain.cmp(&b.domain));
        assert_eq!(
            tasks
                .iter()
                .map(|t| (t.domain.as_str(), t.kind, t.enc_cert.as_ref().map(Vec::len)))
                .collect::<Vec<_>>(),
            [
                ("a.com", TaskKind::Renew, Some(MAX_CERTIFICATE_BYTES)),
                ("b.com", TaskKind::Renew, None),
                ("c.com", TaskKind::Renew, None),
            ]
        );

        // The renewal of the one too large to be listed lists it again
        let task = &tasks[2];
        state
            .submit_task_result(
                TaskResult {
                    domain: task.domain.clone(),
                    outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                        canister_id: Principal::management_canister(),
                        enc_cert: vec![3; 1000],
                        enc_priv_key: vec![4; 100],
                        not_before: later,
                        not_after: later + 90 * 24 * 3600,
                    })),
                    task_id: task.id,
                    task_kind: task.kind,
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                later,
            )
            .unwrap();
        assert_eq!(
            certified_pages(&state),
            [
                page(&["a.com"], Some("b.com")),
                page(&["b.com", "c.com"], None),
            ]
        );
        check_listing(&state);
    }

    #[test]
    fn test_submit_task_result_rejects_certificates_over_the_limit() {
        let mut state = create_test_empty_state();
        let now = 1_000;

        for (domain, size, accepted) in [
            ("largest.com", MAX_CERTIFICATE_BYTES, true),
            ("too-large.com", MAX_CERTIFICATE_BYTES + 1, false),
        ] {
            state
                .try_add_task(input_task(domain, TaskKind::Issue), now)
                .unwrap();
            let task = state.fetch_next_task(now).unwrap().unwrap();
            assert_eq!(task.domain, domain);

            let result = state.submit_task_result(
                TaskResult {
                    domain: domain.to_string(),
                    outcome: TaskOutcome::Success(TaskOutput::Issue(IssueCertificateOutput {
                        canister_id: Principal::anonymous(),
                        enc_cert: vec![1; size - 100],
                        enc_priv_key: vec![2; 100],
                        not_before: now,
                        not_after: now + 90 * 24 * 3600,
                    })),
                    task_id: task.id,
                    task_kind: task.kind,
                    duration_secs: 1,
                    order_created: None,
                    rate_limit: None,
                },
                now,
            );
            if accepted {
                assert!(result.is_ok(), "{domain}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(SubmitTaskError::InternalError(_))),
                    "{domain}: {result:?}"
                );
            }

            let domain = domain.to_string();
            assert_eq!(state.certificates.contains_key(&domain), accepted);
            let entry = state.domains.get(&domain).unwrap();
            assert_eq!(entry.not_after.is_some(), accepted);
        }
    }

    #[test]
    fn test_try_add_task_rejects_names_over_the_limit() {
        let mut state = create_test_empty_state();
        let issue = |domain: &str| InputTask {
            domain: domain.to_string(),
            kind: TaskKind::Issue,
            wildcard: None,
            canister_id: None,
            validated_canister_id: None,
        };

        let longest = format!("{}.com", "a".repeat(MAX_DOMAIN_LEN - 4));
        assert_eq!(longest.len(), MAX_DOMAIN_LEN);
        assert!(state.try_add_task(issue(&longest), 1_000).is_ok());
        assert!(state.domains.contains_key(&longest));

        let too_long = format!("b{longest}");
        assert!(matches!(
            state.try_add_task(issue(&too_long), 1_000),
            Err(TryAddTaskError::InternalError(_))
        ));
        assert!(!state.domains.contains_key(&too_long));
    }

    #[test]
    fn test_init_last_change_only_sets_a_fresh_install() {
        let mut state = create_test_empty_state();
        state.init_last_change(500);
        assert_eq!(*state.last_change.get(), 500);
        state.init_last_change(900);
        assert_eq!(*state.last_change.get(), 500);
    }

    #[test]
    fn test_listing_entry_storable_round_trip() {
        let entry = ListingEntry {
            leaf: [0xab; 32],
            version: 0x0102_0304_0506_0708,
        };
        let bytes = entry.to_bytes();
        assert_eq!(bytes.len(), LISTING_ENTRY_SIZE as usize);
        assert_eq!(&bytes[32..], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(ListingEntry::from_bytes(bytes), entry);
    }
}

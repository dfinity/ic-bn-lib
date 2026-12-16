#![allow(clippy::too_many_arguments)]

use std::{
    fmt::Display,
    net::IpAddr,
    pin::pin,
    str::FromStr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ahash::{AHashMap, RandomState};
use async_trait::async_trait;
use candid::Principal;
use fqdn::FQDN;
use futures::{
    StreamExt, TryStreamExt,
    future::{Either, join_all, select},
    stream,
};
use http::Method;
use ic_agent::{Agent, AgentError};
use ic_transport_types::RejectCode;
use moka::{ops::compute::Op, sync::Cache};
use show_option::ShowOption as _;
use strum::IntoStaticStr;
use tokio::{
    runtime::Handle,
    sync::{OnceCell, OwnedSemaphorePermit},
};
use tokio_util::time::FutureExt;
use tracing::{debug, info, warn};
use url::Url;

use crate::{
    BoolYesNo,
    custom_domains::LooksUpCustomDomain,
    http::{Client, body::buffer_body},
    smtp::{
        DeliversMail, DeliveryError, EmailMessage, KeyedPermits, RecipientPolicy,
        RecipientResolveError, ResolvesRecipient, SessionMeta,
        address::EmailAddress,
        client_key,
        ic::{
            DestCanister, ExecutesIcSmtpRequest, IcSmtpRequestExecutor, Metrics, ParsedEmail,
            ReceivesIcSmtpNotifications,
            candid::{
                Envelope, SmtpCapabilities, SmtpRequest, SmtpRequestError, SmtpResponse,
                SmtpUploadChunk, SmtpUploadChunkResponse, SmtpUploadId, SmtpUploadStatusResponse,
            },
            is_ambiguous, is_missing_method, is_payload_too_large, is_rate_limited,
            parse_email_bytes,
            slots::{CallSlot, CallSlots},
            upload::{
                IcSmtpUploadConfig, UploadPlan, UploadPlanError, build_chunk, build_commit,
                plan_chunks, single_shot_encoded_len,
            },
        },
        inbound::{DEFAULT_RECIPIENT_LOOKUP_TIMEOUT, network_key},
        sanitize_text,
    },
    truncate,
};

/// Maximum size of the SMTP canister ID lookup response body (after decompression).
/// A textual principal is at most 63 characters, the rest is room for whitespace.
const SMTP_CANISTER_ID_MAX_BODY_SIZE: usize = 128;
/// Timeout for the whole SMTP canister ID lookup
const SMTP_CANISTER_ID_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// How much of the text that comes from a canister (error messages) is passed on
/// to the SMTP client, notifications etc
const CANISTER_TEXT_MAX_LEN: usize = 128;
/// How much of an error (which may embed canister text) is logged
const LOG_TEXT_MAX_LEN: usize = 512;
/// How many stalled canisters are remembered when the agent's caches are disabled
const STALLED_CANISTERS_CAPACITY: u64 = 10_000;
/// For how long a canister whose recipient validation call or capability lookup
/// failed isn't sent the call again, see `IcSmtpDeliveryAgent::resolve_recipient()`
/// and `IcSmtpDeliveryAgent::capabilities()`
const FAILED_LOOKUP_TTL: Duration = Duration::from_secs(60);
/// How long a capability lookup may take. It's made ahead of a delivery with the
/// recipient validation call, within the deadline of the recipient lookup
/// (`SessionConfig::recipient_lookup_timeout`, that leaves 5s for the queries by
/// default), and when a message that doesn't fit a single call is delivered, if
/// they aren't known then.
const CAPABILITY_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
/// How long after its own start a recipient lookup waits for the capability lookup
/// made with its validation call. A little longer than the capability lookup may
/// take, which starts a bit later: one that doesn't answer runs into its own
/// timeout first and is kept as a failed one, unless the lookup of the SMTP
/// canister id took more than the difference.
///
/// It ends before the recipient lookup gets slow, with the default deadline: then
/// it may be given up, see `SessionConfig::set_recipient_lookup_limits()`, and the
/// recipient refused although its canister accepted it.
const CAPABILITY_PREFETCH_BUDGET: Duration =
    CAPABILITY_LOOKUP_TIMEOUT.saturating_add(Duration::from_millis(250));
const _: () = assert!(
    CAPABILITY_PREFETCH_BUDGET.as_millis() < DEFAULT_RECIPIENT_LOOKUP_TIMEOUT.as_millis() / 4
);

/// Domains that mail for canisters is accepted for by default.
///
/// Mail addressed to a canister id right below one of them (`<canister id>.icp0.io`)
/// goes to that canister. These are the IC's, which the SMTP gateway is the mail
/// exchanger of. The base domain is always one of them, see
/// `IcSmtpDeliveryAgent::with_recipient_domains()`.
pub const DEFAULT_RECIPIENT_DOMAINS: &[&str] =
    &["icp0.io", "ic0.app", "raw.icp0.io", "raw.ic0.app"];

/// Whether the principal can be a canister id.
///
/// Canister ids are opaque principals (IC interface specification, "Principals":
/// class byte `0x01`) that the IC allocates from 64-bit canister indices: the
/// index in 8 bytes, `0x01` and the class byte. User (self-authenticating,
/// anonymous) and derived principals are of other classes, and the management
/// canister's id is empty: mail is never delivered to those.
const fn is_canister_id(principal: &Principal) -> bool {
    matches!(principal.as_slice(), [_, _, _, _, _, _, _, _, 0x01, 0x01])
}

/// How a recipient validation call to a canister failed. Kept for a while, see
/// `FAILED_LOOKUP_TTL`, so that the recipients of that canister get the same
/// error right away and the call isn't made again for each of them.
#[derive(Clone, Copy, Debug)]
enum FailedValidation {
    /// The canister doesn't implement the SMTP protocol
    Unsupported,
    /// The call failed, see `describe_call_error()`
    Failed(&'static str),
}

/// Error codes of the IC that reject every call to a canister, whatever its
/// arguments, before any of its code runs, although their reject code is
/// `CanisterError` (as for the canister's own traps): it's stopped (IC0508) or
/// stopping (IC0509), doesn't implement the method (IC0536) or has no code (IC0537)
const CANISTER_WIDE_ERROR_CODES: &[&str] = &["IC0508", "IC0509", "IC0536", "IC0537"];

/// Whether a recipient validation call failed in a way that every call to the
/// canister would, whatever the recipient: the canister doesn't exist, has no code,
/// is stopped or doesn't implement the method, the system or the transport failed.
/// Not if the canister's code ran and trapped or rejected the call, nor if its
/// reply couldn't be decoded: the sender picks the envelope, so that can be its
/// doing, and the canister's other recipients must not get refused for it.
fn fails_every_validation(e: &IcSmtpDeliveryAgentError) -> bool {
    match e {
        IcSmtpDeliveryAgentError::Agent(
            AgentError::CertifiedReject { reject, .. }
            | AgentError::UncertifiedReject { reject, .. },
        ) => {
            reject
                .error_code
                .as_deref()
                .is_some_and(|x| CANISTER_WIDE_ERROR_CODES.contains(&x))
                || !matches!(
                    reject.reject_code,
                    RejectCode::CanisterReject | RejectCode::CanisterError
                )
        }

        // Encoding or decoding the request or the reply
        IcSmtpDeliveryAgentError::Agent(AgentError::CandidError(_))
        | IcSmtpDeliveryAgentError::Parser(_)
        | IcSmtpDeliveryAgentError::Other(_) => false,

        _ => true,
    }
}

impl FailedValidation {
    fn error(self, canister_id: Principal) -> RecipientResolveError {
        match self {
            Self::Unsupported => RecipientResolveError::Permanent(format!(
                "Canister {canister_id} does not support SMTP protocol"
            )),
            Self::Failed(v) => RecipientResolveError::Temporary(v.into()),
        }
    }
}

/// Cache of the canisters whose lookups failed recently, see `FAILED_LOOKUP_TTL`.
/// Bounded in size like the other caches, but kept when they're disabled.
fn failed_lookups_cache<V: Clone + Send + Sync + 'static>(
    capacity: u64,
) -> Cache<Principal, V, RandomState> {
    Cache::builder()
        .time_to_live(FAILED_LOOKUP_TTL)
        .max_capacity(if capacity == 0 {
            STALLED_CANISTERS_CAPACITY
        } else {
            capacity
        })
        .build_with_hasher(RandomState::default())
}

/// Makes the text a canister replied with safe to put into an SMTP reply, a notification
/// or a log. The destination canister is picked by the SMTP client, so it's untrusted.
fn canister_text(s: &str) -> String {
    sanitize_text(s, CANISTER_TEXT_MAX_LEN)
}

/// Makes an error safe to log: it can carry canister text (reject messages etc)
fn log_text(e: &impl Display) -> String {
    sanitize_text(&e.to_string(), LOG_TEXT_MAX_LEN)
}

/// Describes a failed canister call in a way that is safe to show to the SMTP client.
///
/// The error itself can carry remote text (reject messages, replica responses)
/// and internal details (replica URLs, transport errors), so it's only logged.
const fn describe_call_error(e: &IcSmtpDeliveryAgentError) -> &'static str {
    match e {
        IcSmtpDeliveryAgentError::Agent(
            AgentError::CertifiedReject { .. } | AgentError::UncertifiedReject { .. },
        ) => "canister rejected the call",
        IcSmtpDeliveryAgentError::Agent(AgentError::HttpError(_)) => "replica returned an error",
        IcSmtpDeliveryAgentError::Timeout => "canister call timed out",
        _ => "canister call failed",
    }
}

type InflightLookups = Mutex<AHashMap<Principal, Arc<OnceCell<Principal>>>>;

/// Removes an in-flight SMTP canister ID lookup entry when it is
/// finished or when nobody else is waiting for it anymore
struct InflightGuard<'a> {
    inflight: &'a InflightLookups,
    canister_id: Principal,
    cell: Option<Arc<OnceCell<Principal>>>,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let Some(cell) = self.cell.take() else {
            return;
        };

        // Clones of the cell are only created & dropped while holding the lock,
        // so the reference count can't change concurrently.
        let mut inflight = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        if inflight
            .get(&self.canister_id)
            .is_some_and(|x| Arc::ptr_eq(x, &cell))
            && (cell.initialized() || Arc::strong_count(&cell) == 2)
        {
            inflight.remove(&self.canister_id);
        }

        // Release our reference before the lock
        drop(cell);
        drop(inflight);
    }
}

/// Permits of each SMTP client (see `client_key()`)
type ClientPermits = KeyedPermits<IpAddr>;

/// The limits that one kind of delivery calls (single-shot requests, or chunk
/// uploads & aborts) is made with, whatever the size of the message. A call
/// takes a permit of the client's own (see `client_key()`), then a shared slot,
/// at most `canister_concurrency` of which are held by the calls to one canister,
/// `network_concurrency` by the calls of the clients of one network (see
/// `network_key()`) and `prefix_concurrency` by those of the networks of one
/// IPv6 /32 (see `prefix_key()` & `CallSlots`). Waiting for the slot, a call
/// holds only the client's permit.
///
/// The client picks the canisters, so its own permits bound how many of the
/// others it can hold or wait for, and its network's & its prefix's shares how
/// many all of their clients can hold. A canister, a network or a prefix at its
/// limit doesn't sit on the shared slots, and these are handed out fairly
/// between networks.
#[derive(Debug)]
struct CallLimits {
    client: ClientPermits,
    slots: Arc<CallSlots>,
}

impl CallLimits {
    fn new(cfg: &IcSmtpUploadConfig) -> Self {
        Self {
            client: ClientPermits::new(cfg.client_concurrency),
            slots: Arc::new(
                CallSlots::new(
                    cfg.global_concurrency,
                    cfg.canister_concurrency,
                    cfg.network_concurrency,
                )
                .with_prefix_slots(cfg.prefix_concurrency),
            ),
        }
    }

    /// Waits for the permit of the client (see `client_key()`) & a slot for a
    /// call to the canister. `None` if the permits are closed.
    fn acquire(
        &self,
        client: IpAddr,
        canister_id: Principal,
    ) -> impl Future<Output = Option<CallPermit>> + Send + 'static {
        let network = network_key(client);
        let client = self.client.semaphore(client);
        let slots = self.slots.clone();

        async move {
            let client = client.acquire_owned().await.ok()?;
            let slot = slots.acquire(network, canister_id).await?;

            Some(CallPermit {
                _slot: slot,
                _client: client,
            })
        }
    }
}

/// What a delivery call holds, see `CallLimits`. Given back in this order.
struct CallPermit {
    _slot: CallSlot,
    _client: OwnedSemaphorePermit,
}

/// How much of the call timeout a piece of work (a single-shot request, a chunk
/// with all of its attempts, an abort) may take before it wastes the shared
/// capacity, see `StalledCanisters`. A quarter of it: well above what a call to
/// a canister that keeps up takes, so that a canister whose calls take a large
/// part of the timeout is charged for it, however long it makes them take.
fn free_call_time(cfg: &IcSmtpUploadConfig) -> Duration {
    cfg.call_timeout / 4
}

/// How much of the call timeout the attempts of a chunk may take before it's
/// not retried anymore
fn retry_call_time(cfg: &IcSmtpUploadConfig) -> Duration {
    cfg.call_timeout / 2
}

/// Time wasted by recent calls, see `StalledCanisters::charge()`
#[derive(Clone, Copy, Debug)]
struct Wasted {
    secs: f64,
    at: Instant,
}

/// Delivery calls in flight to each canister
type DeliveryLoad = Mutex<AHashMap<Principal, CanisterLoad>>;

/// The delivery calls in flight to a canister, see `InFlight::blame()`
#[derive(Debug, Default)]
struct CanisterLoad {
    /// How many each delivery (see `Delivery`) has, by the network of its client
    /// (see `network_key()`)
    networks: AHashMap<IpAddr, AHashMap<u64, usize>>,
    /// The network that made the most load while each call has been in flight,
    /// if one did, and how many deliveries it had then
    calls: AHashMap<u64, Option<(IpAddr, usize)>>,
}

impl CanisterLoad {
    /// The network whose clients make the load now, if one does: of the
    /// deliveries with calls in flight (however many each has), it has more
    /// than one, and more than half of them. With how many it has.
    fn blame(&self) -> Option<(IpAddr, usize)> {
        let (&network, n) = self
            .networks
            .iter()
            .map(|(network, deliveries)| (network, deliveries.len()))
            .max_by_key(|(_, n)| *n)?;
        let total = self.networks.values().map(|x| x.len()).sum::<usize>();

        (n > 1 && n * 2 > total).then_some((network, n))
    }

    /// Remembers for each call in flight the network that makes the load now,
    /// if it has more deliveries than any that made it before while the call
    /// has been in flight. Whenever the load changes: so whatever order the
    /// calls end in, each one sees all of the load made while it's in flight.
    fn observe(&mut self) {
        let Some((network, n)) = self.blame() else {
            return;
        };

        for v in self.calls.values_mut() {
            if v.is_none_or(|(_, most)| n > most) {
                *v = Some((network, n));
            }
        }
    }
}

/// A delivery to a canister, for an SMTP client (see `client_key()`). The calls
/// made for it, the abort of its upload included, are its network's load on the
/// canister while they're made, see `InFlight::blame()`.
#[derive(Clone, Copy, Debug)]
struct Delivery {
    canister_id: Principal,
    client: IpAddr,
    id: u64,
}

/// A cache of `StalledCanisters`, whose entries live for the penalty, or for as
/// long as they're not changed for the penalty if `idle`
fn stalled_cache<K, V>(capacity: u64, penalty: Duration, idle: bool) -> Cache<K, V, RandomState>
where
    K: Eq + std::hash::Hash + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    let builder = Cache::builder().max_capacity(capacity);
    if idle {
        builder.time_to_idle(penalty)
    } else {
        builder.time_to_live(penalty)
    }
    .build_with_hasher(RandomState::default())
}

/// Canisters whose delivery calls recently ran into the call timeout, or wasted
/// as much time with their calls: they're refused deliveries & sent no aborts
/// for a while.
///
/// So that canisters that stall can't keep the shared capacity (see `CallLimits`)
/// busy, one full-length call after another. Nor by answering just before the
/// timeout, with a reply or a reject, or by failing the calls to have them
/// retried: whatever a piece of work takes beyond `free_call_time()` is wasted,
/// however it ends, and what a canister's calls waste adds up.
///
/// But a canister can also be slow because of the load that the gateway forwards
/// to it, and the senders pick the canisters. So the waste is charged to whoever
/// made the load, see `InFlight::blame()`: a single network (see `network_key()`)
/// that had most of the deliveries making calls to the canister, and more than
/// one, at any time while the call was in flight (if several did, the one that
/// had the most), whatever order the calls end in. Only the calls in flight are
/// the load: deliveries waiting for the capacity send the canister nothing. Then
/// only that network's deliveries to the canister are refused once its charges
/// add up: other senders are not held back by it, and its own deliveries wait
/// for no one but its own share. Otherwise, with the load of several senders or
/// of a single delivery, the canister is slow for everyone: it's charged, and
/// refused deliveries from everyone once its charges add up.
///
/// Bounded in size like the other caches.
#[derive(Clone, Debug)]
struct StalledCanisters {
    /// Canisters refused deliveries from everyone
    cache: Cache<Principal, (), RandomState>,
    /// Canisters refused deliveries from the clients of a network
    networks: Cache<(Principal, IpAddr), (), RandomState>,
    wasted: Cache<Principal, Wasted, RandomState>,
    networks_wasted: Cache<(Principal, IpAddr), Wasted, RandomState>,
    load: Arc<DeliveryLoad>,
    /// The id of the next `Delivery` or call in flight
    ids: Arc<AtomicU64>,
    /// Wasted time that gets a canister refused: as much as a call that runs
    /// into the timeout takes
    budget: Duration,
    /// Wasted time that drains per second: the budget over the penalty
    drain: f64,
    enabled: bool,
}

impl StalledCanisters {
    fn new(cfg: &IcSmtpUploadConfig, capacity: u64) -> Self {
        // Disabling the other caches (zero capacity) must not disable the penalty
        let capacity = if capacity == 0 {
            STALLED_CANISTERS_CAPACITY
        } else {
            capacity
        };
        let penalty = cfg.stall_penalty.max(Duration::from_millis(1));

        Self {
            cache: stalled_cache(capacity, penalty, false),
            networks: stalled_cache(capacity, penalty, false),
            // A canister (for a network) whose calls wasted nothing for that long
            // has drained
            wasted: stalled_cache(capacity, penalty, true),
            networks_wasted: stalled_cache(capacity, penalty, true),
            load: Arc::default(),
            ids: Arc::default(),
            budget: cfg.call_timeout,
            drain: cfg.call_timeout.as_secs_f64() / penalty.as_secs_f64(),
            enabled: !cfg.stall_penalty.is_zero(),
        }
    }

    /// Whether the canister is refused deliveries: from everyone, or from the
    /// clients of the network (see `network_key()`), if given
    fn refuses(&self, canister_id: Principal, network: Option<IpAddr>) -> bool {
        self.enabled
            && (self.cache.contains_key(&canister_id)
                || network.is_some_and(|x| self.networks.contains_key(&(canister_id, x))))
    }

    /// Whether the canister is refused deliveries from everyone
    #[cfg(test)]
    fn contains(&self, canister_id: Principal) -> bool {
        self.refuses(canister_id, None)
    }

    /// Penalizes the canister for everyone
    #[cfg(test)]
    fn insert(&self, canister_id: Principal) {
        self.penalize(canister_id, None);
    }

    /// Penalizes the canister: a call to it ran into the call timeout, or its
    /// calls wasted as much time. For everyone, or for the clients of the
    /// network that made the load.
    fn penalize(&self, canister_id: Principal, network: Option<IpAddr>) {
        if !self.enabled {
            return;
        }

        if let Some(network) = network {
            if !self.networks.contains_key(&(canister_id, network)) {
                warn!(
                    "IcSmtpDeliveryAgent: {canister_id}: delivery calls stalled with the load of \
                     network {network}, refusing its deliveries for a while"
                );
            }
            self.networks.insert((canister_id, network), ());
            return;
        }

        if !self.cache.contains_key(&canister_id) {
            warn!(
                "IcSmtpDeliveryAgent: {canister_id}: delivery calls stalled, refusing deliveries for a while"
            );
        }
        self.cache.insert(canister_id, ());
    }

    /// Adds the time wasted to what's left of the key's earlier charges.
    /// Whether they add up to the budget, then they're forgotten.
    fn add_wasted<K>(&self, cache: &Cache<K, Wasted, RandomState>, key: K, wasted: Duration) -> bool
    where
        K: Eq + std::hash::Hash + Send + Sync + 'static,
    {
        let mut over = false;
        cache.entry(key).and_compute_with(|entry| {
            let now = Instant::now();
            let left = entry.map_or(0.0, |x| {
                let x = x.into_value();
                let drained = now.saturating_duration_since(x.at).as_secs_f64() * self.drain;
                (x.secs - drained).max(0.0)
            });

            let secs = left + wasted.as_secs_f64();
            over = secs >= self.budget.as_secs_f64();
            if over {
                Op::Remove
            } else {
                Op::Put(Wasted { secs, at: now })
            }
        });

        over
    }

    /// Charges the canister for time its calls wasted, for everyone or for the
    /// clients of the network that made the load. It's penalized once the
    /// charges add up to the budget.
    fn charge(&self, canister_id: Principal, network: Option<IpAddr>, wasted: Duration) {
        if !self.enabled || wasted.is_zero() {
            return;
        }

        let over = network.map_or_else(
            || self.add_wasted(&self.wasted, canister_id, wasted),
            |v| self.add_wasted(&self.networks_wasted, (canister_id, v), wasted),
        );

        if over {
            self.penalize(canister_id, network);
        }
    }

    /// A new delivery of the client to the canister
    fn delivery(&self, canister_id: Principal, client: IpAddr) -> Delivery {
        Delivery {
            canister_id,
            client,
            id: self.ids.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Counts a call of the delivery as in flight until the guard is dropped,
    /// see `InFlight::blame()`
    fn in_flight(&self, delivery: Delivery) -> InFlight {
        let network = network_key(delivery.client);
        let call = self.ids.fetch_add(1, Ordering::Relaxed);

        let mut load = self.load.lock().unwrap_or_else(PoisonError::into_inner);
        let canister = load.entry(delivery.canister_id).or_default();
        *canister
            .networks
            .entry(network)
            .or_default()
            .entry(delivery.id)
            .or_default() += 1;
        canister.calls.insert(call, None);
        canister.observe();
        drop(load);

        InFlight {
            load: self.load.clone(),
            canister_id: delivery.canister_id,
            network,
            delivery: delivery.id,
            call,
        }
    }
}

/// A delivery call in flight, see `StalledCanisters::in_flight()`
struct InFlight {
    load: Arc<DeliveryLoad>,
    canister_id: Principal,
    network: IpAddr,
    /// The id of its `Delivery`
    delivery: u64,
    /// Its own id
    call: u64,
}

impl InFlight {
    /// The network whose clients made the load of the canister while the call
    /// has been in flight, if one did at any time (when it started, ended or in
    /// between): of the deliveries with calls to the canister in flight (however
    /// many each had), it had more than one, and more than half of them. If
    /// several did, the one that had the most deliveries (the first of those).
    fn blame(&self) -> Option<IpAddr> {
        self.load
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&self.canister_id)
            .and_then(|x| x.calls.get(&self.call).copied().flatten())
            .map(|(network, _)| network)
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut load = self.load.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(canister) = load.get_mut(&self.canister_id) else {
            return;
        };

        canister.calls.remove(&self.call);
        if let Some(deliveries) = canister.networks.get_mut(&self.network) {
            match deliveries.get_mut(&self.delivery) {
                Some(n) if *n > 1 => *n -= 1,
                _ => {
                    deliveries.remove(&self.delivery);
                }
            }

            if deliveries.is_empty() {
                canister.networks.remove(&self.network);
            }
        }

        if canister.calls.is_empty() {
            load.remove(&self.canister_id);
        } else {
            // A network can have more than half of the load that's left
            canister.observe();
        }
        drop(load);
    }
}

/// Charges a canister for a call that holds shared capacity, see
/// `StalledCanisters`: with what it takes beyond `free`, also when it's
/// dropped unfinished (the delivery was cancelled). One that runs into
/// the timeout gets the canister penalized right away. For everyone, or
/// for the clients of the network that made the load while the call was
/// in flight, see `InFlight::blame()`. Until then the call is its
/// delivery's load.
struct ChargedCall<'a> {
    stalled: &'a StalledCanisters,
    canister_id: Principal,
    start: Instant,
    free: Duration,
    finished: bool,
    /// Dropped after the call is charged
    in_flight: InFlight,
}

impl<'a> ChargedCall<'a> {
    fn new(
        stalled: &'a StalledCanisters,
        delivery: Delivery,
        start: Instant,
        free: Duration,
    ) -> Self {
        Self {
            stalled,
            canister_id: delivery.canister_id,
            start,
            free,
            finished: false,
            in_flight: stalled.in_flight(delivery),
        }
    }

    /// Who made the load while the call has been in flight
    fn blame(&self) -> Option<IpAddr> {
        self.in_flight.blame()
    }

    /// Charges the finished call, returns how long it took
    fn finish<T>(mut self, res: &Result<T, IcSmtpDeliveryAgentError>) -> Duration {
        self.finished = true;
        let elapsed = self.start.elapsed();

        if matches!(res, Err(IcSmtpDeliveryAgentError::Timeout)) {
            self.stalled.penalize(self.canister_id, self.blame());
        } else {
            self.stalled.charge(
                self.canister_id,
                self.blame(),
                elapsed.saturating_sub(self.free),
            );
        }

        elapsed
    }
}

impl Drop for ChargedCall<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.stalled.charge(
                self.canister_id,
                self.blame(),
                self.start.elapsed().saturating_sub(self.free),
            );
        }
    }
}

/// Releases a partial upload on the canister when dropped, if armed.
/// Covers every way an upload can be abandoned: an error, the delivery
/// timeout, or the delivery future being dropped.
struct AbortOnDrop<'a> {
    agent: &'a IcSmtpDeliveryAgent,
    delivery: Delivery,
    message_id: &'a str,
    armed: AtomicBool,
}

impl<'a> AbortOnDrop<'a> {
    const fn new(agent: &'a IcSmtpDeliveryAgent, delivery: Delivery, message_id: &'a str) -> Self {
        Self {
            agent,
            delivery,
            message_id,
            armed: AtomicBool::new(false),
        }
    }

    /// There's something to release: a chunk is being sent
    fn arm(&self) {
        self.armed.store(true, Ordering::Relaxed);
    }

    fn disarm(&self) {
        self.armed.store(false, Ordering::Relaxed);
    }
}

impl Drop for AbortOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed.load(Ordering::Relaxed) {
            self.agent.spawn_abort(self.delivery, self.message_id);
        }
    }
}

#[derive(thiserror::Error, Debug, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum IcSmtpDeliveryAgentError {
    #[error("IC Agent error: {0}")]
    Agent(#[from] ic_agent::AgentError),
    #[error("Unable to parse message: {0}")]
    Parser(String),
    #[error("Canister does not implement {0}")]
    Unsupported(&'static str),
    #[error("Chunked upload failed: {0}")]
    Upload(String),
    #[error("Canister call timed out")]
    Timeout,
    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

#[derive(Debug)]
pub struct IcSmtpDeliveryAgent {
    request_executor: Arc<dyn ExecutesIcSmtpRequest>,
    custom_domains: Arc<dyn LooksUpCustomDomain>,
    http_client: Arc<dyn Client>,
    ic_base_domain: String,
    /// Mail addressed to `<canister id>.<one of these>` goes to that canister
    recipient_domains: Vec<FQDN>,
    smtp_canister_id_cache: Cache<Principal, Principal, RandomState>,
    smtp_canister_id_inflight: InflightLookups,
    caps_cache: Cache<Principal, Arc<SmtpCapabilities>, RandomState>,
    /// SMTP canisters whose recipient validation call or capability lookup
    /// failed recently, see `FAILED_LOOKUP_TTL`
    failed_validations: Cache<Principal, FailedValidation, RandomState>,
    failed_capabilities: Cache<Principal, (), RandomState>,
    upload_cfg: IcSmtpUploadConfig,
    stalled_canisters: StalledCanisters,
    /// Limits for the chunk uploads & aborts
    uploads: CallLimits,
    /// Limits for the single-shot requests. They're counted, whatever their size:
    /// the calls to a canister are its load. Each one is at most as large as the
    /// largest single-shot request, so this bounds the copies of the message they
    /// make as well, as the upload limits bound the chunks.
    single_shot: CallLimits,
    metrics: Metrics,
    notification_handler: Option<Arc<dyn ReceivesIcSmtpNotifications>>,
}

impl Display for IcSmtpDeliveryAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IcSmtpDeliveryAgent")
    }
}

impl IcSmtpDeliveryAgent {
    /// Creates a new `IcSmtpDeliveryAgent` with a generic `Arc<dyn ExecutesIcSmtpRequest>`
    pub fn new(
        request_executor: Arc<dyn ExecutesIcSmtpRequest>,
        custom_domains: Arc<dyn LooksUpCustomDomain>,
        http_client: Arc<dyn Client>,
        ic_base_domain: &str,
        cache_ttl: Duration,
        cache_capacity: u64,
        metrics: Metrics,
        notification_handler: Option<Arc<dyn ReceivesIcSmtpNotifications>>,
    ) -> Self {
        let smtp_canister_id_cache = Cache::builder()
            .time_to_live(cache_ttl)
            .max_capacity(cache_capacity)
            .build_with_hasher(RandomState::default());

        let upload_cfg = IcSmtpUploadConfig::default();

        let mut agent = Self {
            request_executor,
            custom_domains,
            http_client,
            ic_base_domain: ic_base_domain.into(),
            recipient_domains: vec![],
            smtp_canister_id_cache,
            smtp_canister_id_inflight: Mutex::default(),
            caps_cache: Self::build_caps_cache(&upload_cfg, cache_capacity),
            failed_validations: failed_lookups_cache(cache_capacity),
            failed_capabilities: failed_lookups_cache(cache_capacity),
            stalled_canisters: StalledCanisters::new(&upload_cfg, cache_capacity),
            uploads: CallLimits::new(&upload_cfg),
            single_shot: CallLimits::new(&upload_cfg),
            upload_cfg,
            metrics,
            notification_handler,
        };

        agent.set_recipient_domains(
            DEFAULT_RECIPIENT_DOMAINS
                .iter()
                .filter_map(|x| FQDN::from_str(x).ok()),
        );
        agent
    }

    /// Sets the domains that mail is accepted for when it's addressed to a canister
    /// id right below one of them, e.g. `<canister id>.icp0.io`. By default
    /// [`DEFAULT_RECIPIENT_DOMAINS`]. The base domain, that the SMTP canister ids
    /// are looked up with, is always one of them. Mail for other domains is only
    /// accepted for the known custom domains.
    #[must_use]
    pub fn with_recipient_domains(mut self, domains: impl IntoIterator<Item = FQDN>) -> Self {
        self.set_recipient_domains(domains);
        self
    }

    fn set_recipient_domains(&mut self, domains: impl IntoIterator<Item = FQDN>) {
        let mut domains = domains.into_iter().collect::<Vec<_>>();
        domains.extend(FQDN::from_str(&self.ic_base_domain).ok());
        domains.sort_unstable();
        domains.dedup();
        self.recipient_domains = domains;
    }

    fn build_caps_cache(
        cfg: &IcSmtpUploadConfig,
        capacity: u64,
    ) -> Cache<Principal, Arc<SmtpCapabilities>, RandomState> {
        Cache::builder()
            .time_to_live(cfg.capabilities_cache_ttl)
            .max_capacity(capacity)
            .build_with_hasher(RandomState::default())
    }

    /// Enables & configures the chunked upload protocol.
    ///
    /// The limits of a network and of an IPv6 /32 are raised to their least if
    /// they're lower: the one of a client, and the one of a network. They aren't
    /// derived from the others otherwise, see `IcSmtpUploadConfig::network_concurrency`.
    #[must_use]
    pub fn with_upload_config(mut self, mut cfg: IcSmtpUploadConfig) -> Self {
        cfg.network_concurrency = cfg.network_concurrency.max(cfg.client_concurrency);
        cfg.prefix_concurrency = cfg.prefix_concurrency.max(cfg.network_concurrency);

        let capacity = self
            .smtp_canister_id_cache
            .policy()
            .max_capacity()
            .unwrap_or(10_000);

        self.caps_cache = Self::build_caps_cache(&cfg, capacity);
        self.stalled_canisters = StalledCanisters::new(&cfg, capacity);
        self.uploads = CallLimits::new(&cfg);
        self.single_shot = CallLimits::new(&cfg);
        self.upload_cfg = cfg;

        self
    }

    /// Fetches capabilities of the given canister, from cache where possible.
    ///
    /// `None` if they couldn't be looked up: the lookup failed or took longer than
    /// `CAPABILITY_LOOKUP_TIMEOUT`. It isn't made again for `FAILED_LOOKUP_TTL`
    /// then, they're unknown meanwhile.
    async fn capabilities(&self, canister_id: Principal) -> Option<Arc<SmtpCapabilities>> {
        if let Some(v) = self.caps_cache.get(&canister_id) {
            self.metrics
                .capability_lookups
                .with_label_values(&["yes", v.supports_chunked().yesno()])
                .inc();

            return Some(v);
        }

        if self.failed_capabilities.contains_key(&canister_id) {
            return None;
        }

        let caps = match self
            .request_executor
            .canister_capabilities(canister_id)
            .timeout(CAPABILITY_LOOKUP_TIMEOUT)
            .await
        {
            Ok(Ok(v)) => {
                let v = Arc::new(v);
                self.caps_cache.insert(canister_id, v.clone());
                Some(v)
            }

            // The canister doesn't implement the method, or the executor doesn't
            // (the trait's default, see `ExecutesIcSmtpRequest`)
            Ok(Err(e))
                if is_missing_method(&e)
                    || matches!(e, IcSmtpDeliveryAgentError::Unsupported(_)) =>
            {
                debug!("{self}: {canister_id}: no smtp_capabilities, assuming legacy");
                let v = Arc::new(SmtpCapabilities::default());
                self.caps_cache.insert(canister_id, v.clone());
                Some(v)
            }

            Ok(Err(e)) => {
                debug!(
                    "{self}: {canister_id}: capability lookup failed: {}",
                    log_text(&e)
                );
                self.failed_capabilities.insert(canister_id, ());
                None
            }

            Err(_) => {
                debug!("{self}: {canister_id}: capability lookup timed out");
                self.failed_capabilities.insert(canister_id, ());
                None
            }
        };

        self.metrics
            .capability_lookups
            .with_label_values(&[
                "no",
                caps.as_ref().is_some_and(|x| x.supports_chunked()).yesno(),
            ])
            .inc();

        caps
    }

    /// Creates a new `IcSmtpDeliveryAgent` with an IC Agent.
    ///
    /// All of its canister calls go through the Agent: the queries of the recipient
    /// lookups (a validation and a capability query each, see
    /// `SessionConfig::set_recipient_lookup_limits()`), the delivery calls (see
    /// `IcSmtpUploadConfig`) and the commit & status calls. The Agent's own limit,
    /// `max_concurrent_requests` (50 by default), is shared by all of them, and its
    /// requests can be stalled by the canisters that the SMTP clients pick: build it
    /// with a limit well above twice the recipient lookups plus the delivery calls,
    /// or with none (a very large one), and let those limits bound the load.
    pub fn new_with_agent(
        agent: Agent,
        custom_domains: Arc<dyn LooksUpCustomDomain>,
        http_client: Arc<dyn Client>,
        ic_base_domain: &str,
        cache_ttl: Duration,
        cache_capacity: u64,
        metrics: Metrics,
        notification_handler: Option<Arc<dyn ReceivesIcSmtpNotifications>>,
    ) -> Self {
        let request_executor = Arc::new(IcSmtpRequestExecutor::new(agent));

        Self::new(
            request_executor,
            custom_domains,
            http_client,
            ic_base_domain,
            cache_ttl,
            cache_capacity,
            metrics,
            notification_handler,
        )
    }

    fn observe_canister_lookup(
        &self,
        success: bool,
        custom_domain: bool,
        smtp_canister: bool,
        cached: bool,
        elapsed: Duration,
    ) {
        self.metrics
            .canister_id_lookups
            .with_label_values(&[
                success.yesno(),
                custom_domain.yesno(),
                smtp_canister.yesno(),
                cached.yesno(),
            ])
            .inc();

        self.metrics
            .canister_id_lookup_latency
            .with_label_values(&[
                success.yesno(),
                custom_domain.yesno(),
                smtp_canister.yesno(),
                cached.yesno(),
            ])
            .observe(elapsed.as_secs_f64());
    }

    /// Executes an HTTP request to the canister to get the SMTP canister id
    async fn lookup_smtp_canister_id(&self, canister_id: Principal) -> Option<Principal> {
        let url = Url::parse(&format!(
            "https://{canister_id}.{}/.well-known/ic-smtp-canister-id",
            self.ic_base_domain
        ))
        .ok()?;
        debug!("{self}: {canister_id}: Requesting SMTP canister ID using URL: {url}");

        let req = reqwest::Request::new(Method::GET, url);
        let resp = match self.http_client.execute(req).await {
            Ok(v) => v,
            Err(e) => {
                info!("{self}: {canister_id}: SMTP canister ID request failed: {e:#}");
                return None;
            }
        };

        if !resp.status().is_success() {
            info!(
                "{self}: {canister_id}: SMTP canister ID request bad status code: {}",
                resp.status()
            );
            return None;
        }

        if resp
            .content_length()
            .is_some_and(|x| x > SMTP_CANISTER_ID_MAX_BODY_SIZE as u64)
        {
            info!("{self}: {canister_id}: SMTP canister ID HTTP body is too large");
            return None;
        }

        // Read the (decompressed) body with a strict size limit
        let body = match buffer_body(
            http::Response::from(resp).into_body(),
            SMTP_CANISTER_ID_MAX_BODY_SIZE,
            SMTP_CANISTER_ID_LOOKUP_TIMEOUT,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                info!("{self}: {canister_id}: SMTP canister ID HTTP body streaming failed: {e:#}");
                return None;
            }
        };

        // Perform optimistic UTF-8 conversion
        let body_str = String::from_utf8_lossy(&body);
        let body_str = body_str.trim();

        match Principal::from_text(body_str) {
            Ok(v) => {
                debug!("{self}: {canister_id}: Got correct SMTP canister ID: {v}");
                Some(v)
            }
            Err(e) => {
                // Sanitize a bit
                let body_str = body_str.replace("\r", " ").replace("\n", " ");
                let body_str = truncate(&body_str, 128);
                info!("{self}: {canister_id}: Incorrect SMTP canister ID: '{body_str}': {e:#}");
                None
            }
        }
    }

    /// Resolves SMTP canister ID for the given canister_id.
    /// Returns also if it was obtained from the cache.
    async fn resolve_smtp_canister_id(&self, canister_id: Principal) -> (Principal, bool) {
        debug!("{self}: {canister_id}: Looking up SMTP canister ID");

        // Try to find SMTP canister ID, check the cache first
        if let Some(v) = self.smtp_canister_id_cache.get(&canister_id) {
            debug!("{self}: {canister_id}: SMTP canister ID found in cache: {v}");
            return (v, true);
        }

        // Make sure there's at most one lookup in flight per canister,
        // concurrent callers wait for its result.
        let cell = self
            .smtp_canister_id_inflight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(canister_id)
            .or_default()
            .clone();
        let guard = InflightGuard {
            inflight: &self.smtp_canister_id_inflight,
            canister_id,
            cell: Some(cell),
        };

        let smtp_canister_id = *guard
            .cell
            .as_ref()
            .expect("cell is set until the guard is dropped")
            .get_or_init(|| async {
                // A lookup that finished after our cache check above has already
                // filled the cache, don't repeat it
                if let Some(v) = self.smtp_canister_id_cache.get(&canister_id) {
                    return v;
                }

                // Otherwise do a lookup with a fallback to canister_id
                let smtp_canister_id = self
                    .lookup_smtp_canister_id(canister_id)
                    .timeout(SMTP_CANISTER_ID_LOOKUP_TIMEOUT)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(canister_id);

                // Store the SMTP canister ID in the cache.
                // We do it even if it's the same as base canister_id
                // to avoid repeated HTTP calls in the case when there's
                // no dedicated SMTP canister.
                self.smtp_canister_id_cache
                    .insert(canister_id, smtp_canister_id);

                smtp_canister_id
            })
            .await;
        drop(guard);

        debug!("{self}: {canister_id}: SMTP canister ID obtained: {smtp_canister_id}");
        (smtp_canister_id, false)
    }

    /// The canister that mail for the address goes to, as far as it can be told
    /// without any lookup over the network: the canister id right below one of
    /// the recipient domains (e.g. "foo@qoctq-giaaa-aaaaa-aaaea-cai.icp0.io"),
    /// or the canister of a known custom domain. Also tells which one it was.
    ///
    /// The sender picks the addresses, so no others get as far as the lookups.
    fn canister_of(&self, address: &EmailAddress) -> Option<(Principal, bool)> {
        let domain = address.domain();

        if let Some(parent) = domain.parent()
            && self.recipient_domains.iter().any(|x| x == parent)
            && let Some(canister_id) = domain
                .labels()
                .next()
                .and_then(|x| Principal::from_str(x).ok())
                .filter(is_canister_id)
        {
            return Some((canister_id, false));
        }

        self.custom_domains
            .lookup_custom_domain(domain)
            .map(|x| (x, true))
    }

    /// Whether deliveries to the (SMTP) canister are refused for now, see
    /// `StalledCanisters`: from everyone, or from the clients of the network of
    /// `client` (any of its addresses or `client_key()`), if given. Its messages
    /// are refused before anything is sent, and its recipients are deferred at
    /// RCPT TO without a query. The client isn't known there: only a refusal for
    /// everyone counts, one for its network is found at the end of DATA.
    fn refuses_deliveries(&self, canister_id: Principal, client: Option<IpAddr>) -> bool {
        self.stalled_canisters
            .refuses(canister_id, client.map(network_key))
    }

    /// Resolves destination SMTP canister id for the given address.
    async fn resolve_canister_id(&self, address: &EmailAddress) -> Option<DestCanister> {
        debug!("{self}: {address}: resolving SMTP canister ID");
        let start = Instant::now();

        let Some((canister_id, custom_domain)) = self.canister_of(address) else {
            debug!("{self}: {address}: unable to resolve canister ID");
            self.observe_canister_lookup(false, false, false, false, start.elapsed());
            return None;
        };
        debug!(
            "{self}: {address}: found canister ID {canister_id} (custom domain: {custom_domain})"
        );

        // Finally check if there's an SMTP canister ID defined
        let (smtp_canister_id, cached) = self.resolve_smtp_canister_id(canister_id).await;
        self.observe_canister_lookup(
            true,
            custom_domain,
            smtp_canister_id != canister_id,
            cached,
            start.elapsed(),
        );

        Some(DestCanister {
            smtp: smtp_canister_id,
            orig: canister_id,
            custom_domain,
        })
    }

    /// Sends the given SMTP request of the delivery to its canister
    async fn send_smtp_request(
        &self,
        delivery: Delivery,
        ic_smtp_request: SmtpRequest,
    ) -> Result<(), DeliveryError> {
        let canister_id = delivery.canister_id;

        // The canister decides when (if ever) it answers, and the call holds a
        // single-shot slot meanwhile, so bound & charge it as the upload calls are
        let call = ChargedCall::new(
            &self.stalled_canisters,
            delivery,
            Instant::now(),
            free_call_time(&self.upload_cfg),
        );
        let res = self
            .request_executor
            .canister_request(canister_id, ic_smtp_request, false)
            .timeout(self.upload_cfg.call_timeout)
            .await
            .unwrap_or(Err(IcSmtpDeliveryAgentError::Timeout));
        call.finish(&res);

        let ic_smtp_response = res.map_err(|e| {
            info!(
                "{self}: {canister_id}: mail delivery call failed: {}",
                log_text(&e)
            );
            map_delivery_error(canister_id, &e)
        })?;

        if let SmtpResponse::Err(e) = ic_smtp_response {
            let error = map_canister_error(&e);
            info!(
                "{self}: {canister_id}: mail delivery failed: {} {error}",
                e.code
            );
            return Err(error);
        }

        Ok(())
    }

    /// Sends the message in a single call.
    ///
    /// The request (a copy of the whole message) is built only once the call's
    /// permits are held (see `CallLimits`) & is dropped along with them, so the
    /// copies in memory are bounded by the limits rather than by the deliveries,
    /// their destinations and how long those take to answer.
    async fn send_single_shot(
        &self,
        delivery: Delivery,
        envelope: Envelope,
        parsed: &ParsedEmail,
        message_id: String,
    ) -> Result<(), DeliveryError> {
        let (canister_id, client) = (delivery.canister_id, delivery.client);
        let _permit = self
            .single_shot
            .acquire(client, canister_id)
            .await
            .ok_or_else(|| DeliveryError::Temporary("single-shot limits closed".into()))?;

        // A canister that stalls is not given another full-length call.
        // It could have stalled another delivery while this one waited.
        if self.refuses_deliveries(canister_id, Some(client)) {
            return Err(stalled_error(canister_id));
        }

        let ic_smtp_request = SmtpRequest {
            envelope: Some(envelope),
            message: Some(parsed.to_message()),
            gateway_flags: None,
            message_id: Some(message_id),
        };

        self.send_smtp_request(delivery, ic_smtp_request).await
    }

    /// Uploads the body as chunks and finalizes it with a commit.
    ///
    /// Chunks are independent and idempotent, so they are submitted
    /// concurrently (even if the canister processes them sequentially in the end)
    async fn upload_and_commit(
        &self,
        delivery: Delivery,
        envelope: &Envelope,
        parsed: &ParsedEmail,
        message_id: &str,
        plan: &UploadPlan,
    ) -> Result<(), DeliveryError> {
        let canister_id = delivery.canister_id;
        let start = Instant::now();
        let concurrency = self
            .upload_cfg
            .concurrency(plan.chunk_size)
            .min(self.upload_cfg.global_concurrency.max(1))
            .min(self.upload_cfg.canister_concurrency.max(1))
            .min(self.upload_cfg.client_concurrency.max(1))
            .min(self.upload_cfg.network_concurrency.max(1))
            .min(self.upload_cfg.prefix_concurrency.max(1));

        debug!(
            "{self}: {canister_id}: uploading {} bytes in {} chunks of {} ({concurrency} in flight)",
            plan.body_size, plan.total_chunks, plan.chunk_size
        );

        // Once a chunk is sent and until the commit is, an upload that ends early for
        // whatever reason (including the delivery timeout) leaves the chunks on the
        // canister - release them. Nothing was sent if it ends while waiting for a permit.
        let abort = AbortOnDrop::new(self, delivery, message_id);
        let abort_ref = &abort;

        // Create & upload chunks
        let res = stream::iter(0..plan.total_chunks)
            .map(|index| async move {
                let build = || {
                    build_chunk(
                        plan,
                        index,
                        &parsed.body,
                        &parsed.headers,
                        envelope,
                        message_id,
                    )
                };

                self.upload_one_chunk(delivery, index, build, abort_ref)
                    .await
            })
            .buffer_unordered(concurrency)
            .try_collect::<Vec<_>>()
            .await
            .map(|_| ());

        if let Err(e) = res {
            self.observe_upload(start, Some(&e.error));

            // Unless the error tells us to keep the upload, it's aborted on return
            if e.keep_upload {
                abort.disarm();
            }

            return Err(e.error);
        }

        // From now on the commit takes care of the upload: its outcome may be unknown,
        // and then the upload must stay.
        abort.disarm();
        self.metrics.upload_bytes.inc_by(plan.body_size as u64);

        // Commit the uploaded chunks to finalize the message
        let res = self.commit_upload(delivery, message_id, plan).await;
        self.observe_upload(start, res.as_ref().err());
        res
    }

    /// Uploads a single chunk, retrying transient failures.
    ///
    /// The chunk (a copy of its part of the body) is built only once the upload
    /// permits are held & is dropped along with them, so the chunks in memory are
    /// bounded by the permits rather than by the deliveries waiting for them.
    async fn upload_one_chunk(
        &self,
        delivery: Delivery,
        index: u32,
        build: impl Fn() -> SmtpUploadChunk,
        abort: &AbortOnDrop<'_>,
    ) -> Result<(), ChunkFailure> {
        let (canister_id, client) = (delivery.canister_id, delivery.client);
        let mut attempt = 0usize;
        // How long the attempts took together, see the retries below
        let mut spent = Duration::ZERO;

        // A canister that stalls is not given another full-length call
        let stalled = || ChunkFailure::give_up(stalled_error(canister_id));

        loop {
            if self.refuses_deliveries(canister_id, Some(client)) {
                return Err(stalled());
            }

            // The permits are held for this attempt only, never across the backoff,
            // see `CallLimits`
            let permit = self
                .uploads
                .acquire(client, canister_id)
                .await
                .ok_or_else(|| {
                    ChunkFailure::give_up(DeliveryError::Temporary("upload limits closed".into()))
                })?;

            // It could have stalled another upload meanwhile
            if self.refuses_deliveries(canister_id, Some(client)) {
                return Err(stalled());
            }

            let chunk = build();
            abort.arm();

            // The canister decides when (if ever) it answers, so bound the call.
            // The attempts share one call timeout, and one free call time.
            let start = Instant::now();
            let call = ChargedCall::new(
                &self.stalled_canisters,
                delivery,
                start,
                free_call_time(&self.upload_cfg).saturating_sub(spent),
            );
            let res = self
                .request_executor
                .canister_upload_chunk(canister_id, &chunk)
                .timeout(self.upload_cfg.call_timeout.saturating_sub(spent))
                .await
                .unwrap_or(Err(IcSmtpDeliveryAgentError::Timeout));

            // Before the permits are free, so that no upload waiting for them gets
            // a call if this one got the canister penalized
            spent += call.finish(&res);

            drop(chunk);
            drop(permit);

            let err_lbl: &'static str = match &res {
                Ok(SmtpUploadChunkResponse::Ok(_)) => "",
                Ok(SmtpUploadChunkResponse::Err(_)) => "canister",
                Err(e) => e.into(),
            };
            self.observe_upload_call("chunk", err_lbl, start);

            let e = match res {
                Ok(SmtpUploadChunkResponse::Ok(_)) => return Ok(()),

                // The canister gave a verdict; it will give the same one again.
                Ok(SmtpUploadChunkResponse::Err(e)) => {
                    let error = map_canister_error(&e);
                    info!(
                        "{self}: {canister_id}: chunk {} rejected: {} {error}",
                        index, e.code
                    );
                    return Err(ChunkFailure::give_up(error));
                }

                Err(e) => e,
            };

            // The canister advertised chunking but does not implement it.
            // Drop the stale capabilities from the cache.
            if is_missing_method(&e) {
                warn!(
                    "{self}: {canister_id}: advertised chunked upload but does not \
                     implement smtp_upload_chunk; invalidating capabilities"
                );

                self.caps_cache.invalidate(&canister_id);
                return Err(ChunkFailure::give_up(DeliveryError::Temporary(
                    "canister does not implement chunked upload".into(),
                )));
            }

            if is_payload_too_large(&e) {
                return Err(ChunkFailure::give_up(DeliveryError::Permanent(format!(
                    "chunk {} rejected as too large by canister {canister_id}",
                    index
                ))));
            }

            // A retry is made only while the attempts took less than half of the call
            // timeout (so at least half of it is left): retries can't give a canister
            // that's slow to fail the permits for longer than a single call could take
            // them. What they take beyond the free call time is charged all the same.
            let rate_limited = is_rate_limited(&e);
            if attempt >= self.upload_cfg.chunk_retries
                || spent >= retry_call_time(&self.upload_cfg)
            {
                info!(
                    "{self}: {canister_id}: chunk {} upload failed: {}",
                    index,
                    log_text(&e)
                );

                return Err(if rate_limited {
                    ChunkFailure::resumable(DeliveryError::Temporary(format!(
                        "canister {canister_id} rate limited the upload"
                    )))
                } else {
                    ChunkFailure::give_up(DeliveryError::Temporary(format!(
                        "chunk {} upload failed: {}",
                        index,
                        describe_call_error(&e)
                    )))
                });
            }

            attempt += 1;
            self.metrics
                .upload_chunk_retries
                .with_label_values(&[<&'static str>::from(&e)])
                .inc();

            // Exponential backoff; a rate-limited replica gets a longer delay
            let base = if rate_limited { 2000 } else { 250 };
            let delay = Duration::from_millis(base * (1 << (attempt - 1)) as u64);

            debug!(
                "{self}: {canister_id}: chunk {} attempt {attempt} failed ({}), retrying in {delay:?}",
                index,
                log_text(&e)
            );

            tokio::time::sleep(delay).await;
        }
    }

    /// Finalizes an upload
    async fn commit_upload(
        &self,
        delivery: Delivery,
        message_id: &str,
        plan: &UploadPlan,
    ) -> Result<(), DeliveryError> {
        let canister_id = delivery.canister_id;
        let commit = build_commit(plan, message_id);

        let start = Instant::now();
        let res = self
            .request_executor
            .canister_upload_commit(canister_id, commit)
            .timeout(self.upload_cfg.call_timeout)
            .await
            .unwrap_or(Err(IcSmtpDeliveryAgentError::Timeout));

        let err_lbl: &'static str = match &res {
            Ok(SmtpResponse::Ok(_)) => "",
            Ok(SmtpResponse::Err(_)) => "canister",
            Err(e) => e.into(),
        };
        self.observe_upload_call("commit", err_lbl, start);

        match res {
            Ok(SmtpResponse::Ok(_)) => Ok(()),

            Ok(SmtpResponse::Err(e)) => {
                let error = map_canister_error(&e);
                info!("{self}: {canister_id}: commit rejected: {} {error}", e.code);
                Err(error)
            }

            // The commit may or may not have succeeded (that includes our own timeout).
            // Retrying can deliver the same mail twice, so ask the canister what actually happened.
            Err(e) if is_ambiguous(&e) => {
                warn!(
                    "{self}: {canister_id}: commit outcome unknown ({}), querying status",
                    log_text(&e)
                );
                self.resolve_ambiguous_commit(canister_id, message_id).await
            }

            // If the failure is final - abort the upload and report the error
            Err(e) => {
                info!("{self}: {canister_id}: commit failed: {}", log_text(&e));
                self.spawn_abort(delivery, message_id);
                Err(map_delivery_error(canister_id, &e))
            }
        }
    }

    /// Asks the canister whether a commit whose reply we never saw was applied
    async fn resolve_ambiguous_commit(
        &self,
        canister_id: Principal,
        message_id: &str,
    ) -> Result<(), DeliveryError> {
        let start = Instant::now();
        let res = self
            .request_executor
            .canister_upload_status(
                canister_id,
                SmtpUploadId {
                    message_id: message_id.to_string(),
                },
            )
            .timeout(self.upload_cfg.call_timeout)
            .await
            .unwrap_or(Err(IcSmtpDeliveryAgentError::Timeout));
        self.observe_upload_call("status", if res.is_ok() { "" } else { "agent" }, start);

        match res {
            Ok(SmtpUploadStatusResponse::Ok(st)) if st.known && st.committed => {
                match st.result {
                    // The delivery did happen; report its result
                    Some(SmtpResponse::Ok(_)) => {
                        info!("{self}: {canister_id}: commit had succeeded");
                        Ok(())
                    }
                    Some(SmtpResponse::Err(e)) => Err(map_canister_error(&e)),
                    // Committed but no outcome for whatever reason - assume it was delivered
                    None => Ok(()),
                }
            }

            // Still open: the commit never ran, so one more attempt is safe
            Ok(SmtpUploadStatusResponse::Ok(st)) if st.known => {
                Err(DeliveryError::Temporary("commit did not complete".into()))
            }

            // Unknown / ambiguous: retry the delivery just in case
            _ => Err(DeliveryError::Temporary(
                "commit outcome could not be determined".into(),
            )),
        }
    }

    /// Best-effort release of the upload of a delivery we are giving up on.
    ///
    /// It's an upload call to the same canister, so it takes the same permits &
    /// slot (see `CallLimits`): neither a client nor a canister that stalls its
    /// calls can get more of them in flight through aborts. Waiting for them is
    /// bounded by the call timeout, and so is the call, which is charged like the
    /// others (see `StalledCanisters`) - the canister expires the upload anyway if
    /// the abort never makes it. So a canister that recently stalled (for everyone
    /// or for the client's network) isn't sent one at all. While it's made, the
    /// call is the delivery's load, also when the delivery is over.
    fn spawn_abort(&self, delivery: Delivery, message_id: &str) {
        // Can be called from a drop, possibly outside of the runtime
        let Ok(handle) = Handle::try_current() else {
            return;
        };

        let (canister_id, client) = (delivery.canister_id, delivery.client);
        let stalled = self.stalled_canisters.clone();
        let network = Some(network_key(client));
        if stalled.refuses(canister_id, network) {
            return;
        }

        let executor = self.request_executor.clone();
        let permit = self.uploads.acquire(client, canister_id);
        let timeout = self.upload_cfg.call_timeout;
        let free = free_call_time(&self.upload_cfg);
        let upload = SmtpUploadId {
            message_id: message_id.to_string(),
        };

        handle.spawn(async move {
            let _permit = permit.timeout(timeout).await.ok().flatten()?;

            // It could have stalled another upload meanwhile
            if stalled.refuses(canister_id, network) {
                return None;
            }

            let call = ChargedCall::new(&stalled, delivery, Instant::now(), free);
            let res = executor
                .canister_upload_abort(canister_id, upload)
                .timeout(timeout)
                .await
                .unwrap_or(Err(IcSmtpDeliveryAgentError::Timeout));
            call.finish(&res);

            res.ok()
        });
    }

    fn observe_upload_call(&self, method: &str, error: &str, start: Instant) {
        self.metrics
            .upload_calls
            .with_label_values(&[method, error])
            .inc();
        self.metrics
            .upload_call_latency
            .with_label_values(&[method, error])
            .observe(start.elapsed().as_secs_f64());
    }

    fn observe_upload(&self, start: Instant, error: Option<&DeliveryError>) {
        let lbl: &'static str = error.map_or("", Into::into);
        self.metrics
            .upload_duration
            .with_label_values(&[lbl])
            .observe(start.elapsed().as_secs_f64());
    }

    /// Sends the message to the listed recipients of a single canister.
    async fn smtp_message_send(
        &self,
        dest: Destination,
        envelope: Envelope,
        meta: Arc<SessionMeta>,
        message: Arc<EmailMessage>,
        parsed: Arc<ParsedEmail>,
        route: Route,
    ) -> Result<(), DeliveryError> {
        let message_id = message.id.to_string();
        let start = Instant::now();

        let mode = route.label();
        let client = client_key(meta.remote_ip);

        // Its calls are its load on the canister, for whoever's calls to it waste time
        let delivery = self.stalled_canisters.delivery(dest.smtp, client);

        // Check which method should we use to send the message
        let res = match route {
            Route::Reject(e) => Err(e),
            Route::Stalled => Err(stalled_error(dest.smtp)),

            Route::SingleShot => {
                self.send_single_shot(delivery, envelope, &parsed, message_id)
                    .await
            }

            Route::Chunked(plan) => {
                self.upload_and_commit(delivery, &envelope, &parsed, &message_id, &plan)
                    .await
            }
        };

        let latency = start.elapsed();
        let error_lbl: &'static str = if let Err(e) = &res { e.into() } else { "" };

        self.metrics
            .deliveries
            .with_label_values(&[mode, error_lbl])
            .inc();
        self.metrics
            .smtp_requests
            .with_label_values(&["no", error_lbl])
            .inc();
        self.metrics
            .smtp_request_latency
            .with_label_values(&["no", error_lbl])
            .observe(latency.as_secs_f64());

        if let Some(v) = self.notification_handler.clone() {
            let error = res.clone().err();
            let meta = meta.clone();
            let message = message.clone();
            // Several `DestCanister`s can share one SMTP canister and therefore
            // one delivery
            let origins = dest.origins.clone();

            tokio::spawn(async move {
                for origin in origins {
                    v.notify_ic_message(
                        meta.clone(),
                        message.clone(),
                        origin,
                        latency,
                        error.clone(),
                    )
                    .await;
                }
            });
        }

        res
    }
}

/// Why a chunk upload stopped, and whether the partial upload is worth keeping
#[derive(Clone, Debug)]
struct ChunkFailure {
    error: DeliveryError,
    /// Leave the partial upload alone rather than aborting it
    keep_upload: bool,
}

impl ChunkFailure {
    /// The attempt is over; release whatever the canister is holding.
    const fn give_up(error: DeliveryError) -> Self {
        Self {
            error,
            keep_upload: false,
        }
    }

    /// Transient back-pressure: skip the abort, let the canister expire it.
    const fn resumable(error: DeliveryError) -> Self {
        Self {
            error,
            keep_upload: true,
        }
    }
}

/// One SMTP canister and everything destined for it.
///
/// Recipients are merged per **SMTP canister**, not per [`DestCanister`]: the
/// same canister can be reached through several `DestCanister`s - two
/// app canisters delegating to one shared SMTP canister via
/// `.well-known/ic-smtp-canister-id`, or one canister addressed both through a
/// custom domain and through `<principal>.icp0.io`.
#[derive(Clone, Debug)]
struct Destination {
    smtp: Principal,
    origins: Vec<DestCanister>,
    rcpts: Vec<EmailAddress>,
}

/// How one destination canister will receive this message
#[derive(Clone, Debug)]
enum Route {
    /// Fits into a single ingress message
    SingleShot,
    /// Too large for one call, and the canister supports chunked upload
    Chunked(Arc<UploadPlan>),
    /// Cannot be delivered - no canister call will be made at all
    Reject(DeliveryError),
    /// The canister recently stalled delivery calls: rejected temporarily, see
    /// `StalledCanisters`. Known before anything is sent, so the message is sent
    /// to no destination at all then.
    Stalled,
}

impl Route {
    const fn label(&self) -> &'static str {
        match self {
            Self::SingleShot => "single_shot",
            Self::Chunked(_) => "chunked",
            Self::Reject(_) | Self::Stalled => "rejected",
        }
    }
}

/// Why a canister is refused deliveries, see `StalledCanisters`
fn stalled_error(canister_id: Principal) -> DeliveryError {
    DeliveryError::Temporary(format!(
        "canister {canister_id} recently did not answer delivery calls in time"
    ))
}

/// Why a message whose recipients don't go to the destination they were accepted
/// for anymore is sent to none, see `IcSmtpDeliveryAgent::deliver_mail_inner()`
const DESTINATION_CHANGED: &str = "the recipients' destination changed, try again later";

/// Maps a transport-level error from a delivery call to an SMTP outcome
fn map_delivery_error(canister_id: Principal, e: &IcSmtpDeliveryAgentError) -> DeliveryError {
    if is_missing_method(e) {
        return DeliveryError::Permanent(format!(
            "Canister {canister_id} does not support SMTP protocol"
        ));
    }

    // The same message will be refused always
    if is_payload_too_large(e) {
        return DeliveryError::Permanent(format!(
            "Message is too large for canister {canister_id} to accept in a single call"
        ));
    }

    DeliveryError::Temporary(format!(
        "canister {canister_id}: {}",
        describe_call_error(e)
    ))
}

/// Maps a canister-reported SMTP error to a delivery outcome
fn map_canister_error(e: &SmtpRequestError) -> DeliveryError {
    let message = canister_text(&e.message);

    if (500..600).contains(&e.code) {
        DeliveryError::Permanent(message)
    } else {
        DeliveryError::Temporary(message)
    }
}

#[async_trait]
impl DeliversMail for IcSmtpDeliveryAgent {
    async fn deliver_mail(
        &self,
        meta: SessionMeta,
        message: Arc<EmailMessage>,
    ) -> Result<(), DeliveryError> {
        // Delivery runs inside the SMTP session, before the 250 is written, and
        // no existing timeout can limit it: `max_session_duration` is only
        // checked when the client sends more bytes, and `timeout` is a socket
        // read timeout.
        // So wrap it with timeout.
        self.deliver_mail_inner(meta, message)
            .timeout(self.upload_cfg.delivery_timeout)
            .await
            .unwrap_or_else(|_| {
                Err(DeliveryError::Temporary(format!(
                    "delivery timed out after {:?}",
                    self.upload_cfg.delivery_timeout
                )))
            })
    }
}

impl IcSmtpDeliveryAgent {
    async fn deliver_mail_inner(
        &self,
        meta: SessionMeta,
        message: Arc<EmailMessage>,
    ) -> Result<(), DeliveryError> {
        info!(
            "{self}: delivering mail, ehlo: {}, from: '{}', to: '{:?}', id '{}'",
            meta.ehlo_hostname.show_or(""),
            message.mail_from,
            message.rcpt_to,
            message.id
        );

        // Body is a view into the session buffer, so cloning is cheap.
        let parsed = Arc::new(
            parse_email_bytes(&message.body, self.upload_cfg.max_headers)
                .map_err(|e| DeliveryError::Permanent(format!("message parsing failed: {e:#}")))?,
        );

        // A single message can be (potentially) destined for several canisters/domains.
        // So we build a map (smtp canister) -> (recipients), keyed by the canister
        // we actually talk to
        let mut mapping: AHashMap<Principal, Destination> =
            AHashMap::with_capacity(message.rcpt_to.len());

        // The future in this loop usually resolves instantly due to the nature of the SMTP protocol.
        // Before the mail is delivered it goes through an RCPT TO sequence which populates the cache.
        // So making it concurrent isn't worth it probably currently.
        for rcpt in &message.rcpt_to {
            // Figure out which canister we should talk to. One that was accepted for
            // the transaction's destination and has none now (its custom domain was
            // removed since) is a routing change as below: the others aren't refused
            // for good with it, the sender's next attempt refuses it at RCPT TO.
            let dest = self.resolve_canister_id(rcpt).await.ok_or_else(|| {
                if meta.destination.is_some() {
                    DeliveryError::Temporary(DESTINATION_CHANGED.into())
                } else {
                    DeliveryError::Permanent("Unknown domain".into())
                }
            })?;

            // And one that goes to another SMTP canister than the one that accepted
            // (validated) it, see `resolve_recipient()`: its custom domain may have
            // moved to another canister, or its canister's SMTP canister changed.
            // All of them may have moved there together, which leaves them with one
            // destination still, but not the one that validated them. So the
            // message goes to that one only, or to none: the sender tries again,
            // and the recipients are validated & split up as they go then.
            if let Some(v) = &meta.destination
                && dest.smtp.to_text() != *v
            {
                info!(
                    "{self}: {rcpt}: accepted for {v}, goes to {} now",
                    dest.smtp
                );
                return Err(DeliveryError::Temporary(DESTINATION_CHANGED.into()));
            }

            let entry = mapping.entry(dest.smtp).or_insert_with(|| Destination {
                smtp: dest.smtp,
                origins: vec![],
                rcpts: vec![],
            });

            if !entry.origins.contains(&dest) {
                entry.origins.push(dest);
            }
            entry.rcpts.push(rcpt.clone());
        }

        let message_id = message.id.to_string();

        // Plan how the message will be delivered to each destination canister
        let destinations = self
            .plan_destinations(
                &mapping,
                &parsed,
                &message_id,
                &message.mail_from,
                message.body.len() as u64,
                meta.remote_ip,
            )
            .await;

        let meta = Arc::new(meta);

        // Deliver the message to all relevant canisters concurrently
        let mut futs = Vec::with_capacity(destinations.len());
        for (dest, envelope, route) in destinations {
            futs.push(self.smtp_message_send(
                dest,
                envelope,
                meta.clone(),
                message.clone(),
                parsed.clone(),
                route,
            ));
        }

        // Find & return 1st error if there are any
        join_all(futs)
            .await
            .into_iter()
            .find(std::result::Result::is_err)
            .unwrap_or(Ok(()))
    }

    /// Decides how each destination canister will receive this message (single-call, chunked etc).
    /// If any is refused for stalled calls (for everyone or the client's network),
    /// only those are returned.
    async fn plan_destinations(
        &self,
        mapping: &AHashMap<Principal, Destination>,
        parsed: &ParsedEmail,
        message_id: &str,
        mail_from: &EmailAddress,
        // Size of the raw message: headers + body
        raw_size: u64,
        // Address of the SMTP client
        client: IpAddr,
    ) -> Vec<(Destination, Envelope, Route)> {
        let est = |envelope: &Envelope| {
            single_shot_encoded_len(&parsed.headers, envelope, message_id, parsed.body.len())
        };
        let too_big =
            |envelope: &Envelope| est(envelope).is_ok_and(|n| n > self.upload_cfg.max_ingress_size);

        let envelopes = mapping
            .values()
            .map(|dest| {
                let envelope = Envelope {
                    from: mail_from.clone().into(),
                    to: dest.rcpts.iter().map(Into::into).collect(),
                };
                (dest.clone(), envelope)
            })
            .collect::<Vec<_>>();

        // A canister that recently stalled delivery calls is refused. That makes
        // the sender retry the whole message, until the penalty is over: so it's
        // sent to none of them, or each retry would deliver it to the others once
        // more. Only the refused ones are returned then, for their metrics &
        // notifications. Each is checked once per call, as a penalty can also end
        // meanwhile.
        let refused = |envelopes: &[(Destination, Envelope)]| {
            envelopes
                .iter()
                .filter(|(dest, _)| self.refuses_deliveries(dest.smtp, Some(client)))
                .map(|(dest, envelope)| (dest.clone(), envelope.clone(), Route::Stalled))
                .collect::<Vec<_>>()
        };

        // Checked before the first capability lookup, so that a known refusal
        // doesn't wait for (possibly slow) lookups of the others, and after each
        // one: a penalty can start meanwhile, & a refused canister's lookup then
        // fail. Before the plan is sized as well, so that refused envelopes don't
        // decide the chunk size.
        let mut caps = Vec::with_capacity(envelopes.len());
        loop {
            let refused = refused(&envelopes);
            if !refused.is_empty() {
                return refused;
            }

            let Some((dest, envelope)) = envelopes.get(caps.len()) else {
                break;
            };

            // Only a message that doesn't fit a single call needs them, see
            // `route_for()`: the others aren't sent a query that may hang meanwhile
            caps.push(if too_big(envelope) {
                self.capabilities(dest.smtp).await
            } else {
                None
            });
        }

        let prepared = envelopes
            .into_iter()
            .zip(caps)
            .map(|((dest, envelope), caps)| (dest, envelope, caps))
            .collect::<Vec<_>>();

        // Everything that doesn't fit a single call needs a chunking plan
        let needs_chunking = prepared
            .iter()
            .filter(|(_, env, _)| too_big(env))
            .map(|(_, env, _)| env)
            .collect::<Vec<_>>();

        // One plan for everyone: the digests don't depend on the destination and
        // `plan_chunks` picks the chunks size against the biggest envelope given
        let plan = if needs_chunking.is_empty() || parsed.body.is_empty() {
            None
        } else {
            Some(
                plan_chunks(
                    &parsed.headers,
                    &needs_chunking,
                    message_id,
                    &parsed.body,
                    self.upload_cfg.max_ingress_size,
                    self.upload_cfg.chunk_size,
                )
                .map(Arc::new),
            )
        };

        prepared
            .into_iter()
            .map(|(dest, envelope, caps)| {
                let route = self.route_for(
                    dest.smtp,
                    &envelope,
                    caps.as_deref(),
                    plan.as_ref(),
                    raw_size,
                    &est,
                );
                (dest, envelope, route)
            })
            .collect()
    }

    /// Picks the transfer mode for one destination. Its capabilities are `None` if
    /// they couldn't be looked up.
    fn route_for(
        &self,
        smtp: Principal,
        envelope: &Envelope,
        caps: Option<&SmtpCapabilities>,
        plan: Option<&Result<Arc<UploadPlan>, UploadPlanError>>,
        raw_size: u64,
        est: &impl Fn(&Envelope) -> Result<usize, UploadPlanError>,
    ) -> Route {
        let Ok(encoded) = est(envelope) else {
            return Route::Reject(DeliveryError::Temporary(
                "unable to size the message for delivery".into(),
            ));
        };

        // Fits one ingress message
        if encoded <= self.upload_cfg.max_ingress_size {
            return Route::SingleShot;
        }

        // Whether it takes chunks is for a later attempt to tell
        let Some(caps) = caps else {
            return Route::Reject(DeliveryError::Temporary(format!(
                "capabilities of canister {smtp} could not be looked up"
            )));
        };

        if caps.supports_chunked() {
            // Advertised limits are the canister's own promises, so exceeding
            // them is a definite refusal rather than something to retry.
            if caps.max_message_size.is_some_and(|m| raw_size > m) {
                return Route::Reject(DeliveryError::Permanent(format!(
                    "message is {raw_size} bytes, canister {smtp} accepts at most {}",
                    caps.max_message_size.unwrap_or(0)
                )));
            }

            return match plan {
                Some(Ok(p)) => Route::Chunked(p.clone()),

                // An oversized header block is deterministic, an encoder
                // failure is not - do not bounce mail for the latter.
                Some(Err(e @ UploadPlanError::HeadersTooLarge { .. })) => {
                    Route::Reject(DeliveryError::Permanent(e.to_string()))
                }
                Some(Err(e)) => Route::Reject(DeliveryError::Temporary(e.to_string())),

                None => Route::Reject(DeliveryError::Temporary(
                    "message requires chunked upload but no plan was produced".into(),
                )),
            };
        }

        // Too big for one call and no chunking on offer. Bouncing is safe: the
        // check above already let through everything that fits.
        Route::Reject(DeliveryError::Permanent(format!(
            "message is too large ({encoded} bytes encoded, limit is {}) and \
             canister {smtp} does not support chunked upload",
            self.upload_cfg.max_ingress_size
        )))
    }

    /// Asks the recipient's SMTP canister whether it takes the recipient, see
    /// `resolve_recipient()`. Its capabilities are looked up meanwhile, and waited
    /// for until `capabilities_deadline` if it does.
    async fn validate_recipient(
        &self,
        from: &EmailAddress,
        rcpt: &EmailAddress,
        dest: DestCanister,
        capabilities_deadline: tokio::time::Instant,
    ) -> Result<(), RecipientResolveError> {
        // A canister that is refused deliveries for now isn't asked either: its
        // recipients are deferred right away, the others are unaffected
        if self.refuses_deliveries(dest.smtp, None) {
            return Err(RecipientResolveError::Temporary(
                stalled_error(dest.smtp).to_string(),
            ));
        }

        // Nor one whose validation call failed just now
        if let Some(v) = self.failed_validations.get(&dest.smtp) {
            return Err(v.error(dest.smtp));
        }

        let ic_smtp_request = SmtpRequest {
            envelope: Some(Envelope {
                from: from.into(),
                to: vec![rcpt.into()],
            }),
            message: None,
            gateway_flags: None,
            message_id: None,
        };

        let start = Instant::now();

        // A failed call is remembered as soon as it fails, if any other recipient's
        // would fail the same way
        let validation = async {
            self.request_executor
                .canister_request(dest.smtp, ic_smtp_request, true)
                .await
                .map_err(|e| {
                    let failed = if is_missing_method(&e) {
                        FailedValidation::Unsupported
                    } else {
                        info!(
                            "{self}: {}: recipient validation call failed: {}",
                            dest.smtp,
                            log_text(&e)
                        );
                        FailedValidation::Failed(describe_call_error(&e))
                    };

                    if fails_every_validation(&e) {
                        self.failed_validations.insert(dest.smtp, failed);
                    }
                    failed.error(dest.smtp)
                })
        };

        // The capabilities are looked up meanwhile, ahead of the delivery, if they
        // aren't known. That has a deadline of its own, and is only waited for if
        // the canister accepts the recipient, until `CAPABILITY_PREFETCH_BUDGET`
        // after the start of this lookup (the SMTP canister's may have taken some
        // of it): it's given up otherwise, the delivery looks them up then.
        let res = match select(pin!(validation), pin!(self.capabilities(dest.smtp))).await {
            Either::Left((res, capabilities)) => {
                if matches!(res, Ok(SmtpResponse::Ok(_))) {
                    let _ = tokio::time::timeout_at(capabilities_deadline, capabilities).await;
                }
                res
            }
            Either::Right((_, validation)) => validation.await,
        };

        let error_lbl: &'static str = if let Err(e) = &res { e.into() } else { "" };
        self.metrics
            .smtp_requests
            .with_label_values(&["yes", error_lbl])
            .inc();
        self.metrics
            .smtp_request_latency
            .with_label_values(&["yes", error_lbl])
            .observe(start.elapsed().as_secs_f64());

        if let SmtpResponse::Err(e) = res? {
            let message = canister_text(&e.message);
            info!(
                "{self}: {}: failed to resolve recipient: {} {message}",
                dest.smtp, e.code
            );

            // Code 550 indicates that the recipient is unknown
            if e.code == 550 {
                return Err(RecipientResolveError::UnknownRecipient);
            }

            if e.code >= 500 && e.code < 600 {
                return Err(RecipientResolveError::Permanent(message));
            }

            return Err(RecipientResolveError::Temporary(message));
        }

        Ok(())
    }
}

#[async_trait]
impl ResolvesRecipient for IcSmtpDeliveryAgent {
    async fn resolve_recipient(
        &self,
        from: &EmailAddress,
        rcpt: &EmailAddress,
    ) -> Result<RecipientPolicy, RecipientResolveError> {
        debug!("{self}: looking up recipient, from: '{from}', to: '{rcpt}'");

        // Until when the capabilities may be waited for, see `validate_recipient()`
        let capabilities_deadline = tokio::time::Instant::now() + CAPABILITY_PREFETCH_BUDGET;

        // Figure out which canister we should talk to
        let dest = self
            .resolve_canister_id(rcpt)
            .await
            .ok_or(RecipientResolveError::UnknownDomain)?;

        let res = self
            .validate_recipient(from, rcpt, dest, capabilities_deadline)
            .await;

        // It's accepted, or refused for good, only if it still goes to the canister
        // that it was looked up for: its custom domain may have been removed or
        // moved meanwhile (while its SMTP canister was looked up or validated it).
        // Or its canister's SMTP canister changed: the cached one expired, and
        // another lookup found a new one. What the SMTP canister answered, or a
        // failure cached for it, then doesn't tell whether the one that the mail
        // goes to now takes the recipient.
        //
        // One that isn't cached anymore (it expired or was evicted, and wasn't
        // looked up since) doesn't count as a change: nothing newer is known, so
        // its answer stands as it would have had the validation ended a moment
        // sooner. An accepted recipient gets the message only if that one is
        // still its SMTP canister then (`deliver_mail_inner()` looks it up again).
        if !matches!(res, Err(RecipientResolveError::Temporary(_)))
            && (self.canister_of(rcpt).map(|(x, _)| x) != Some(dest.orig)
                || self
                    .smtp_canister_id_cache
                    .get(&dest.orig)
                    .is_some_and(|x| x != dest.smtp))
        {
            info!("{self}: {rcpt}: destination changed during the lookup");
            return Err(RecipientResolveError::Temporary(
                "the recipient's destination changed, try again later".into(),
            ));
        }

        // For the SMTP canister that accepted it: its message goes there, or nowhere
        // (see `deliver_mail_inner()`), whatever the SMTP canister cache holds by then
        res.map(|()| RecipientPolicy::AcceptFor(dest.smtp.to_text()))
    }

    /// Largest message that the recipient's SMTP canister will take, if its
    /// capabilities are cached: the cached SMTP canister's
    async fn recipient_max_message_size(&self, rcpt: &EmailAddress) -> Option<usize> {
        self.recipient_max_message_size_for(rcpt, None).await
    }

    /// The same for the SMTP canister that accepted the recipient, if named (its
    /// message goes there or nowhere, see `resolve_recipient()`), else the cached one
    async fn recipient_max_message_size_for(
        &self,
        rcpt: &EmailAddress,
        destination: Option<&str>,
    ) -> Option<usize> {
        let smtp_canister_id = match destination {
            Some(v) => Principal::from_text(v).ok()?,
            None => {
                let (canister_id, _) = self.canister_of(rcpt)?;
                self.smtp_canister_id_cache.get(&canister_id)?
            }
        };
        let caps = self.caps_cache.get(&smtp_canister_id)?;

        // Advertised max size or default otherwise
        caps.max_message_size
            .map_or(Some(self.upload_cfg.max_ingress_size), |v| Some(v as usize))
    }

    /// The SMTP canister that the mail goes to, if it's known without a lookup
    /// (cached): the canister that's called. Recipients of canisters that share
    /// one get the message in one transaction and so in one call: a canister that
    /// deduplicates messages by their `Message-ID` could drop a second one.
    /// `resolve_recipient()` names the one that accepted the recipient.
    fn recipient_destination(&self, rcpt: &EmailAddress) -> Option<String> {
        let (canister_id, _) = self.canister_of(rcpt)?;
        self.smtp_canister_id_cache
            .get(&canister_id)
            .map(|x| x.to_text())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::IpAddr,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use crate::smtp::ic::candid::SmtpUploadCommit;
    use crate::{
        email, principal,
        smtp::{
            SessionCounters,
            ic::candid::{Header, Message, SmtpOk, SmtpRequestError},
        },
    };
    use ::candid::Encode;
    use ic_agent::{AgentError, agent_error::HttpErrorPayload};
    use ic_transport_types::{RejectCode, RejectResponse};

    use super::*;
    use crate::smtp::inbound::{
        Session, SessionConfig,
        mail_from::test::{mail_from, session_with_ehlo_ip},
    };
    use ahash::HashMap;
    use fqdn::{FQDN, fqdn};
    use indoc::indoc;
    use prometheus::Registry;
    use smtp_proto::RcptTo;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream},
        sync::mpsc,
    };
    use uuid::Uuid;

    #[derive(Debug)]
    struct TestHttpClient(HashMap<Principal, Principal>, AtomicUsize, AtomicUsize);

    #[async_trait::async_trait]
    impl Client for TestHttpClient {
        async fn execute(
            &self,
            req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            assert_eq!(req.url().path(), "/.well-known/ic-smtp-canister-id");
            let canister_id = principal!(fqdn!(req.url().authority()).labels().next().unwrap());

            // Respond with an SMTP canister ID for configured canisters
            if let Some(v) = self.0.get(&canister_id) {
                self.1.fetch_add(1, Ordering::SeqCst);

                return Ok(reqwest::Response::from(
                    http::response::Builder::new()
                        .status(200)
                        .body(reqwest::Body::from(v.to_string()))
                        .unwrap(),
                ));
            }

            self.2.fetch_add(1, Ordering::SeqCst);
            Ok(reqwest::Response::from(
                http::response::Builder::new().status(404).body("").unwrap(),
            ))
        }
    }

    #[derive(Debug)]
    #[allow(clippy::type_complexity)]
    struct TestNotificationHandler(
        mpsc::Sender<(
            Arc<SessionMeta>,
            Arc<EmailMessage>,
            DestCanister,
            Option<DeliveryError>,
        )>,
    );

    #[async_trait]
    impl ReceivesIcSmtpNotifications for TestNotificationHandler {
        async fn notify_ic_message(
            &self,
            meta: Arc<SessionMeta>,
            message: Arc<EmailMessage>,
            dest: DestCanister,
            _latency: Duration,
            error: Option<DeliveryError>,
        ) {
            self.0.send((meta, message, dest, error)).await.unwrap();
        }
    }

    #[derive(Debug, Default)]
    struct TestIcSmtpRequestExecutor(Mutex<Vec<(Principal, SmtpRequest)>>);

    #[async_trait]
    impl ExecutesIcSmtpRequest for TestIcSmtpRequestExecutor {
        async fn canister_request(
            &self,
            canister_id: Principal,
            request: SmtpRequest,
            validate: bool,
        ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
            if !validate {
                (*self.0.lock().unwrap()).push((canister_id, request));
                return Ok(SmtpResponse::Ok(SmtpOk {}));
            }

            if canister_id == principal!("aaaaa-aa") {
                return Ok(SmtpResponse::Err(SmtpRequestError {
                    code: 550,
                    message: "Nobody here".into(),
                }));
            } else if canister_id == principal!("6hsbt-vqaaa-aaaaf-aaafq-cai") {
                return Ok(SmtpResponse::Err(SmtpRequestError {
                    code: 555,
                    message: "Some permanent error".into(),
                }));
            } else if canister_id == principal!("lusdn-iiaaa-aaaam-qivpa-cai") {
                return Err(IcSmtpDeliveryAgentError::Agent(
                    ic_agent::AgentError::InvalidReplicaStatus,
                ));
            }

            Ok(SmtpResponse::Ok(SmtpOk {}))
        }
    }

    #[derive(Debug)]
    struct TestDomainResolver(HashMap<FQDN, Principal>);

    impl LooksUpCustomDomain for TestDomainResolver {
        fn lookup_custom_domain(&self, hostname: &fqdn::Fqdn) -> Option<Principal> {
            self.0.get(hostname).cloned()
        }
    }

    #[allow(clippy::type_complexity)]
    fn create_agent() -> (
        IcSmtpDeliveryAgent,
        Arc<TestHttpClient>,
        Arc<TestIcSmtpRequestExecutor>,
        mpsc::Receiver<(
            Arc<SessionMeta>,
            Arc<EmailMessage>,
            DestCanister,
            Option<DeliveryError>,
        )>,
    ) {
        let resolver = TestDomainResolver(HashMap::from_iter([
            (fqdn!("foo.bar"), principal!("qoctq-giaaa-aaaaa-aaaea-cai")),
            (
                fqdn!("dead.beef"),
                principal!("uqzsh-gqaaa-aaaaq-qaada-cai"),
            ),
        ]));

        let http_client = Arc::new(TestHttpClient(
            HashMap::from_iter([
                (
                    principal!("uqzsh-gqaaa-aaaaq-qaada-cai"),
                    principal!("aaaaa-aa"),
                ),
                (
                    principal!("gjxif-ryaaa-aaaad-ae4ka-cai"),
                    principal!("6hsbt-vqaaa-aaaaf-aaafq-cai"),
                ),
            ]),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ));

        let request_executor = Arc::new(TestIcSmtpRequestExecutor::default());
        let (tx, rx) = mpsc::channel(10);
        let notif_handler = Arc::new(TestNotificationHandler(tx));

        (
            IcSmtpDeliveryAgent::new(
                request_executor.clone(),
                Arc::new(resolver),
                http_client.clone(),
                "icp0.io",
                Duration::from_secs(10),
                10,
                Metrics::new(&Registry::new()),
                Some(notif_handler),
            ),
            http_client,
            request_executor,
            rx,
        )
    }

    #[tokio::test]
    async fn test_resolve_canister_id() {
        let (delivery_agent, http_client, _, _) = create_agent();

        for (email, dest_expect) in [
            // Normal canister address (w/o custom domains)
            (
                "foo@lusdn-iiaaa-aaaam-qivpa-cai.icp0.io",
                Some(DestCanister {
                    smtp: principal!("lusdn-iiaaa-aaaam-qivpa-cai"),
                    orig: principal!("lusdn-iiaaa-aaaam-qivpa-cai"),
                    custom_domain: false,
                }),
            ),
            // Custom domain
            (
                "foo@foo.bar",
                Some(DestCanister {
                    smtp: principal!("qoctq-giaaa-aaaaa-aaaea-cai"),
                    orig: principal!("qoctq-giaaa-aaaaa-aaaea-cai"),
                    custom_domain: true,
                }),
            ),
            // Normal canister with SMTP canister ID set up
            (
                "foo@gjxif-ryaaa-aaaad-ae4ka-cai.icp0.io",
                Some(DestCanister {
                    smtp: principal!("6hsbt-vqaaa-aaaaf-aaafq-cai"),
                    orig: principal!("gjxif-ryaaa-aaaad-ae4ka-cai"),
                    custom_domain: false,
                }),
            ),
            // Custom domain with SMTP canister ID set up
            (
                "foo@dead.beef",
                Some(DestCanister {
                    smtp: principal!("aaaaa-aa"),
                    orig: principal!("uqzsh-gqaaa-aaaaq-qaada-cai"),
                    custom_domain: true,
                }),
            ),
            // Unknown custom domain
            ("foo@some-random-domain.org", None),
            // Bad canister ID
            ("foo@gjxif-ryaaa-aaaad-ae4ka-ca.icp0.io", None),
        ] {
            // Run each check a few times to make sure caching kicks in
            for _ in 0..10 {
                let dest = delivery_agent.resolve_canister_id(&email!(email)).await;
                assert_eq!(dest, dest_expect);
            }
        }

        // Make sure we got right number of HTTP requests: 2 for existing SMTP canister IDs and 2 for missing.
        assert_eq!(http_client.1.load(Ordering::SeqCst), 2);
        assert_eq!(http_client.2.load(Ordering::SeqCst), 2);
        // The rest should be served from the cache
        delivery_agent.smtp_canister_id_cache.run_pending_tasks();
        assert_eq!(delivery_agent.smtp_canister_id_cache.entry_count(), 4);
    }

    #[derive(Debug)]
    enum LookupStubResponse {
        // Large body (whitespace + principal) with Content-Length
        Large,
        // Large body without Content-Length
        LargeStreamed,
        // Gzip bomb served over real HTTP to a gzip-enabled reqwest client
        Gzip(std::net::SocketAddr),
        // Valid response after a delay
        Slow(Principal),
        // Never responds
        Hang,
    }

    #[derive(Debug)]
    struct LookupStubClient(LookupStubResponse, AtomicUsize);

    #[async_trait::async_trait]
    impl Client for LookupStubClient {
        async fn execute(
            &self,
            mut req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            self.1.fetch_add(1, Ordering::SeqCst);
            const SIZE: usize = 64 * 1024 * 1024;

            let body = match &self.0 {
                LookupStubResponse::Large => {
                    let mut body = vec![b' '; SIZE];
                    body.extend_from_slice(b"aaaaa-aa");
                    reqwest::Body::from(body)
                }
                LookupStubResponse::LargeStreamed => {
                    reqwest::Body::wrap_stream(stream::repeat_with(|| {
                        Ok::<_, std::io::Error>(bytes::Bytes::from_static(&[b' '; 1024]))
                    }))
                }
                LookupStubResponse::Gzip(addr) => {
                    req.url_mut().set_scheme("http").unwrap();
                    req.url_mut().set_ip_host(addr.ip()).unwrap();
                    req.url_mut().set_port(Some(addr.port())).unwrap();
                    return reqwest::Client::new().execute(req).await;
                }
                LookupStubResponse::Slow(v) => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    reqwest::Body::from(v.to_string())
                }
                LookupStubResponse::Hang => return std::future::pending().await,
            };

            Ok(reqwest::Response::from(
                http::response::Builder::new()
                    .status(200)
                    .body(body)
                    .unwrap(),
            ))
        }
    }

    fn create_lookup_agent(
        resp: LookupStubResponse,
    ) -> (IcSmtpDeliveryAgent, Arc<LookupStubClient>) {
        let http_client = Arc::new(LookupStubClient(resp, AtomicUsize::new(0)));
        let agent = IcSmtpDeliveryAgent::new(
            Arc::new(TestIcSmtpRequestExecutor::default()),
            Arc::new(TestDomainResolver(HashMap::default())),
            http_client.clone(),
            "icp0.io",
            Duration::from_secs(10),
            10,
            Metrics::new(&Registry::new()),
            None,
        );

        (agent, http_client)
    }

    #[tokio::test]
    async fn test_lookup_smtp_canister_id_body_limit() {
        let canister_id = principal!("lusdn-iiaaa-aaaam-qivpa-cai");

        for resp in [LookupStubResponse::Large, LookupStubResponse::LargeStreamed] {
            let (agent, _) = create_lookup_agent(resp);
            assert_eq!(agent.lookup_smtp_canister_id(canister_id).await, None);
        }
    }

    #[tokio::test]
    async fn test_lookup_smtp_canister_id_gzip_bomb() {
        use std::io::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Serves `padding_mb` MBs of whitespace followed by `data`, gzip-compressed
        async fn serve_gzip(padding_mb: usize, data: &[u8]) -> std::net::SocketAddr {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            let padding = vec![b' '; 1024 * 1024];
            for _ in 0..padding_mb {
                enc.write_all(&padding).unwrap();
            }
            enc.write_all(data).unwrap();
            let gz = enc.finish().unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&gz).await;
            });

            addr
        }

        let canister_id = principal!("lusdn-iiaaa-aaaam-qivpa-cai");

        // A small gzipped principal is decoded fine
        let addr = serve_gzip(0, b"aaaaa-aa").await;
        let (agent, _) = create_lookup_agent(LookupStubResponse::Gzip(addr));
        assert_eq!(
            agent.lookup_smtp_canister_id(canister_id).await,
            Some(principal!("aaaaa-aa"))
        );

        // 256MB of whitespace + a principal compressed to ~256KB is rejected
        let addr = serve_gzip(256, b"aaaaa-aa").await;
        let (agent, _) = create_lookup_agent(LookupStubResponse::Gzip(addr));
        assert_eq!(agent.lookup_smtp_canister_id(canister_id).await, None);
    }

    #[tokio::test]
    async fn test_resolve_smtp_canister_id_single_flight() {
        let canister_id = principal!("lusdn-iiaaa-aaaam-qivpa-cai");
        let smtp_canister_id = principal!("aaaaa-aa");
        let (agent, http_client) = create_lookup_agent(LookupStubResponse::Slow(smtp_canister_id));

        let res = join_all((0..50).map(|_| agent.resolve_smtp_canister_id(canister_id))).await;
        assert!(res.iter().all(|x| x.0 == smtp_canister_id));
        assert_eq!(http_client.1.load(Ordering::SeqCst), 1);
        assert!(agent.smtp_canister_id_inflight.lock().unwrap().is_empty());

        // Cancelled lookups must not leave entries behind
        let canister_id = principal!("qoctq-giaaa-aaaaa-aaaea-cai");
        let _ = agent
            .resolve_smtp_canister_id(canister_id)
            .timeout(Duration::from_millis(10))
            .await;
        assert!(agent.smtp_canister_id_inflight.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_resolve_smtp_canister_id_rechecks_cache() {
        let canister_id = principal!("lusdn-iiaaa-aaaam-qivpa-cai");
        let cached_id = principal!("aaaaa-aa");
        let (agent, http_client) = create_lookup_agent(LookupStubResponse::Slow(principal!(
            "6hsbt-vqaaa-aaaaf-aaafq-cai"
        )));

        // Occupy the initializer slot with a lookup that never finishes
        let cell = agent
            .smtp_canister_id_inflight
            .lock()
            .unwrap()
            .entry(canister_id)
            .or_default()
            .clone();
        let mut blocker = Box::pin(cell.get_or_init(std::future::pending));
        assert!(futures::poll!(&mut blocker).is_pending());

        // A resolver misses the cache and waits for the in-flight lookup
        let mut resolve = Box::pin(agent.resolve_smtp_canister_id(canister_id));
        assert!(futures::poll!(&mut resolve).is_pending());

        // Meanwhile the cache gets populated, then the in-flight lookup goes away.
        // The resolver takes over and must use the cache instead of doing HTTP.
        agent.smtp_canister_id_cache.insert(canister_id, cached_id);
        drop(blocker);
        assert_eq!(resolve.await.0, cached_id);
        assert_eq!(http_client.1.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn test_resolve_smtp_canister_id_lookup_timeout() {
        let canister_id = principal!("lusdn-iiaaa-aaaam-qivpa-cai");
        let (agent, http_client) = create_lookup_agent(LookupStubResponse::Hang);

        // The lookup must give up on its own, well before this outer limit
        let start = tokio::time::Instant::now();
        let res = join_all((0..10).map(|_| agent.resolve_smtp_canister_id(canister_id)))
            .timeout(SMTP_CANISTER_ID_LOOKUP_TIMEOUT * 2)
            .await
            .expect("lookup did not time out on its own");
        assert!(start.elapsed() >= SMTP_CANISTER_ID_LOOKUP_TIMEOUT);

        // All callers fall back to the canister itself, sharing a single request
        assert!(res.iter().all(|x| x.0 == canister_id));
        assert_eq!(http_client.1.load(Ordering::SeqCst), 1);
        assert_eq!(
            agent.smtp_canister_id_cache.get(&canister_id),
            Some(canister_id)
        );
        assert!(agent.smtp_canister_id_inflight.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_resolve_recipient() {
        let (delivery_agent, _, _, _) = create_agent();

        assert!(matches!(
            delivery_agent
                .resolve_recipient(&email!("jane@doe.com"), &email!("foo@dead.moroz"))
                .await
                .unwrap_err(),
            RecipientResolveError::UnknownDomain
        ));
        assert!(matches!(
            delivery_agent
                .resolve_recipient(&email!("jane@doe.com"), &email!("foo@dead.beef"))
                .await
                .unwrap_err(),
            RecipientResolveError::UnknownRecipient
        ));
        assert!(matches!(
            delivery_agent
                .resolve_recipient(
                    &email!("jane@doe.com"),
                    &email!("foo@lusdn-iiaaa-aaaam-qivpa-cai.icp0.io")
                )
                .await
                .unwrap_err(),
            RecipientResolveError::Temporary(_)
        ));
        assert!(matches!(
            delivery_agent
                .resolve_recipient(
                    &email!("jane@doe.com"),
                    // maps to 6hsbt-vqaaa-aaaaf-aaafq-cai
                    &email!("foo@gjxif-ryaaa-aaaad-ae4ka-cai.icp0.io")
                )
                .await
                .unwrap_err(),
            RecipientResolveError::Permanent(_)
        ));
    }

    #[tokio::test]
    async fn test_delivery() {
        let (delivery_agent, _, executor, mut notif_rx) = create_agent();

        let message = indoc! {r#"
            From: Some One <someone@example.com>
            To: John Doe <john@doe.com>
            MIME-Version: 1.0
            Content-Type: multipart/mixed;
                    boundary="XXXXboundary text"

            --XXXXboundary text
            Content-Type: text/plain

            this is the body text

            --XXXXboundary text
            Content-Type: text/plain;
            Content-Disposition: attachment;
                    filename="test.txt"

            this is the attachment text

            --XXXXboundary text--
        "#};

        let message = EmailMessage {
            id: Uuid::nil(),
            mail_from: email!("john@doe.com"),
            rcpt_to: vec![
                // these two go to qoctq-giaaa-aaaaa-aaaea-cai as a single mail
                email!("jane.doe@foo.bar"),
                email!("someone.else@foo.bar"),
                // this one to aaaaa-aa
                email!("foo@dead.beef"),
            ],
            body: message.as_bytes().into(),
        };

        let remote_ip = IpAddr::from_str("1.1.1.1").unwrap();
        let meta = SessionMeta {
            id: Uuid::nil(),
            message_id: Uuid::nil(),
            remote_ip,
            tls_info: None,
            ehlo_hostname: None,
            counters: SessionCounters::new(),
            last_error: None,
            mail_from: None,
            rcpt_to: vec![],
            destination: None,
        };
        delivery_agent
            .deliver_mail(meta, Arc::new(message.clone()))
            .await
            .unwrap();

        let body = indoc! {r#"
            --XXXXboundary text
            Content-Type: text/plain

            this is the body text

            --XXXXboundary text
            Content-Type: text/plain;
            Content-Disposition: attachment;
                    filename="test.txt"

            this is the attachment text

            --XXXXboundary text--
        "#};

        let create_request = |rcpts: Vec<EmailAddress>| -> SmtpRequest {
            SmtpRequest {
                envelope: Some(Envelope {
                    from: message.clone().mail_from.into(),
                    to: rcpts.into_iter().map(|x| x.into()).collect(),
                }),
                message: Some(Message {
                    headers: vec![
                        Header {
                            name: "From".into(),
                            value: " Some One <someone@example.com>\n".into(),
                        },
                        Header {
                            name: "To".into(),
                            value: " John Doe <john@doe.com>\n".into(),
                        },
                        Header {
                            name: "MIME-Version".into(),
                            value: " 1.0\n".into(),
                        },
                        Header {
                            name: "Content-Type".into(),
                            value: " multipart/mixed;\n        boundary=\"XXXXboundary text\"\n"
                                .into(),
                        },
                    ],

                    body: body.as_bytes().to_vec(),
                }),
                gateway_flags: None,
                message_id: Some(Uuid::nil().to_string()),
            }
        };

        let msgs = executor.0.lock().unwrap().clone();

        // Make sure that each canister gets the correct SmtpRequest
        assert_eq!(msgs.len(), 2);
        assert!(msgs.contains(&(
            principal!("qoctq-giaaa-aaaaa-aaaea-cai"),
            create_request(vec![
                email!("jane.doe@foo.bar"),
                email!("someone.else@foo.bar"),
            ])
        )));
        assert!(msgs.contains(&(
            principal!("aaaaa-aa"),
            create_request(vec![email!("foo@dead.beef"),])
        )));

        // Check that 2 notifications arrive - one for each canister
        let mut notifs = [
            notif_rx.recv().await.unwrap(),
            notif_rx.recv().await.unwrap(),
        ];
        notifs.sort_by_key(|x| x.2.smtp);

        let (meta, msg, dest, error) = notifs[0].clone();
        assert!(error.is_none());
        assert_eq!(dest.smtp, principal!("aaaaa-aa"));
        assert_eq!(meta.remote_ip, remote_ip);
        assert_eq!(msg.mail_from, email!("john@doe.com"));

        let (meta, msg, dest, error) = notifs[1].clone();
        assert!(error.is_none());
        assert_eq!(dest.smtp, principal!("qoctq-giaaa-aaaaa-aaaea-cai"));
        assert_eq!(meta.remote_ip, remote_ip);
        assert_eq!(msg.mail_from, email!("john@doe.com"));
    }

    // =======================================================================
    // Chunked upload
    // =======================================================================

    use crate::smtp::ic::candid::{
        SHA256_LEN, SMTP_UPLOAD_PROTOCOL_VERSION, SmtpUploadChunk, SmtpUploadChunkOk,
        SmtpUploadStatus,
    };
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    #[derive(Debug, Default, Clone)]
    struct Upload {
        envelope: Option<Envelope>,
        headers: Option<Vec<Header>>,
        total_chunks: u32,
        chunk_size: u64,
        body_size: u64,
        chunks: BTreeMap<u32, Vec<u8>>,
    }

    /// A test executor that actually implements the canister side of the
    /// protocol: it verifies each chunk's digest on arrival, enforces the shape
    /// invariants it must act on before the commit, reassembles at commit and
    /// re-derives the digest chain from what it stored. That makes the round-trip tests below real protocol tests rather
    /// than assertions about what the gateway happens to send.
    #[derive(Debug, Default)]
    struct ChunkingExecutor {
        caps: SmtpCapabilities,
        uploads: Mutex<HashMap<(Principal, String), Upload>>,
        /// Messages the canister considers delivered, as (canister, message, envelope).
        delivered: Mutex<Vec<(Principal, Message, Envelope)>>,
        /// Single-call deliveries, for asserting which path was taken.
        single_shot: Mutex<Vec<(Principal, SmtpRequest)>>,
        /// index -> how many more times to fail it transiently.
        fail_chunk: Mutex<HashMap<u32, usize>>,
        /// Chunk calls seen, including the failed attempts.
        chunk_calls: AtomicUsize,
        /// Reject every chunk with IC0536, as a canister that lied would.
        no_chunk_method: bool,
        /// Reject chunks from this index on with HTTP 429, as a rate-limiting
        /// replica would. Earlier chunks are stored, so there is a real partial
        /// upload for the retry to resume from.
        rate_limit_from: Option<u32>,
        /// Largest encoded call this executor has been handed.
        max_encoded: AtomicUsize,
        /// Chunk uploads to this canister never get an answer
        stall: Option<Principal>,
        /// Single-shot calls to these canisters never get an answer
        /// (and are counted as in flight)
        stall_single_shot: Vec<Principal>,
        /// Chunk upload calls in flight per canister: (now, max seen). And the
        /// single-shot calls to the canisters that never answer them or answer late.
        in_flight: Mutex<HashMap<Principal, (usize, usize)>>,
        /// Abort calls seen
        aborts: AtomicUsize,
        /// Commit calls seen
        commit_calls: AtomicUsize,
        /// Uploads that were committed (delivered)
        committed: Mutex<Vec<(Principal, String)>>,
        /// Commits are applied, but their reply never comes
        stall_commit_reply: bool,
        /// Status queries never get an answer
        stall_status: bool,
        /// Chunk uploads to these canisters never get an answer either
        stall_more: Vec<Principal>,
        /// Aborts never get an answer
        stall_abort: bool,
        /// Capability queries seen
        caps_calls: AtomicUsize,
        /// Capability queries fail
        caps_fail: AtomicBool,
        /// Capability queries of this canister wait for `caps_release` after `caps_started`
        caps_hold: Option<Principal>,
        caps_started: tokio::sync::Notify,
        caps_release: tokio::sync::Notify,
        /// Single-shot, chunk & abort calls to these canisters are answered after
        /// `slow_delay`, as usual
        slow_ok: Vec<Principal>,
        /// ...and to these rejected after it
        slow_reject: Vec<Principal>,
        slow_delay: Duration,
        /// Single-shot, chunk & abort calls to these canisters are answered as
        /// usual after the given time
        delays: HashMap<Principal, Duration>,
        /// Single-shot calls seen, including the ones that never get an answer
        single_shot_calls: AtomicUsize,
    }

    /// Counts a chunk upload call as in flight until dropped (finished or cancelled)
    struct InFlightCall<'a>(&'a ChunkingExecutor, Principal);

    impl<'a> InFlightCall<'a> {
        fn new(exec: &'a ChunkingExecutor, canister_id: Principal) -> Self {
            let mut in_flight = exec.in_flight.lock().unwrap();
            let v = in_flight.entry(canister_id).or_default();
            v.0 += 1;
            v.1 = v.1.max(v.0);
            drop(in_flight);

            Self(exec, canister_id)
        }
    }

    impl Drop for InFlightCall<'_> {
        fn drop(&mut self) {
            self.0.in_flight.lock().unwrap().get_mut(&self.1).unwrap().0 -= 1;
        }
    }

    impl ChunkingExecutor {
        /// Chunk upload calls to the canister: (in flight now, max in flight seen)
        fn in_flight(&self, canister_id: Principal) -> (usize, usize) {
            self.in_flight
                .lock()
                .unwrap()
                .get(&canister_id)
                .copied()
                .unwrap_or_default()
        }

        fn with_caps(caps: SmtpCapabilities) -> Self {
            Self {
                caps,
                ..Default::default()
            }
        }

        fn chunking_caps() -> SmtpCapabilities {
            SmtpCapabilities {
                upload_protocol_version: Some(SMTP_UPLOAD_PROTOCOL_VERSION),
                max_message_size: Some(50 * 1024 * 1024),
            }
        }

        fn reject(code: u64, msg: &str) -> SmtpRequestError {
            SmtpRequestError {
                code,
                message: msg.into(),
            }
        }

        /// A call to one of the slow canisters waits for `slow_delay`, and then
        /// is rejected if it's one of `slow_reject`
        async fn slow_answer(
            &self,
            canister_id: Principal,
        ) -> Result<(), IcSmtpDeliveryAgentError> {
            let reject = self.slow_reject.contains(&canister_id);
            if reject || self.slow_ok.contains(&canister_id) {
                tokio::time::sleep(self.slow_delay).await;
            }
            if let Some(&v) = self.delays.get(&canister_id) {
                tokio::time::sleep(v).await;
            }

            if reject {
                return Err(IcSmtpDeliveryAgentError::Agent(
                    AgentError::UncertifiedReject {
                        reject: RejectResponse {
                            reject_code: RejectCode::CanisterReject,
                            reject_message: "slow".into(),
                            error_code: Some("IC0406".into()),
                        },
                        operation: None,
                    },
                ));
            }

            Ok(())
        }
    }

    #[async_trait]
    impl ExecutesIcSmtpRequest for ChunkingExecutor {
        async fn canister_request(
            &self,
            canister_id: Principal,
            request: SmtpRequest,
            validate: bool,
        ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
            if validate {
                return Ok(SmtpResponse::Ok(SmtpOk {}));
            }

            self.max_encoded
                .fetch_max(Encode!(&request).unwrap().len(), Ordering::SeqCst);
            self.single_shot_calls.fetch_add(1, Ordering::SeqCst);

            if self.stall_single_shot.contains(&canister_id) {
                let _in_flight = InFlightCall::new(self, canister_id);
                std::future::pending::<()>().await;
            }
            let _in_flight = (self.slow_ok.contains(&canister_id)
                || self.slow_reject.contains(&canister_id)
                || self.delays.contains_key(&canister_id))
            .then(|| InFlightCall::new(self, canister_id));
            self.slow_answer(canister_id).await?;

            self.single_shot
                .lock()
                .unwrap()
                .push((canister_id, request));
            Ok(SmtpResponse::Ok(SmtpOk {}))
        }

        async fn canister_capabilities(
            &self,
            canister_id: Principal,
        ) -> Result<SmtpCapabilities, IcSmtpDeliveryAgentError> {
            self.caps_calls.fetch_add(1, Ordering::SeqCst);
            if self.caps_hold == Some(canister_id) {
                self.caps_started.notify_one();
                self.caps_release.notified().await;
            }

            if self.caps_fail.load(Ordering::SeqCst) {
                return Err(IcSmtpDeliveryAgentError::Agent(
                    AgentError::InvalidReplicaStatus,
                ));
            }

            Ok(self.caps.clone())
        }

        async fn canister_upload_chunk(
            &self,
            canister_id: Principal,
            chunk: &SmtpUploadChunk,
        ) -> Result<SmtpUploadChunkResponse, IcSmtpDeliveryAgentError> {
            self.chunk_calls.fetch_add(1, Ordering::SeqCst);
            self.max_encoded
                .fetch_max(Encode!(chunk).unwrap().len(), Ordering::SeqCst);

            let _in_flight = InFlightCall::new(self, canister_id);
            if self.stall == Some(canister_id) || self.stall_more.contains(&canister_id) {
                std::future::pending::<()>().await;
            }
            self.slow_answer(canister_id).await?;

            if self.no_chunk_method {
                return Err(IcSmtpDeliveryAgentError::Agent(
                    AgentError::UncertifiedReject {
                        reject: RejectResponse {
                            reject_code: RejectCode::DestinationInvalid,
                            reject_message: "method does not exist".into(),
                            error_code: Some("IC0536".into()),
                        },
                        operation: None,
                    },
                ));
            }

            if self.rate_limit_from.is_some_and(|from| chunk.index >= from) {
                return Err(IcSmtpDeliveryAgentError::Agent(AgentError::HttpError(
                    HttpErrorPayload {
                        status: 429,
                        content_type: None,
                        content: vec![],
                    },
                )));
            }

            // Injected transient failure
            {
                let mut f = self.fail_chunk.lock().unwrap();
                if let Some(left) = f.get_mut(&chunk.index)
                    && *left > 0
                {
                    *left -= 1;
                    return Err(IcSmtpDeliveryAgentError::Agent(
                        AgentError::InvalidReplicaStatus,
                    ));
                }
            }

            if chunk.version != SMTP_UPLOAD_PROTOCOL_VERSION {
                return Ok(SmtpUploadChunkResponse::Err(Self::reject(
                    550,
                    "unsupported version",
                )));
            }

            // The canister verifies the payload digest BEFORE storing, so a
            // corrupt transfer costs one chunk rather than the whole upload.
            let digest: [u8; SHA256_LEN] = Sha256::digest(&chunk.payload).into();
            if digest.to_vec() != chunk.payload_sha256 {
                return Ok(SmtpUploadChunkResponse::Err(Self::reject(
                    550,
                    "chunk digest mismatch",
                )));
            }

            // Shape. The index has to be bounded BEFORE it is used in the
            // offset arithmetic below, which would otherwise underflow on a
            // malformed chunk - wrapping in release, trapping in a canister
            // built with overflow checks.
            let expected = u64::from(chunk.index)
                .checked_mul(chunk.chunk_size)
                .and_then(|offset| chunk.body_size.checked_sub(offset))
                .map(|left| chunk.chunk_size.min(left));

            if chunk.index >= chunk.total_chunks
                || expected != Some(chunk.payload.len() as u64)
                || chunk.headers.is_some() != (chunk.index == 0)
            {
                return Ok(SmtpUploadChunkResponse::Err(Self::reject(
                    550,
                    "malformed chunk",
                )));
            }

            let mut uploads = self.uploads.lock().unwrap();
            let up = uploads
                .entry((canister_id, chunk.message_id.clone()))
                .or_default();

            if up.total_chunks == 0 {
                up.total_chunks = chunk.total_chunks;
                up.chunk_size = chunk.chunk_size;
                up.body_size = chunk.body_size;
                up.envelope = Some(chunk.envelope.clone());
            } else if up.total_chunks != chunk.total_chunks
                || up.chunk_size != chunk.chunk_size
                || up.body_size != chunk.body_size
                || up.envelope.as_ref() != Some(&chunk.envelope)
            {
                // Two different messages collided on one message_id. 4xx, not
                // 5xx: `map_canister_error` turns 5xx into a permanent failure
                // and a collision is worth retrying.
                return Ok(SmtpUploadChunkResponse::Err(Self::reject(
                    450,
                    "inconsistent chunk",
                )));
            }

            if chunk.index == 0 {
                up.headers.clone_from(&chunk.headers);
            }
            up.chunks.insert(chunk.index, chunk.payload.clone());
            let chunks_received = up.chunks.len() as u32;
            drop(uploads);

            Ok(SmtpUploadChunkResponse::Ok(SmtpUploadChunkOk {
                chunks_received,
            }))
        }

        async fn canister_upload_commit(
            &self,
            canister_id: Principal,
            commit: SmtpUploadCommit,
        ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
            self.commit_calls.fetch_add(1, Ordering::SeqCst);

            let up = {
                let mut uploads = self.uploads.lock().unwrap();
                match uploads.remove(&(canister_id, commit.message_id.clone())) {
                    Some(v) => v,
                    None => return Ok(SmtpResponse::Err(Self::reject(450, "unknown upload"))),
                }
            };

            if up.chunks.len() as u32 != commit.total_chunks
                || up.total_chunks != commit.total_chunks
            {
                return Ok(SmtpResponse::Err(Self::reject(450, "incomplete upload")));
            }

            // Re-derive the digest chain from the per-chunk digests, exactly as
            // the protocol specifies - O(total) rather than a second pass over
            // the whole body.
            let mut rolling = Sha256::new();
            let mut body = Vec::with_capacity(up.body_size as usize);
            for payload in up.chunks.values() {
                let d: [u8; SHA256_LEN] = Sha256::digest(payload).into();
                rolling.update(d);
                body.extend_from_slice(payload);
            }
            let derived: [u8; SHA256_LEN] = rolling.finalize().into();

            if derived.to_vec() != commit.body_sha256 {
                return Ok(SmtpResponse::Err(Self::reject(550, "body digest mismatch")));
            }
            if body.len() as u64 != up.body_size {
                return Ok(SmtpResponse::Err(Self::reject(550, "body size mismatch")));
            }

            self.delivered.lock().unwrap().push((
                canister_id,
                Message {
                    headers: up.headers.clone().unwrap_or_default(),
                    body,
                },
                up.envelope.clone().unwrap(),
            ));
            self.committed
                .lock()
                .unwrap()
                .push((canister_id, commit.message_id));

            if self.stall_commit_reply {
                std::future::pending::<()>().await;
            }

            Ok(SmtpResponse::Ok(SmtpOk {}))
        }

        async fn canister_upload_status(
            &self,
            canister_id: Principal,
            upload: SmtpUploadId,
        ) -> Result<SmtpUploadStatusResponse, IcSmtpDeliveryAgentError> {
            if self.stall_status {
                std::future::pending::<()>().await;
            }

            let id = (canister_id, upload.message_id);
            if self.committed.lock().unwrap().contains(&id) {
                return Ok(SmtpUploadStatusResponse::Ok(SmtpUploadStatus {
                    known: true,
                    committed: true,
                    result: Some(SmtpResponse::Ok(SmtpOk {})),
                }));
            }

            let known = {
                let uploads = self.uploads.lock().unwrap();
                uploads.contains_key(&id)
            };

            Ok(SmtpUploadStatusResponse::Ok(SmtpUploadStatus {
                known,
                ..Default::default()
            }))
        }

        async fn canister_upload_abort(
            &self,
            canister_id: Principal,
            upload: SmtpUploadId,
        ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
            self.aborts.fetch_add(1, Ordering::SeqCst);
            if self.stall_abort {
                std::future::pending::<()>().await;
            }
            self.slow_answer(canister_id).await?;

            self.uploads
                .lock()
                .unwrap()
                .remove(&(canister_id, upload.message_id));
            Ok(SmtpResponse::Ok(SmtpOk {}))
        }
    }

    /// Small ingress budget so tests can trigger chunking without
    /// multi-megabyte bodies.
    fn test_upload_cfg() -> IcSmtpUploadConfig {
        IcSmtpUploadConfig {
            max_ingress_size: 256 * 1024,
            chunk_size: 64 * 1024,
            max_inflight_bytes: 256 * 1024,
            global_concurrency: 4,
            canister_concurrency: 4,
            client_concurrency: 4,
            // Don't limit the clients of a network or a prefix more than the
            // others: their own tests set them
            network_concurrency: 16,
            prefix_concurrency: 16,
            stall_penalty: Duration::from_secs(600),
            chunk_retries: 2,
            call_timeout: Duration::from_secs(10),
            delivery_timeout: Duration::from_secs(30),
            capabilities_cache_ttl: Duration::from_secs(600),
            max_headers: 1000,
        }
    }

    fn create_chunking_agent(
        executor: Arc<ChunkingExecutor>,
        cfg: IcSmtpUploadConfig,
    ) -> IcSmtpDeliveryAgent {
        let resolver = TestDomainResolver(HashMap::from_iter([(
            fqdn!("foo.bar"),
            principal!("qoctq-giaaa-aaaaa-aaaea-cai"),
        )]));

        let http_client = Arc::new(TestHttpClient(
            HashMap::default(),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ));

        IcSmtpDeliveryAgent::new(
            executor,
            Arc::new(resolver),
            http_client,
            "icp0.io",
            Duration::from_secs(10),
            10,
            Metrics::new(&Registry::new()),
            None,
        )
        .with_upload_config(cfg)
    }

    fn big_message(body_len: usize) -> EmailMessage {
        let mut raw =
            b"From: Some One <someone@example.com>\nTo: John Doe <john@doe.com>\nSubject: big\n\n"
                .to_vec();
        raw.extend((0..body_len).map(|i| (i % 251) as u8));

        EmailMessage {
            id: Uuid::nil(),
            mail_from: email!("john@doe.com"),
            rcpt_to: vec![email!("jane.doe@foo.bar")],
            body: raw.into(),
        }
    }

    fn test_meta() -> SessionMeta {
        SessionMeta {
            id: Uuid::nil(),
            message_id: Uuid::nil(),
            remote_ip: IpAddr::from_str("1.1.1.1").unwrap(),
            tls_info: None,
            ehlo_hostname: None,
            counters: SessionCounters::new(),
            last_error: None,
            mail_from: None,
            rcpt_to: vec![],
            destination: None,
        }
    }

    /// The two delivery paths must produce an identical `Message`. This is the
    /// invariant nothing in the type system enforces, and the chunked path is
    /// the one that will be less exercised in production.
    #[tokio::test]
    async fn test_chunked_delivery_matches_single_shot_byte_for_byte() {
        let body_len = 300_000;

        // Chunked
        let chunked_exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(chunked_exec.clone(), test_upload_cfg());
        agent
            .deliver_mail(test_meta(), Arc::new(big_message(body_len)))
            .await
            .unwrap();

        // Single-shot: same message, but a budget big enough to send it whole
        let single_exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(
            single_exec.clone(),
            IcSmtpUploadConfig {
                max_ingress_size: 8 * 1024 * 1024,
                ..test_upload_cfg()
            },
        );
        agent
            .deliver_mail(test_meta(), Arc::new(big_message(body_len)))
            .await
            .unwrap();

        let delivered = chunked_exec.delivered.lock().unwrap().clone();
        assert_eq!(delivered.len(), 1, "chunked path must deliver exactly once");
        let (_, chunked_msg, chunked_env) = delivered[0].clone();

        let single_req = {
            let single = single_exec.single_shot.lock().unwrap();
            assert_eq!(single.len(), 1, "small message must take the single call");
            single[0].1.clone()
        };

        assert_eq!(chunked_msg, single_req.message.unwrap());
        assert_eq!(chunked_env, single_req.envelope.unwrap());
        assert_eq!(chunked_msg.body.len(), body_len);

        // ...and the chunked path really did chunk
        assert!(chunked_exec.chunk_calls.load(Ordering::SeqCst) > 1);
        assert!(chunked_exec.single_shot.lock().unwrap().is_empty());
    }

    /// No call the gateway builds may exceed the configured ingress limit.
    #[tokio::test]
    async fn test_no_call_exceeds_the_ingress_budget() {
        let cfg = test_upload_cfg();
        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(exec.clone(), cfg.clone());

        agent
            .deliver_mail(test_meta(), Arc::new(big_message(1_000_000)))
            .await
            .unwrap();

        let max = exec.max_encoded.load(Ordering::SeqCst);
        assert!(max > 0);
        assert!(
            max <= cfg.max_ingress_size,
            "largest encoded call {max} exceeded the {} byte budget",
            cfg.max_ingress_size
        );
    }

    /// A transient chunk failure is retried, and the retry is a no-op for the
    /// canister because chunks are idempotent.
    #[tokio::test]
    async fn test_transient_chunk_failure_is_retried() {
        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        exec.fail_chunk.lock().unwrap().insert(2, 2);

        let agent = create_chunking_agent(exec.clone(), test_upload_cfg());
        agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap();

        assert_eq!(exec.delivered.lock().unwrap().len(), 1);
        // 5 chunks + the 2 injected failures
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 7);
    }

    /// Exhausting the retries must be temporary, so the sender tries again
    /// later rather than the mail being bounced.
    #[tokio::test]
    async fn test_chunk_failure_beyond_retries_is_temporary() {
        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        exec.fail_chunk.lock().unwrap().insert(1, 99);

        let agent = create_chunking_agent(exec.clone(), test_upload_cfg());
        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();

        assert!(matches!(err, DeliveryError::Temporary(_)), "{err:?}");
        assert!(exec.delivered.lock().unwrap().is_empty());
    }

    /// A canister that advertises chunking but does not implement it must not
    /// bounce the mail, and the stale capabilities must be dropped so the
    /// sender's retry gets a clean answer.
    #[tokio::test]
    async fn test_lying_canister_invalidates_capabilities() {
        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            no_chunk_method: true,
            ..Default::default()
        });

        let agent = create_chunking_agent(exec.clone(), test_upload_cfg());
        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();

        assert!(matches!(err, DeliveryError::Temporary(_)), "{err:?}");

        agent.caps_cache.run_pending_tasks();
        assert_eq!(
            agent.caps_cache.entry_count(),
            0,
            "stale capabilities must be invalidated"
        );
    }

    /// A legacy canister - the default trait bodies - keeps the single-call
    /// path for everything that fits, and an oversize message costs it zero
    /// canister calls rather than a partial delivery.
    #[tokio::test]
    async fn test_legacy_canister_never_sees_a_chunk() {
        let exec = Arc::new(ChunkingExecutor::default()); // no capabilities
        let agent = create_chunking_agent(exec.clone(), test_upload_cfg());

        // Small: single call, exactly as before
        agent
            .deliver_mail(test_meta(), Arc::new(big_message(1000)))
            .await
            .unwrap();
        assert_eq!(exec.single_shot.lock().unwrap().len(), 1);
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 0);

        // Far past the hard ingress limit: refused outright, and the canister is
        // never called at all.
        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(2_000_000)))
            .await
            .unwrap_err();

        assert!(matches!(err, DeliveryError::Permanent(_)), "{err:?}");
        assert!(err.to_string().contains("does not support chunked upload"));
        assert_eq!(exec.single_shot.lock().unwrap().len(), 1, "no extra calls");
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 0);
    }

    /// An executor without `canister_capabilities()` (the trait's default) makes
    /// for legacy canisters, as one that doesn't implement the method: a message
    /// too big for one call is refused for good, not as if the lookup failed
    #[tokio::test]
    async fn test_executor_without_capabilities_has_legacy_canisters() {
        let (agent, _, exec, _) = create_agent();
        let canister_id = principal!("qoctq-giaaa-aaaaa-aaaea-cai");

        for _ in 0..2 {
            let err = agent
                .deliver_mail(test_meta(), Arc::new(big_message(3_000_000)))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, DeliveryError::Permanent(v) if v.contains("does not support chunked upload")),
                "{err:?}"
            );
        }
        assert!(exec.0.lock().unwrap().is_empty());
        assert!(agent.caps_cache.contains_key(&canister_id));
        assert!(!agent.failed_capabilities.contains_key(&canister_id));
    }

    /// A legacy canister keeps the single call for everything that fits the
    /// ingress budget, right up to the boundary. The routing threshold is the
    /// budget itself - no reserve is subtracted - so nothing that delivers
    /// today may start being chunked or refused.
    #[tokio::test]
    async fn test_legacy_canister_gets_the_single_call_up_to_the_limit() {
        let exec = Arc::new(ChunkingExecutor::default()); // legacy
        let cfg = test_upload_cfg();
        let agent = create_chunking_agent(exec.clone(), cfg.clone());

        // Just under the 256 KiB budget once headers and framing are counted
        let body_len = 250 * 1024;
        agent
            .deliver_mail(test_meta(), Arc::new(big_message(body_len)))
            .await
            .unwrap();

        let encoded = exec.max_encoded.load(Ordering::SeqCst);
        assert!(
            encoded <= cfg.max_ingress_size,
            "{encoded} exceeded the {} byte budget",
            cfg.max_ingress_size
        );
        assert_eq!(exec.single_shot.lock().unwrap().len(), 1);
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 0);
    }

    /// A canister that advertises a ceiling below the message size is a
    /// definite refusal, and must cost zero upload calls.
    #[tokio::test]
    async fn test_advertised_ceiling_is_enforced_before_uploading() {
        let exec = Arc::new(ChunkingExecutor::with_caps(SmtpCapabilities {
            max_message_size: Some(100_000),
            ..ChunkingExecutor::chunking_caps()
        }));

        let agent = create_chunking_agent(exec.clone(), test_upload_cfg());
        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();

        assert!(matches!(err, DeliveryError::Permanent(_)), "{err:?}");
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 0);
        assert!(exec.delivered.lock().unwrap().is_empty());
    }

    /// The RCPT TO hook must answer from cache only, and must reflect whether
    /// the destination can actually take a large message.
    #[tokio::test]
    async fn test_recipient_max_message_size_reads_the_caches() {
        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(exec, test_upload_cfg());
        let rcpt = email!("jane.doe@foo.bar");

        // Nothing resolved yet, so nothing is enforced
        assert_eq!(agent.recipient_max_message_size(&rcpt).await, None);

        agent
            .resolve_recipient(&email!("john@doe.com"), &rcpt)
            .await
            .unwrap();

        assert_eq!(
            agent.recipient_max_message_size(&rcpt).await,
            Some(50 * 1024 * 1024)
        );
    }

    /// The limit is the one of the SMTP canister that accepted the recipient, which
    /// its message goes to or none: not the one of another SMTP canister that the
    /// cache names by then
    #[tokio::test]
    async fn test_recipient_max_message_size_of_the_accepting_smtp_canister() {
        let canisters = Arc::new(Canisters::default());
        let agent = canisters_agent(&canisters);
        let (accepting, other) = (canister(2), canister(3));
        canisters.delegate(canister(1), Some(accepting));
        let rcpt = email!(&format!("a@{}.icp0.io", canister(1)));

        let res = agent
            .resolve_recipient(&email!("jane@doe.com"), &rcpt)
            .await;
        let Ok(RecipientPolicy::AcceptFor(destination)) = res else {
            panic!("{res:?}");
        };
        assert_eq!(destination, accepting.to_text());
        let limit = agent.upload_cfg.max_ingress_size;
        assert_eq!(
            agent
                .recipient_max_message_size_for(&rcpt, Some(&destination))
                .await,
            Some(limit)
        );

        // The canister moved to another SMTP canister, which takes less
        agent.smtp_canister_id_cache.insert(canister(1), other);
        agent.caps_cache.insert(
            other,
            Arc::new(SmtpCapabilities {
                max_message_size: Some(100),
                ..Default::default()
            }),
        );
        assert_eq!(
            agent
                .recipient_max_message_size_for(&rcpt, Some(&destination))
                .await,
            Some(limit)
        );
        assert_eq!(agent.recipient_max_message_size(&rcpt).await, Some(100));

        // Unknown capabilities of the accepting one: nothing is enforced
        agent.caps_cache.invalidate(&accepting);
        assert_eq!(
            agent
                .recipient_max_message_size_for(&rcpt, Some(&destination))
                .await,
            None
        );
    }

    /// A rate-limited replica must not be sent an abort on top: the canister
    /// expires the upload on its own. Any other failure releases it explicitly.
    #[tokio::test]
    async fn test_rate_limited_upload_is_left_for_a_retry() {
        // No retries, so the test does not sit through the backoff
        let cfg = IcSmtpUploadConfig {
            chunk_retries: 0,
            ..test_upload_cfg()
        };

        // Rate limited: the partial upload survives
        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            rate_limit_from: Some(2),
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg.clone());

        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(matches!(err, DeliveryError::Temporary(_)), "{err:?}");

        // Chunks before the rate limit did land, so there is something to keep
        assert!(exec.chunk_calls.load(Ordering::SeqCst) >= 3);

        // Give any spawned abort a chance to run before asserting it did not
        tokio::time::sleep(Duration::from_millis(100)).await;
        let kept_chunks = {
            let uploads = exec.uploads.lock().unwrap();
            uploads
                .values()
                .next()
                .expect("a rate-limited upload must be left in place to resume")
                .chunks
                .len()
        };
        assert!(
            kept_chunks > 0,
            "the chunks that did land must be preserved"
        );

        // A non-transient failure releases the space instead
        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        exec.fail_chunk.lock().unwrap().insert(1, 99);
        let agent = create_chunking_agent(exec.clone(), cfg);

        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(matches!(err, DeliveryError::Temporary(_)), "{err:?}");

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            exec.uploads.lock().unwrap().is_empty(),
            "an abandoned upload must be released"
        );
    }

    /// Two recipients that resolve to different `DestCanister`s but the same
    /// SMTP canister must be delivered as ONE upload carrying both.
    ///
    /// Before they were merged this produced two concurrent uploads under the
    /// same `(caller, message_id)` with different envelopes - which a canister
    /// checking cross-chunk consistency rejects, and whose abort then removed
    /// the other upload as well.
    #[tokio::test]
    async fn test_recipients_sharing_an_smtp_canister_are_merged() {
        let shared = principal!("6hsbt-vqaaa-aaaaf-aaafq-cai");
        let via_custom_domain = principal!("qoctq-giaaa-aaaaa-aaaea-cai");
        let addressed_directly = principal!("gjxif-ryaaa-aaaad-ae4ka-cai");

        // `foo.bar` is a custom domain for one canister, the other is addressed
        // as `<principal>.icp0.io`. Both delegate their SMTP to `shared`.
        let resolver =
            TestDomainResolver(HashMap::from_iter([(fqdn!("foo.bar"), via_custom_domain)]));

        let http_client = Arc::new(TestHttpClient(
            HashMap::from_iter([(via_custom_domain, shared), (addressed_directly, shared)]),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ));

        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = IcSmtpDeliveryAgent::new(
            exec.clone(),
            Arc::new(resolver),
            http_client,
            "icp0.io",
            Duration::from_secs(10),
            10,
            Metrics::new(&Registry::new()),
            None,
        )
        .with_upload_config(test_upload_cfg());

        let rcpt_a = email!("a@foo.bar");
        let rcpt_b = email!("b@gjxif-ryaaa-aaaad-ae4ka-cai.icp0.io");

        // Guard the premise: these must be two DISTINCT `DestCanister`s that
        // nonetheless share an SMTP canister, otherwise the test would pass
        // trivially without exercising the merge at all.
        let dest_a = agent.resolve_canister_id(&rcpt_a).await.unwrap();
        let dest_b = agent.resolve_canister_id(&rcpt_b).await.unwrap();
        assert_ne!(dest_a, dest_b, "the two destinations must differ");
        assert_eq!(dest_a.smtp, shared);
        assert_eq!(dest_b.smtp, shared);

        let message = EmailMessage {
            rcpt_to: vec![rcpt_a, rcpt_b],
            ..big_message(300_000)
        };

        agent
            .deliver_mail(test_meta(), Arc::new(message))
            .await
            .unwrap();

        let delivered = exec.delivered.lock().unwrap().clone();
        assert_eq!(
            delivered.len(),
            1,
            "one SMTP canister must receive exactly one message"
        );

        let (canister, _, envelope) = delivered[0].clone();
        assert_eq!(canister, shared);

        // ...carrying both recipients
        let mut users = envelope
            .to
            .iter()
            .map(|a| a.user.clone())
            .collect::<Vec<_>>();
        users.sort();
        assert_eq!(users, vec!["a".to_string(), "b".to_string()]);

        // ...and the body was uploaded once, not once per `DestCanister`
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 5);
    }

    fn tiny_envelope() -> Envelope {
        Envelope {
            from: email!("john@doe.com").into(),
            to: vec![email!("jane@foo.bar").into()],
        }
    }

    /// The commit's digest is now the ONLY check with truth value about the
    /// body, so prove it actually fires. Every other test drives it with a
    /// correct gateway, where it never can.
    #[tokio::test]
    async fn test_commit_verifies_the_derived_digest() {
        let exec = ChunkingExecutor::with_caps(ChunkingExecutor::chunking_caps());
        let canister = principal!("aaaaa-aa");
        let env = tiny_envelope();
        let hdrs = vec![Header {
            name: "Subject".into(),
            value: " hi\n".into(),
        }];
        let body = bytes::Bytes::from(vec![7u8; 4096]);

        let plan = plan_chunks(&hdrs, &[&env], "mid", &body, 256 * 1024, 1024).unwrap();
        assert!(plan.total_chunks > 1);

        for i in 0..plan.total_chunks {
            let chunk = build_chunk(&plan, i, &body, &hdrs, &env, "mid");
            assert!(matches!(
                exec.canister_upload_chunk(canister, &chunk).await.unwrap(),
                SmtpUploadChunkResponse::Ok(_)
            ));
        }

        // Every chunk was stored and verified, but the commit asserts a digest
        // that does not match what the canister derived.
        let mut commit = build_commit(&plan, "mid");
        commit.body_sha256 = vec![0u8; SHA256_LEN];

        let resp = exec.canister_upload_commit(canister, commit).await.unwrap();
        assert!(
            matches!(&resp, SmtpResponse::Err(e) if e.code == 550),
            "{resp:?}"
        );
        assert!(exec.delivered.lock().unwrap().is_empty());
    }

    /// An out-of-range index must be rejected, not used in the offset
    /// arithmetic - which would underflow `u64` and trap a real canister.
    #[tokio::test]
    async fn test_malformed_chunk_index_does_not_underflow() {
        let exec = ChunkingExecutor::with_caps(ChunkingExecutor::chunking_caps());

        let chunk = SmtpUploadChunk {
            version: crate::smtp::ic::candid::SMTP_UPLOAD_PROTOCOL_VERSION,
            message_id: "mid".into(),
            envelope: tiny_envelope(),
            // index * chunk_size is far past body_size
            index: u32::MAX,
            total_chunks: 4,
            chunk_size: 1024,
            body_size: 100,
            payload_sha256: Sha256::digest([]).to_vec(),
            payload: vec![],
            headers: None,
            gateway_flags: None,
        };

        let resp = exec
            .canister_upload_chunk(principal!("aaaaa-aa"), &chunk)
            .await
            .unwrap();

        assert!(
            matches!(&resp, SmtpUploadChunkResponse::Err(e) if e.code == 550),
            "{resp:?}"
        );
        assert!(exec.uploads.lock().unwrap().is_empty());
    }

    /// A chunk that disagrees with the upload it is joining is retryable, not a
    /// bounce: `map_canister_error` turns 5xx into a permanent failure.
    #[tokio::test]
    async fn test_inconsistent_chunk_is_temporary() {
        let exec = ChunkingExecutor::with_caps(ChunkingExecutor::chunking_caps());
        let canister = principal!("aaaaa-aa");
        let hdrs = vec![Header {
            name: "Subject".into(),
            value: " hi\n".into(),
        }];
        let body = bytes::Bytes::from(vec![7u8; 4096]);
        let plan = plan_chunks(&hdrs, &[&tiny_envelope()], "mid", &body, 256 * 1024, 1024).unwrap();

        let first = build_chunk(&plan, 0, &body, &hdrs, &tiny_envelope(), "mid");
        exec.canister_upload_chunk(canister, &first).await.unwrap();

        // Same message_id, different envelope: a collision between two messages
        let other_env = Envelope {
            from: email!("john@doe.com").into(),
            to: vec![email!("someone.else@foo.bar").into()],
        };
        let clashing = build_chunk(&plan, 1, &body, &hdrs, &other_env, "mid");

        let resp = exec
            .canister_upload_chunk(canister, &clashing)
            .await
            .unwrap();

        let SmtpUploadChunkResponse::Err(e) = resp else {
            panic!("expected the clashing chunk to be rejected");
        };
        assert_eq!(e.code, 450, "a collision must be retryable, not a bounce");
        assert!(matches!(
            map_canister_error(&e),
            DeliveryError::Temporary(_)
        ));
    }

    /// The canister behind `foo.bar` in `create_chunking_agent()`
    const STALLING: &str = "qoctq-giaaa-aaaaa-aaaea-cai";

    /// A message for some other canister than `STALLING`
    fn message_for_other_canister() -> EmailMessage {
        EmailMessage {
            rcpt_to: vec![email!("b@gjxif-ryaaa-aaaad-ae4ka-cai.icp0.io")],
            ..big_message(300_000)
        }
    }

    /// A destination canister that never answers its chunk uploads can only take
    /// its own share of the upload permits, however many deliveries are stuck on it:
    /// chunked deliveries to other canisters still go through.
    #[tokio::test]
    async fn test_stalling_canister_cannot_take_all_upload_permits() {
        let cfg = IcSmtpUploadConfig {
            global_concurrency: 4,
            canister_concurrency: 2,
            // All the deliveries are from one client, whose own share isn't what this
            // is about: see `test_client_cannot_take_all_upload_permits`
            client_concurrency: 16,
            // Long enough not to free the permits during the test
            call_timeout: Duration::from_secs(60),
            delivery_timeout: Duration::from_secs(120),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall: Some(principal!(STALLING)),
            ..Default::default()
        });
        let agent = Arc::new(create_chunking_agent(exec.clone(), cfg));

        // Several sessions are stuck delivering to the stalling canister
        let stuck = (0..3)
            .map(|_| {
                let agent = agent.clone();
                tokio::spawn(async move {
                    agent
                        .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
                        .await
                })
            })
            .collect::<Vec<_>>();

        // Let them take whatever they can
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(exec.in_flight(principal!(STALLING)), (2, 2));

        // Another canister still gets its upload done
        tokio::time::timeout(
            Duration::from_secs(10),
            agent.deliver_mail(test_meta(), Arc::new(message_for_other_canister())),
        )
        .await
        .expect("the delivery must not wait for the stalling canister")
        .unwrap();

        assert_eq!(exec.delivered.lock().unwrap().len(), 1);
        // The stalling canister never got more than its share
        assert_eq!(exec.in_flight(principal!(STALLING)).1, 2);

        for v in stuck {
            v.abort();
        }
    }

    /// The single-shot requests (copies of the message) in flight are bounded by
    /// the budget, however many destinations a message has & however many
    /// deliveries are stuck on stalling canisters, each of which gets only its
    /// own share of it
    #[tokio::test]
    async fn test_single_shot_requests_are_bounded_by_the_budget() {
        let cfg = IcSmtpUploadConfig {
            // Room for two requests of the largest size, one per canister
            max_ingress_size: 2 * 1024 * 1024,
            global_concurrency: 2,
            canister_concurrency: 1,
            call_timeout: Duration::from_secs(60),
            delivery_timeout: Duration::from_secs(120),
            ..test_upload_cfg()
        };

        let stalling = (1..=4u8)
            .map(|i| Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, i, 1, 1]))
            .collect::<Vec<_>>();
        let exec = Arc::new(ChunkingExecutor {
            stall_single_shot: stalling.clone(),
            ..Default::default()
        });
        let agent = Arc::new(create_chunking_agent(exec.clone(), cfg));

        // Single-shot, but bigger than half the largest size
        let message = |rcpts: &[Principal]| EmailMessage {
            rcpt_to: rcpts
                .iter()
                .map(|p| email!(&format!("a@{p}.icp0.io")))
                .collect(),
            ..big_message(1_900_000)
        };

        // One message to all the stalling canisters, a few more to one of them
        let stuck = [&stalling[..], &stalling[..1], &stalling[..1]]
            .into_iter()
            .map(|rcpts| {
                let (agent, message) = (agent.clone(), message(rcpts));
                tokio::spawn(
                    async move { agent.deliver_mail(test_meta(), Arc::new(message)).await },
                )
            })
            .collect::<Vec<_>>();

        tokio::time::sleep(Duration::from_millis(200)).await;
        let in_flight = stalling
            .iter()
            .map(|&p| exec.in_flight(p).1)
            .collect::<Vec<_>>();
        assert!(in_flight.iter().all(|&n| n <= 1), "{in_flight:?}");
        assert_eq!(in_flight.iter().sum::<usize>(), 2, "{in_flight:?}");

        // The budget is given back once the deliveries are over
        for v in stuck {
            v.abort();
            let _ = v.await;
        }
        tokio::time::timeout(
            Duration::from_secs(10),
            agent.deliver_mail(
                test_meta(),
                Arc::new(message(&[principal!("gjxif-ryaaa-aaaad-ae4ka-cai")])),
            ),
        )
        .await
        .expect("the budget must be free")
        .unwrap();
        assert_eq!(exec.single_shot.lock().unwrap().len(), 1);
    }

    /// A stalled single-shot call gives up after the call timeout, so that it
    /// doesn't hold the budget for the whole delivery
    #[tokio::test]
    async fn test_stalled_single_shot_call_times_out() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_millis(100),
            delivery_timeout: Duration::from_secs(120),
            ..test_upload_cfg()
        };
        let exec = Arc::new(ChunkingExecutor {
            stall_single_shot: vec![principal!(STALLING)],
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg);

        let res = tokio::time::timeout(
            Duration::from_secs(10),
            agent.deliver_mail(test_meta(), Arc::new(big_message(1000))),
        )
        .await
        .expect("the call must time out");
        assert!(
            matches!(&res, Err(DeliveryError::Temporary(e)) if e.contains("timed out")),
            "{res:?}"
        );
        assert_eq!(exec.in_flight(principal!(STALLING)), (0, 1));
    }

    /// The header fields are limited as the delivery's parser sees them, which
    /// may be more than the session counted
    #[tokio::test]
    async fn test_too_many_header_fields_are_refused() {
        let exec = Arc::new(ChunkingExecutor::default());
        let cfg = IcSmtpUploadConfig {
            max_headers: 10,
            ..test_upload_cfg()
        };
        let agent = create_chunking_agent(exec.clone(), cfg);

        // A colon-less line ends the session's count, the parser skips it.
        // Fields with values that aren't UTF-8 count too, though they're dropped.
        let message = |n, field: &[u8]| {
            let mut body = b"From: a@b.c\r\nX\r\n".to_vec();
            body.extend(field.repeat(n));
            body.extend_from_slice(b"\r\nbody");
            EmailMessage {
                body: body.into(),
                ..big_message(0)
            }
        };

        for field in [&b"a:\r\n"[..], b"a:\xff\r\n"] {
            agent
                .deliver_mail(test_meta(), Arc::new(message(9, field)))
                .await
                .unwrap();

            let res = agent
                .deliver_mail(test_meta(), Arc::new(message(10, field)))
                .await;
            assert!(
                matches!(&res, Err(DeliveryError::Permanent(e)) if e.contains("too many header fields (11, max 10)")),
                "{res:?}"
            );
        }
        assert_eq!(exec.single_shot.lock().unwrap().len(), 2);
    }

    /// A chunk waiting for an upload permit isn't built yet, so the waiting
    /// deliveries don't hold copies of the body
    #[tokio::test]
    async fn test_chunk_is_built_only_with_the_permits() {
        let cfg = IcSmtpUploadConfig {
            global_concurrency: 1,
            canister_concurrency: 1,
            call_timeout: Duration::from_secs(60),
            delivery_timeout: Duration::from_secs(120),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall: Some(principal!(STALLING)),
            ..Default::default()
        });
        let agent = Arc::new(create_chunking_agent(exec.clone(), cfg));

        // The only permit is held by a stalled upload
        let stuck = {
            let agent = agent.clone();
            tokio::spawn(async move {
                agent
                    .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.in_flight(principal!(STALLING)), (1, 1));

        let builds = AtomicUsize::new(0);
        let build = || {
            builds.fetch_add(1, Ordering::SeqCst);
            // Unsupported version - the canister refuses it right away
            SmtpUploadChunk {
                version: 0,
                message_id: "mid".into(),
                envelope: tiny_envelope(),
                index: 0,
                total_chunks: 1,
                chunk_size: 1,
                body_size: 1,
                payload_sha256: Sha256::digest([0]).to_vec(),
                payload: vec![0],
                headers: None,
                gateway_flags: None,
            }
        };
        let other = principal!("gjxif-ryaaa-aaaad-ae4ka-cai");
        let delivery = agent.stalled_canisters.delivery(other, CLIENT);
        let abort = AbortOnDrop::new(&agent, delivery, "mid");

        // Waits for the permit without building the chunk
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                agent.upload_one_chunk(delivery, 0, build, &abort)
            )
            .await
            .is_err()
        );
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        // Nothing was sent, so there's nothing to abort
        assert!(!abort.armed.load(Ordering::SeqCst));

        // Built once the permit is free
        stuck.abort();
        let _ = stuck.await;
        let res = agent.upload_one_chunk(delivery, 0, build, &abort).await;
        assert!(res.is_err());
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(abort.armed.load(Ordering::SeqCst));
        abort.disarm();
    }

    /// A delivery that ends while still waiting for its first upload permit has
    /// sent nothing, so there's nothing to abort
    #[tokio::test]
    async fn test_no_abort_before_anything_is_sent() {
        let cfg = IcSmtpUploadConfig {
            delivery_timeout: Duration::from_millis(200),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(exec.clone(), cfg.clone());

        // All the upload permits are taken
        let permits = hold_slots(&agent.uploads, cfg.global_concurrency).await;

        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.starts_with("delivery timed out")),
            "{err:?}"
        );

        drop(permits);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 0);
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 0);
    }

    /// An abort is an upload call like any other: it waits for the canister's
    /// and the shared upload permits
    #[tokio::test]
    async fn test_abort_takes_the_upload_permits() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_secs(10),
            // The canister's own slots are some of the shared ones: leave others
            global_concurrency: 8,
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(exec.clone(), cfg.clone());
        let canister_id = principal!(STALLING);
        let other = principal!("gjxif-ryaaa-aaaad-ae4ka-cai");

        // The canister's own permits are taken
        let mut held = vec![];
        for _ in 0..cfg.canister_concurrency {
            held.push(
                agent
                    .uploads
                    .slots
                    .acquire(OTHER_NETWORK, canister_id)
                    .await
                    .unwrap(),
            );
        }

        spawn_abort(&agent, canister_id, CLIENT);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 0);

        // Another canister's abort isn't held up
        spawn_abort(&agent, other, CLIENT);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 1);

        // Once they're free it goes ahead
        drop(held);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 2);

        // Same with the shared ones
        let permits = hold_slots(&agent.uploads, cfg.global_concurrency).await;

        spawn_abort(&agent, canister_id, CLIENT);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 2);

        drop(permits);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 3);
    }

    /// The wait for the permits counts against the abort's call timeout
    #[tokio::test]
    async fn test_abort_gives_up_waiting_for_permits() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_millis(100),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(exec.clone(), cfg.clone());

        let permits = hold_slots(&agent.uploads, cfg.global_concurrency).await;

        spawn_abort(&agent, principal!(STALLING), CLIENT);
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(permits);

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 0);
    }

    /// A chunk upload that gets no answer is cut short by the per-call timeout,
    /// well before the delivery timeout, and the partial upload is released.
    #[tokio::test]
    async fn test_stalled_chunk_call_times_out() {
        let cfg = IcSmtpUploadConfig {
            chunk_retries: 1,
            call_timeout: Duration::from_millis(100),
            delivery_timeout: Duration::from_secs(60),
            // Otherwise the abort isn't made, see
            // `test_stalling_canister_is_refused_for_a_while`
            stall_penalty: Duration::ZERO,
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall: Some(principal!(STALLING)),
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg);

        let start = Instant::now();
        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.ends_with("upload failed: canister call timed out")),
            "{err:?}"
        );

        // Nothing is left in flight & the upload is aborted
        assert_eq!(exec.in_flight(principal!(STALLING)).0, 0);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 1);
    }

    /// A commit that the canister applied but whose reply doesn't come within the
    /// call timeout is resolved through the status query: the mail counts as
    /// delivered, so it isn't sent again, and the upload isn't aborted
    #[tokio::test]
    async fn test_commit_timeout_is_resolved_by_status() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_millis(100),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall_commit_reply: true,
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg);

        agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.delivered.lock().unwrap().len(), 1);
        assert_eq!(exec.commit_calls.load(Ordering::SeqCst), 1);
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 0);
    }

    /// If the status query doesn't get an answer either, the outcome is unknown:
    /// a temporary error within the call timeouts, and still no abort
    #[tokio::test]
    async fn test_commit_and_status_timeout_is_temporary() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_millis(100),
            delivery_timeout: Duration::from_secs(60),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall_commit_reply: true,
            stall_status: true,
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg);

        let start = Instant::now();
        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v == "commit outcome could not be determined"),
            "{err:?}"
        );

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.commit_calls.load(Ordering::SeqCst), 1);
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 0);
    }

    /// An upload that the delivery timeout cuts short is released on the canister,
    /// the same way as one that failed
    #[tokio::test]
    async fn test_delivery_timeout_aborts_the_upload() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_secs(60),
            delivery_timeout: Duration::from_millis(200),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall: Some(principal!(STALLING)),
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg);

        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.starts_with("delivery timed out")),
            "{err:?}"
        );

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 1);
        assert_eq!(exec.in_flight(principal!(STALLING)).0, 0);
    }

    /// A successful upload is not aborted
    #[tokio::test]
    async fn test_successful_upload_is_not_aborted() {
        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(exec.clone(), test_upload_cfg());

        agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.delivered.lock().unwrap().len(), 1);
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 0);
    }

    type CanisterPermits = KeyedPermits<Principal>;

    /// The per-canister semaphores live only while they are in use
    #[tokio::test]
    async fn test_canister_permits() {
        let permits = CanisterPermits::new(2);
        let a = principal!("qoctq-giaaa-aaaaa-aaaea-cai");
        let b = principal!("gjxif-ryaaa-aaaad-ae4ka-cai");

        let a1 = permits.acquire(a).await.unwrap();
        let a2 = permits.acquire(a).await.unwrap();
        let b1 = permits.acquire(b).await.unwrap();

        // `a` is at its limit, `b` is not
        assert!(
            tokio::time::timeout(Duration::from_millis(50), permits.acquire(a))
                .await
                .is_err()
        );
        let b2 = permits.acquire(b).await.unwrap();

        // A released permit is handed out again
        drop(a1);
        let a3 = permits.acquire(a).await.unwrap();

        // Unused semaphores go away
        drop((a2, a3, b1, b2));
        assert!(permits.semaphore(a).available_permits() == 2);
        for i in 0..100u64 {
            drop(
                permits
                    .acquire(Principal::from_slice(&i.to_be_bytes()))
                    .await,
            );
        }
        assert!(permits.semaphores.lock().unwrap().len() < 10);
    }

    /// What a canister can make the gateway say
    const EVIL: &str = "boom\r\n250 2.0.0 hacked\r\n";

    /// A canister that answers every call with an error carrying `EVIL`
    #[derive(Debug)]
    enum HostileExecutor {
        /// SMTP error with the given code
        Error(u64),
        /// Rejects the call
        Reject,
    }

    #[async_trait]
    impl ExecutesIcSmtpRequest for HostileExecutor {
        async fn canister_request(
            &self,
            _canister_id: Principal,
            _request: SmtpRequest,
            _validate: bool,
        ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
            match self {
                Self::Error(code) => Ok(SmtpResponse::Err(SmtpRequestError {
                    code: *code,
                    message: format!("{EVIL}{}", "x".repeat(10_000)),
                })),
                Self::Reject => Err(IcSmtpDeliveryAgentError::Agent(
                    AgentError::UncertifiedReject {
                        reject: RejectResponse {
                            reject_code: RejectCode::CanisterReject,
                            reject_message: EVIL.into(),
                            error_code: Some("IC0406".into()),
                        },
                        operation: None,
                    },
                )),
            }
        }
    }

    fn hostile_agent(executor: HostileExecutor) -> IcSmtpDeliveryAgent {
        IcSmtpDeliveryAgent::new(
            Arc::new(executor),
            Arc::new(TestDomainResolver(HashMap::default())),
            Arc::new(TestHttpClient(
                HashMap::default(),
                AtomicUsize::new(0),
                AtomicUsize::new(0),
            )),
            "icp0.io",
            Duration::from_secs(10),
            10,
            Metrics::new(&Registry::new()),
            None,
        )
    }

    /// Checks that the canister's text was made safe: one line, bounded length
    fn assert_sanitized(text: &str) {
        assert!(text.starts_with("boom  250 2.0.0 hacked  xxx"), "{text:?}");
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.len() <= CANISTER_TEXT_MAX_LEN, "{text:?}");
    }

    /// The text of the canister's errors can't carry line breaks or be of any length,
    /// and the agent's own errors aren't shown at all
    #[tokio::test]
    async fn test_canister_error_text_is_sanitized() {
        let from = email!("jane@doe.com");
        let rcpt = email!("foo@qoctq-giaaa-aaaaa-aaaea-cai.icp0.io");
        let message = Arc::new(EmailMessage {
            rcpt_to: vec![rcpt.clone()],
            ..big_message(100)
        });

        // RCPT TO
        let agent = hostile_agent(HostileExecutor::Error(451));
        match agent.resolve_recipient(&from, &rcpt).await.unwrap_err() {
            RecipientResolveError::Temporary(v) => assert_sanitized(&v),
            e => panic!("{e:?}"),
        }
        let agent = hostile_agent(HostileExecutor::Error(554));
        match agent.resolve_recipient(&from, &rcpt).await.unwrap_err() {
            RecipientResolveError::Permanent(v) => assert_sanitized(&v),
            e => panic!("{e:?}"),
        }
        let agent = hostile_agent(HostileExecutor::Reject);
        match agent.resolve_recipient(&from, &rcpt).await.unwrap_err() {
            RecipientResolveError::Temporary(v) => {
                assert_eq!(v, "canister rejected the call");
            }
            e => panic!("{e:?}"),
        }

        // Single-call delivery
        let agent = hostile_agent(HostileExecutor::Error(451));
        match agent
            .deliver_mail(test_meta(), message.clone())
            .await
            .unwrap_err()
        {
            DeliveryError::Temporary(v) => assert_sanitized(&v),
            e => panic!("{e:?}"),
        }
        let agent = hostile_agent(HostileExecutor::Error(554));
        match agent
            .deliver_mail(test_meta(), message.clone())
            .await
            .unwrap_err()
        {
            DeliveryError::Permanent(v) => assert_sanitized(&v),
            e => panic!("{e:?}"),
        }
        let agent = hostile_agent(HostileExecutor::Reject);
        match agent.deliver_mail(test_meta(), message).await.unwrap_err() {
            DeliveryError::Temporary(v) => assert_eq!(
                v,
                "canister qoctq-giaaa-aaaaa-aaaea-cai: canister rejected the call"
            ),
            e => panic!("{e:?}"),
        }

        // Chunk, commit & status verdicts all go through this one
        for (code, permanent) in [(450, false), (550, true)] {
            let e = SmtpRequestError {
                code,
                message: format!("{EVIL}{}", "x".repeat(10_000)),
            };

            match map_canister_error(&e) {
                DeliveryError::Permanent(v) if permanent => assert_sanitized(&v),
                DeliveryError::Temporary(v) if !permanent => assert_sanitized(&v),
                e => panic!("{e:?}"),
            }
        }
    }

    /// The SMTP client of `test_meta()`
    const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));

    /// A network that no test delivers from
    const OTHER_NETWORK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 0));

    /// Spawns the abort of the upload of a new delivery of the client to the canister
    fn spawn_abort(agent: &IcSmtpDeliveryAgent, canister_id: Principal, client: IpAddr) {
        agent.spawn_abort(agent.stalled_canisters.delivery(canister_id, client), "mid");
    }

    /// Takes `n` of the shared slots, for calls of `OTHER_NETWORK` to as many canisters
    async fn hold_slots(limits: &CallLimits, n: usize) -> Vec<CallSlot> {
        let mut held = vec![];
        for i in 0..n {
            let canister_id = Principal::from_slice(&[9, 9, 0, 0, 0, 0, 0, i as u8, 1, 1]);
            held.push(
                limits
                    .slots
                    .acquire(OTHER_NETWORK, canister_id)
                    .await
                    .unwrap(),
            );
        }
        held
    }

    fn meta_from(remote_ip: &str) -> SessionMeta {
        SessionMeta {
            remote_ip: IpAddr::from_str(remote_ip).unwrap(),
            ..test_meta()
        }
    }

    /// Distinct canisters, other than the ones above
    fn canister(i: u8) -> Principal {
        Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, i, 1, 1])
    }

    fn message_for(canister_id: Principal) -> EmailMessage {
        EmailMessage {
            rcpt_to: vec![email!(&format!("a@{canister_id}.icp0.io"))],
            ..big_message(300_000)
        }
    }

    /// A client can only take its own share of the upload permits, however many
    /// canisters that stall it delivers to and from however many sessions: other
    /// clients' chunked deliveries still go through.
    #[tokio::test]
    async fn test_client_cannot_take_all_upload_permits() {
        let cfg = IcSmtpUploadConfig {
            global_concurrency: 6,
            canister_concurrency: 2,
            client_concurrency: 2,
            // Long enough not to free the permits during the test
            call_timeout: Duration::from_secs(60),
            delivery_timeout: Duration::from_secs(120),
            ..test_upload_cfg()
        };

        let stalling = (1..=6).map(canister).collect::<Vec<_>>();
        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall_more: stalling.clone(),
            ..Default::default()
        });
        let agent = Arc::new(create_chunking_agent(exec.clone(), cfg.clone()));

        // One client delivers to 4 of them (more than global / canister concurrency),
        // each from another session. Another one uses two addresses of its IPv6 /64
        // for the other two.
        let stuck = stalling
            .iter()
            .enumerate()
            .map(|(i, &canister_id)| {
                let meta = meta_from(match i {
                    0..4 => "10.0.0.1",
                    4 => "2001:db8::1",
                    _ => "2001:db8::2",
                });
                let agent = agent.clone();

                tokio::spawn(async move {
                    agent
                        .deliver_mail(meta, Arc::new(message_for(canister_id)))
                        .await
                })
            })
            .collect::<Vec<_>>();

        // Let them take whatever they can
        tokio::time::sleep(Duration::from_millis(200)).await;
        let in_flight = |canisters: &[Principal]| {
            canisters
                .iter()
                .map(|&x| exec.in_flight(x).0)
                .sum::<usize>()
        };
        assert_eq!(in_flight(&stalling[..4]), cfg.client_concurrency);
        assert_eq!(in_flight(&stalling[4..]), cfg.client_concurrency);

        // Another client still gets its upload done
        tokio::time::timeout(
            Duration::from_secs(10),
            agent.deliver_mail(test_meta(), Arc::new(message_for_other_canister())),
        )
        .await
        .expect("the delivery must not wait for the other clients")
        .unwrap();
        assert_eq!(exec.delivered.lock().unwrap().len(), 1);

        // Their uploads didn't get any further meanwhile
        assert_eq!(in_flight(&stalling[..4]), cfg.client_concurrency);
        assert_eq!(in_flight(&stalling[4..]), cfg.client_concurrency);

        for v in stuck {
            v.abort();
        }
    }

    /// A canister that let an upload call run into the call timeout gets no more
    /// calls for a while: no retries, no aborts, and the deliveries to it are
    /// refused right away. Other canisters aren't affected, and it's given calls
    /// again afterwards.
    #[tokio::test]
    async fn test_stalling_canister_is_refused_for_a_while() {
        let cfg = IcSmtpUploadConfig {
            chunk_retries: 2,
            call_timeout: Duration::from_millis(100),
            delivery_timeout: Duration::from_secs(60),
            stall_penalty: Duration::from_millis(1500),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall: Some(principal!(STALLING)),
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg.clone());

        let start = Instant::now();
        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(matches!(&err, DeliveryError::Temporary(_)), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(5));
        // The first calls are all it got: none of them was retried
        let calls = exec.chunk_calls.load(Ordering::SeqCst);
        assert_eq!(calls, cfg.concurrency(cfg.chunk_size));

        // The next delivery is refused right away
        let start = Instant::now();
        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.contains("did not answer delivery calls in time")),
            "{err:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), calls);

        // No aborts were sent either, nothing holds the permits
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 0);
        assert_eq!(exec.in_flight(principal!(STALLING)).0, 0);
        assert_eq!(agent.uploads.slots.available(), cfg.global_concurrency);

        // Other canisters still get their uploads
        agent
            .deliver_mail(test_meta(), Arc::new(message_for_other_canister()))
            .await
            .unwrap();
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), calls + 5);

        // Once the penalty is over, it's given calls again
        tokio::time::sleep(Duration::from_millis(1500)).await;
        agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 2 * calls + 5);
    }

    /// So is a canister that lets an abort run into the call timeout
    #[tokio::test]
    async fn test_canister_that_stalls_an_abort_is_refused_for_a_while() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_millis(100),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall_abort: true,
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg.clone());
        let canister_id = principal!(STALLING);

        spawn_abort(&agent, canister_id, CLIENT);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 1);
        assert_eq!(agent.uploads.slots.available(), cfg.global_concurrency);

        // No more aborts...
        spawn_abort(&agent, canister_id, CLIENT);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 1);

        // ...nor uploads
        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.contains("did not answer delivery calls in time")),
            "{err:?}"
        );
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 0);
    }

    /// Canisters that stall, delivered to again and again from ever new clients,
    /// don't keep the upload permits busy: once their first calls time out they're
    /// refused, and other deliveries get the permits.
    #[tokio::test]
    async fn test_stalling_canisters_dont_keep_the_upload_permits_busy() {
        let cfg = IcSmtpUploadConfig {
            global_concurrency: 4,
            canister_concurrency: 2,
            client_concurrency: 2,
            call_timeout: Duration::from_millis(200),
            delivery_timeout: Duration::from_secs(60),
            ..test_upload_cfg()
        };

        let stalling = (1..=4).map(canister).collect::<Vec<_>>();
        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall_more: stalling.clone(),
            ..Default::default()
        });
        let agent = Arc::new(create_chunking_agent(exec.clone(), cfg.clone()));

        let attack = {
            let (agent, stalling) = (agent.clone(), stalling.clone());

            tokio::spawn(async move {
                for i in 0..=u8::MAX {
                    for (j, &canister_id) in stalling.iter().enumerate() {
                        let agent = agent.clone();
                        let meta = meta_from(&format!("10.0.{i}.{j}"));
                        tokio::spawn(async move {
                            agent
                                .deliver_mail(meta, Arc::new(message_for(canister_id)))
                                .await
                        });
                    }

                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
        };

        // Each of them gets its share of the permits once at most:
        // two rounds of calls fill them all
        tokio::time::sleep(Duration::from_secs(1)).await;
        let calls = exec.chunk_calls.load(Ordering::SeqCst);
        assert!(
            (1..=cfg.canister_concurrency * stalling.len()).contains(&calls),
            "{calls}"
        );
        assert_eq!(agent.uploads.slots.available(), cfg.global_concurrency);

        // Other deliveries are done right away
        tokio::time::timeout(
            Duration::from_secs(2),
            agent.deliver_mail(test_meta(), Arc::new(message_for_other_canister())),
        )
        .await
        .expect("the delivery must not wait for the stalling canisters")
        .unwrap();

        // The stalling canisters get no more calls
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), calls + 5);
        assert!(stalling.iter().all(|&x| exec.in_flight(x).0 == 0));

        attack.abort();
    }

    /// An abort takes the client's own upload permits too
    #[tokio::test]
    async fn test_abort_takes_the_client_permits() {
        let cfg = test_upload_cfg();
        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(exec.clone(), cfg.clone());
        let canister_id = principal!(STALLING);

        let mut held = vec![];
        for _ in 0..cfg.client_concurrency {
            held.push(agent.uploads.client.acquire(CLIENT).await.unwrap());
        }

        spawn_abort(&agent, canister_id, CLIENT);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 0);

        // Another client's abort isn't held up
        spawn_abort(&agent, canister_id, client_key("2.2.2.2".parse().unwrap()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 1);

        drop(held);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 2);
    }

    /// The addresses of one IPv6 /64 are one client, IPv4 ones are each their own
    #[test]
    fn test_client_key() {
        let key = |v: &str| client_key(v.parse().unwrap());

        assert_eq!(key("2001:db8::1"), key("2001:db8::ffff:1"));
        assert_ne!(key("2001:db8::1"), key("2001:db8:0:1::1"));
        assert_ne!(key("10.0.0.1"), key("10.0.0.2"));
        assert_eq!(key("::ffff:10.0.0.1"), key("10.0.0.1"));
    }

    /// The canisters are penalized also when the agent's caches are disabled
    #[tokio::test]
    async fn test_stall_penalty_without_caches() {
        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = IcSmtpDeliveryAgent::new(
            exec,
            Arc::new(TestDomainResolver(HashMap::default())),
            Arc::new(TestHttpClient(
                HashMap::default(),
                AtomicUsize::new(0),
                AtomicUsize::new(0),
            )),
            "icp0.io",
            Duration::from_secs(10),
            0,
            Metrics::new(&Registry::new()),
            None,
        );

        let canister_id = principal!(STALLING);
        let check = |agent: &IcSmtpDeliveryAgent| {
            agent.stalled_canisters.insert(canister_id);
            agent.stalled_canisters.cache.run_pending_tasks();
            assert!(agent.stalled_canisters.contains(canister_id));
        };

        check(&agent);
        check(&agent.with_upload_config(test_upload_cfg()));
    }

    /// A message that needs chunking is refused for a canister that recently stalled
    /// before its capabilities are asked for: that would be one more call to it,
    /// and if it failed the message would get that error. Messages that fit a
    /// single call are refused too, so that it can't keep the single-shot budget
    /// busy instead. Other canisters get theirs as usual.
    #[tokio::test]
    async fn test_stalled_canister_is_refused_before_its_capabilities() {
        let exec = Arc::new(ChunkingExecutor::with_caps(
            ChunkingExecutor::chunking_caps(),
        ));
        let agent = create_chunking_agent(exec.clone(), test_upload_cfg());
        let canister_id = principal!(STALLING);

        agent.stalled_canisters.insert(canister_id);
        exec.caps_fail.store(true, Ordering::SeqCst);

        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.contains("did not answer delivery calls in time")),
            "{err:?}"
        );
        assert_eq!(exec.caps_calls.load(Ordering::SeqCst), 0);
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 0);

        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(1000)))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.contains("did not answer delivery calls in time")),
            "{err:?}"
        );
        assert_eq!(exec.caps_calls.load(Ordering::SeqCst), 0);
        assert_eq!(exec.single_shot_calls.load(Ordering::SeqCst), 0);

        let message = EmailMessage {
            rcpt_to: vec![email!("b@gjxif-ryaaa-aaaad-ae4ka-cai.icp0.io")],
            ..big_message(1000)
        };
        agent
            .deliver_mail(test_meta(), Arc::new(message))
            .await
            .unwrap();
        assert_eq!(exec.single_shot.lock().unwrap().len(), 1);
    }

    /// Also when its penalty starts while the capabilities are being looked up
    #[tokio::test]
    async fn test_canister_stalled_during_capability_lookup_is_refused() {
        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            caps_fail: AtomicBool::new(true),
            caps_hold: Some(principal!(STALLING)),
            ..Default::default()
        });
        let agent = Arc::new(create_chunking_agent(exec.clone(), test_upload_cfg()));
        let canister_id = principal!(STALLING);

        let delivery = {
            let agent = agent.clone();
            tokio::spawn(async move {
                agent
                    .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
                    .await
            })
        };

        // Another upload stalls meanwhile, the capability lookup then fails
        exec.caps_started.notified().await;
        agent.stalled_canisters.insert(canister_id);
        exec.caps_release.notify_one();

        let err = delivery.await.unwrap().unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.contains("did not answer delivery calls in time")),
            "{err:?}"
        );
        assert_eq!(exec.caps_calls.load(Ordering::SeqCst), 1);
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 0);
    }

    /// A message for a canister refused for stalled calls and for a healthy one
    /// is sent to neither: the sender retries it whole, so the healthy one would get
    /// it again each time. It's refused before any capability is looked up, so a
    /// slow lookup for the healthy one doesn't hold it. So are messages that fit a
    /// single call.
    #[tokio::test]
    async fn test_stalled_destination_holds_back_the_others() {
        let healthy = principal!("gjxif-ryaaa-aaaad-ae4ka-cai");
        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            // The healthy one's capability lookup doesn't finish until released
            caps_hold: Some(healthy),
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), test_upload_cfg());
        agent.stalled_canisters.insert(principal!(STALLING));

        let message = |body_len| EmailMessage {
            rcpt_to: vec![
                email!("jane.doe@foo.bar"),
                email!(&format!("b@{healthy}.icp0.io")),
            ],
            ..big_message(body_len)
        };

        let err = agent
            .deliver_mail(test_meta(), Arc::new(message(300_000)))
            .timeout(Duration::from_secs(10))
            .await
            .expect("must not wait for a capability lookup")
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.contains("did not answer delivery calls in time")),
            "{err:?}"
        );
        assert_eq!(exec.caps_calls.load(Ordering::SeqCst), 0);
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), 0);
        assert_eq!(exec.commit_calls.load(Ordering::SeqCst), 0);
        assert!(exec.delivered.lock().unwrap().is_empty());
        assert!(exec.single_shot.lock().unwrap().is_empty());

        let err = agent
            .deliver_mail(test_meta(), Arc::new(message(1000)))
            .timeout(Duration::from_secs(10))
            .await
            .expect("must not wait for a capability lookup")
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.contains("did not answer delivery calls in time")),
            "{err:?}"
        );
        assert_eq!(exec.caps_calls.load(Ordering::SeqCst), 0);
        assert_eq!(exec.single_shot_calls.load(Ordering::SeqCst), 0);
    }

    /// Also when the penalty starts while a capability lookup runs, whichever
    /// destination is looked up first: the lookups stop there, and nothing is
    /// planned for the others (so the refused envelope can't size their chunks)
    #[tokio::test]
    async fn test_destination_stalled_during_planning_holds_back_the_others() {
        let stalling = principal!(STALLING);
        let healthy = principal!("gjxif-ryaaa-aaaad-ae4ka-cai");
        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            caps_hold: Some(stalling),
            ..Default::default()
        });
        let cfg = test_upload_cfg();
        let agent = create_chunking_agent(exec.clone(), cfg.clone());

        let raw = bytes::Bytes::from(format!(
            "From: a@b.c\r\nSubject: x\r\n\r\n{}",
            "b".repeat(300_000)
        ));
        let parsed = parse_email_bytes(&raw, cfg.max_headers).unwrap();

        let from = email!("john@doe.com");
        let destination = |smtp| Destination {
            smtp,
            origins: vec![DestCanister {
                smtp,
                orig: smtp,
                custom_domain: false,
            }],
            rcpts: vec![email!(&format!("a@{smtp}.icp0.io"))],
        };
        let mapping = AHashMap::from_iter([
            (stalling, destination(stalling)),
            (healthy, destination(healthy)),
        ]);

        // It stalls an upload while its capabilities are looked up
        let penalize = async {
            exec.caps_started.notified().await;
            agent.stalled_canisters.insert(stalling);
            exec.caps_release.notify_one();
        };
        let (routes, ()) = tokio::join!(
            agent.plan_destinations(&mapping, &parsed, "mid", &from, raw.len() as u64, CLIENT),
            penalize
        );

        assert_eq!(routes.len(), 1, "{routes:?}");
        assert_eq!(routes[0].0.smtp, stalling);
        assert!(matches!(routes[0].2, Route::Stalled), "{:?}", routes[0].2);
    }

    /// A call wastes what it takes beyond its free time, however it ends, and one
    /// that runs into the timeout gets the canister refused right away. The time
    /// wasted adds up: reaching the call timeout gets the canister refused. It
    /// drains over the penalty.
    #[test]
    fn test_wasted_call_time_adds_up_and_drains() {
        let canister_id = principal!(STALLING);
        let secs = Duration::from_secs_f64;
        let reject = || -> Result<(), _> {
            Err(IcSmtpDeliveryAgentError::Agent(
                AgentError::UncertifiedReject {
                    reject: RejectResponse {
                        reject_code: RejectCode::CanisterReject,
                        reject_message: String::new(),
                        error_code: Some("IC0406".into()),
                    },
                    operation: None,
                },
            ))
        };
        // A call that started `ago` & is free for `free`
        let call = |stalled, ago, free| {
            ChargedCall::new(
                stalled,
                StalledCanisters::delivery(stalled, canister_id, CLIENT),
                Instant::now().checked_sub(ago).unwrap(),
                free,
            )
        };

        let cfg = IcSmtpUploadConfig {
            call_timeout: secs(20.0),
            stall_penalty: secs(300.0),
            ..Default::default()
        };
        let stalled = StalledCanisters::new(&cfg, 10);

        // Within the free time nothing is wasted
        for _ in 0..100 {
            call(&stalled, secs(9.0), secs(10.0)).finish(&Ok(()));
            call(&stalled, secs(9.0), secs(10.0)).finish(&reject());
            drop(call(&stalled, secs(9.0), secs(10.0)));
        }
        assert!(!stalled.contains(canister_id));

        // Beyond it, answered, rejected or cancelled
        call(&stalled, secs(16.0), secs(10.0)).finish(&Ok(()));
        call(&stalled, secs(16.0), secs(10.0)).finish(&reject());
        drop(call(&stalled, secs(16.0), secs(10.0)));
        assert!(!stalled.contains(canister_id));
        call(&stalled, secs(13.0), secs(10.0)).finish(&reject());
        assert!(stalled.contains(canister_id));

        // Running into the timeout
        let stalled = StalledCanisters::new(&cfg, 10);
        call(&stalled, secs(1.0), secs(10.0))
            .finish(&Err::<(), _>(IcSmtpDeliveryAgentError::Timeout));
        assert!(stalled.contains(canister_id));

        // Drains at the call timeout per penalty
        let cfg = IcSmtpUploadConfig {
            call_timeout: secs(1.0),
            stall_penalty: secs(1.0),
            ..Default::default()
        };
        let stalled = StalledCanisters::new(&cfg, 10);
        stalled.charge(canister_id, None, secs(0.9));
        std::thread::sleep(secs(0.5));
        stalled.charge(canister_id, None, secs(0.5));
        assert!(!stalled.contains(canister_id));

        // Nothing is charged with the penalty disabled
        let stalled = StalledCanisters::new(
            &IcSmtpUploadConfig {
                stall_penalty: Duration::ZERO,
                ..cfg
            },
            10,
        );
        stalled.charge(canister_id, None, secs(100.0));
        assert!(!stalled.contains(canister_id));
    }

    /// Canisters that answer the chunk and abort calls just before the call timeout,
    /// as usual or with a reject, delivered to again and again from ever new clients,
    /// don't keep the upload permits busy: the time their calls waste adds up & gets
    /// them refused after a few calls. Another client's upload then doesn't wait for
    /// them.
    #[tokio::test]
    async fn test_canisters_answering_just_in_time_dont_keep_the_upload_permits_busy() {
        let cfg = IcSmtpUploadConfig {
            global_concurrency: 4,
            canister_concurrency: 2,
            client_concurrency: 2,
            call_timeout: Duration::from_millis(600),
            delivery_timeout: Duration::from_secs(60),
            ..test_upload_cfg()
        };

        let slow_ok = vec![canister(1), canister(2)];
        let slow_reject = vec![canister(3), canister(4)];
        let slow = [&slow_ok[..], &slow_reject[..]].concat();
        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            slow_ok,
            slow_reject,
            slow_delay: Duration::from_millis(540),
            ..Default::default()
        });
        let agent = Arc::new(create_chunking_agent(exec.clone(), cfg.clone()));

        let attack = {
            let (agent, slow) = (agent.clone(), slow.clone());

            tokio::spawn(async move {
                for i in 0..=u8::MAX {
                    for (j, &canister_id) in slow.iter().enumerate() {
                        let agent = agent.clone();
                        let meta = meta_from(&format!("10.0.{i}.{j}"));
                        tokio::spawn(async move {
                            agent
                                .deliver_mail(meta, Arc::new(message_for(canister_id)))
                                .await
                        });
                    }

                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
        };

        // A few calls are all they get: each wastes 390ms, so the second one to end
        // gets the canister refused, with at most the others in flight meanwhile
        tokio::time::sleep(Duration::from_secs(3)).await;
        let calls = exec.chunk_calls.load(Ordering::SeqCst);
        let aborts = exec.aborts.load(Ordering::SeqCst);
        assert!(
            calls <= (3 + cfg.canister_concurrency) * slow.len(),
            "{calls}"
        );
        assert!(slow.iter().all(|&x| exec.in_flight(x).0 == 0));
        assert!(slow.iter().all(|&x| agent.stalled_canisters.contains(x)));
        assert_eq!(agent.uploads.slots.available(), cfg.global_concurrency);

        // Another client's upload doesn't wait for them: not even for one of their calls
        let start = Instant::now();
        agent
            .deliver_mail(test_meta(), Arc::new(message_for_other_canister()))
            .await
            .unwrap();
        let elapsed = start.elapsed();
        assert!(elapsed < exec.slow_delay / 2, "{elapsed:?}");

        // They get no more calls
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), calls + 5);
        assert_eq!(exec.aborts.load(Ordering::SeqCst), aborts);

        attack.abort();
    }

    /// Aborts answered just before the call timeout, with a reply or a reject,
    /// get a canister refused, too
    #[tokio::test]
    async fn test_aborts_answered_just_in_time_get_the_canister_refused() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_millis(500),
            ..test_upload_cfg()
        };
        let canister_id = principal!(STALLING);

        // Each wastes the part beyond a quarter of the call timeout
        for reject in [false, true] {
            let exec = Arc::new(ChunkingExecutor {
                caps: ChunkingExecutor::chunking_caps(),
                slow_ok: if reject { vec![] } else { vec![canister_id] },
                slow_reject: if reject { vec![canister_id] } else { vec![] },
                slow_delay: Duration::from_millis(450),
                ..Default::default()
            });
            let agent = create_chunking_agent(exec.clone(), cfg.clone());

            for _ in 0..5 {
                spawn_abort(&agent, canister_id, CLIENT);
                tokio::time::sleep(Duration::from_millis(600)).await;
                if agent.stalled_canisters.contains(canister_id) {
                    break;
                }
            }

            assert!(agent.stalled_canisters.contains(canister_id), "{reject}");
            let aborts = exec.aborts.load(Ordering::SeqCst);
            assert!((1..=3).contains(&aborts), "{reject}: {aborts}");

            // No more aborts
            spawn_abort(&agent, canister_id, CLIENT);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(exec.aborts.load(Ordering::SeqCst), aborts);
        }
    }

    /// The attempts of a chunk share one call timeout, and a retry is made only while
    /// at least half of it is left: retries don't give a canister that is slow to
    /// reject the calls more of the permits' time than one call could take. Calls
    /// that fail fast are retried as before.
    #[tokio::test]
    async fn test_retries_dont_multiply_the_permit_time() {
        let cfg = IcSmtpUploadConfig {
            // One chunk at a time
            max_inflight_bytes: 64 * 1024,
            chunk_retries: 2,
            call_timeout: Duration::from_millis(400),
            // Just the retries
            stall_penalty: Duration::ZERO,
            ..test_upload_cfg()
        };

        // How long a reject takes, the attempts the chunk gets
        for (delay, attempts) in [(0, 3), (120, 2), (240, 1)] {
            let exec = Arc::new(ChunkingExecutor {
                caps: ChunkingExecutor::chunking_caps(),
                slow_reject: vec![principal!(STALLING)],
                slow_delay: Duration::from_millis(delay),
                ..Default::default()
            });
            let agent = create_chunking_agent(exec.clone(), cfg.clone());

            let err = agent
                .deliver_mail(test_meta(), Arc::new(big_message(300_000)))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, DeliveryError::Temporary(v) if v == "chunk 0 upload failed: canister rejected the call"),
                "{err:?}"
            );
            assert_eq!(exec.chunk_calls.load(Ordering::SeqCst), attempts, "{delay}");
        }
    }

    /// A client can only take its own share of the single-shot budget, however many
    /// canisters that stall it delivers maximum-size messages to: other clients'
    /// deliveries don't wait for the stalled calls.
    #[tokio::test]
    async fn test_client_cannot_take_the_whole_single_shot_budget() {
        let cfg = IcSmtpUploadConfig {
            // Room for four requests of the largest size, one per canister
            max_ingress_size: 2 * 1024 * 1024,
            global_concurrency: 4,
            canister_concurrency: 1,
            client_concurrency: 2,
            // Long enough not to free the budget during the test
            call_timeout: Duration::from_secs(60),
            delivery_timeout: Duration::from_secs(120),
            ..test_upload_cfg()
        };

        // More than global / canister concurrency
        let stalling = (1..=6).map(canister).collect::<Vec<_>>();
        let exec = Arc::new(ChunkingExecutor {
            stall_single_shot: stalling.clone(),
            ..Default::default()
        });
        let agent = Arc::new(create_chunking_agent(exec.clone(), cfg.clone()));

        let message = |canister_id: Principal| EmailMessage {
            rcpt_to: vec![email!(&format!("a@{canister_id}.icp0.io"))],
            ..big_message(1_900_000)
        };

        // Each from another session of the client
        let stuck = stalling
            .iter()
            .map(|&canister_id| {
                let (agent, message) = (agent.clone(), message(canister_id));
                tokio::spawn(async move {
                    agent
                        .deliver_mail(meta_from("10.0.0.1"), Arc::new(message))
                        .await
                })
            })
            .collect::<Vec<_>>();

        tokio::time::sleep(Duration::from_millis(200)).await;
        let in_flight = || stalling.iter().map(|&x| exec.in_flight(x).0).sum::<usize>();
        assert_eq!(in_flight(), cfg.client_concurrency);

        // Another client's delivery goes through
        tokio::time::timeout(
            Duration::from_secs(10),
            agent.deliver_mail(
                test_meta(),
                Arc::new(message(principal!("gjxif-ryaaa-aaaad-ae4ka-cai"))),
            ),
        )
        .await
        .expect("the delivery must not wait for the other client")
        .unwrap();
        assert_eq!(exec.single_shot.lock().unwrap().len(), 1);

        // The client's deliveries didn't get any further meanwhile
        assert_eq!(in_flight(), cfg.client_concurrency);

        for v in stuck {
            v.abort();
        }
    }

    /// A canister that let single-shot calls run into the call timeout is refused
    /// deliveries for a while: repeated deliveries to it, from however many clients,
    /// stop taking the single-shot budget after its first calls. Each comes from a
    /// network of its own, so the load is no network's: the canister is refused for
    /// everyone. Other canisters aren't affected.
    #[tokio::test]
    async fn test_stalling_canister_stops_taking_the_single_shot_budget() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_millis(200),
            delivery_timeout: Duration::from_secs(60),
            ..test_upload_cfg()
        };

        let exec = Arc::new(ChunkingExecutor {
            stall_single_shot: vec![principal!(STALLING)],
            ..Default::default()
        });
        let agent = Arc::new(create_chunking_agent(exec.clone(), cfg.clone()));
        let deliver = |i: usize| {
            let agent = agent.clone();
            async move {
                agent
                    .deliver_mail(
                        meta_from(&format!("10.0.{i}.1")),
                        Arc::new(big_message(1000)),
                    )
                    .await
            }
        };

        // A few at once: they all run into the timeout
        let res = join_all((0..3).map(deliver)).await;
        for r in res {
            assert!(
                matches!(&r, Err(DeliveryError::Temporary(v)) if v.contains("timed out")),
                "{r:?}"
            );
        }
        assert_eq!(exec.single_shot_calls.load(Ordering::SeqCst), 3);
        assert!(agent.stalled_canisters.contains(principal!(STALLING)));

        // The next ones are refused right away, without a call or any of the budget
        for round in 1..4 {
            let start = Instant::now();
            let res = join_all((0..3).map(|i| deliver(round * 3 + i))).await;
            for r in res {
                assert!(
                    matches!(&r, Err(DeliveryError::Temporary(v)) if v.contains("did not answer delivery calls in time")),
                    "{r:?}"
                );
            }
            assert!(start.elapsed() < cfg.call_timeout);
        }
        assert_eq!(exec.single_shot_calls.load(Ordering::SeqCst), 3);
        assert_eq!(exec.in_flight(principal!(STALLING)).0, 0);
        assert_eq!(agent.single_shot.slots.available(), cfg.global_concurrency);

        // Other canisters get their mail
        let message = EmailMessage {
            rcpt_to: vec![email!("b@gjxif-ryaaa-aaaad-ae4ka-cai.icp0.io")],
            ..big_message(1000)
        };
        agent
            .deliver_mail(test_meta(), Arc::new(message))
            .await
            .unwrap();
        assert_eq!(exec.single_shot.lock().unwrap().len(), 1);
    }

    /// So is one that answers them just before the call timeout
    #[tokio::test]
    async fn test_canister_answering_just_in_time_stops_taking_the_single_shot_budget() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_millis(500),
            delivery_timeout: Duration::from_secs(60),
            ..test_upload_cfg()
        };

        let canister_id = principal!(STALLING);
        let exec = Arc::new(ChunkingExecutor {
            slow_ok: vec![canister_id],
            slow_delay: Duration::from_millis(450),
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg.clone());

        // Each wastes the part beyond a quarter of the call timeout,
        // the second one gets it refused
        for i in 0..5 {
            let res = agent
                .deliver_mail(
                    meta_from(&format!("10.0.0.{i}")),
                    Arc::new(big_message(1000)),
                )
                .await;
            if agent.stalled_canisters.contains(canister_id) {
                break;
            }
            res.unwrap();
        }
        assert!(agent.stalled_canisters.contains(canister_id));
        let calls = exec.single_shot_calls.load(Ordering::SeqCst);
        assert!((1..=3).contains(&calls), "{calls}");

        let err = agent
            .deliver_mail(test_meta(), Arc::new(big_message(1000)))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.contains("did not answer delivery calls in time")),
            "{err:?}"
        );
        assert_eq!(exec.single_shot_calls.load(Ordering::SeqCst), calls);
    }

    /// What a canister of `Canisters` does
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    enum Behaviour {
        /// Accepts its recipients & stores each message once, by its id
        #[default]
        Accept,
        /// The lookup of its SMTP canister id never answers
        HangLookup,
        /// The lookup of its SMTP canister id takes this long
        SlowLookup(Duration),
        /// The recipient validation query never answers
        HangValidation,
        /// The recipient validation query fails
        FailValidation,
        /// The recipient validation query is rejected with the code
        RejectValidation(RejectCode),
        /// The same, with the IC error code
        RejectValidationWith(RejectCode, &'static str),
        /// The recipient validation query is answered with an SMTP error of the code
        RefuseValidation(u64),
        /// The reply to the recipient validation query can't be decoded
        UndecodableValidation,
        /// It doesn't implement the SMTP protocol
        NoSmtp,
        /// The capability lookup fails
        FailCapabilities,
        /// Refuses deliveries temporarily (450) / permanently (550)
        RefuseTemporarily,
        RefusePermanently,
        /// Delivery calls never answer
        HangDelivery,
    }

    /// Canisters for the recipient lookups & deliveries, and the HTTP endpoint
    /// that their SMTP canister ids are looked up with (none has another one,
    /// unless it delegates). Counts what is sent to them.
    #[derive(Debug, Default)]
    struct Canisters {
        behaviours: Mutex<HashMap<Principal, Behaviour>>,
        /// The SMTP canisters that canisters delegate to
        smtp_canisters: Mutex<HashMap<Principal, Principal>>,
        http_requests: AtomicUsize,
        validations: AtomicUsize,
        capability_lookups: AtomicUsize,
        /// Canisters whose capability lookups never answer, whatever they do else
        hanging_capabilities: Mutex<Vec<Principal>>,
        /// Canisters whose validation queries take `SLOW_VALIDATION` to answer
        slow_validations: Mutex<Vec<Principal>>,
        /// Every delivery call: the canister & the message id
        deliveries: Mutex<Vec<(Principal, String)>>,
        /// The messages stored, by their id as a canister does
        stored: Mutex<Vec<(Principal, String)>>,
    }

    impl Canisters {
        fn set(&self, canister_id: Principal, behaviour: Behaviour) {
            self.behaviours
                .lock()
                .unwrap()
                .insert(canister_id, behaviour);
        }

        fn behaviour(&self, canister_id: Principal) -> Behaviour {
            self.behaviours
                .lock()
                .unwrap()
                .get(&canister_id)
                .copied()
                .unwrap_or_default()
        }

        fn count(v: &AtomicUsize) -> usize {
            v.load(Ordering::SeqCst)
        }

        /// Makes the canister delegate to an SMTP canister, or to none
        fn delegate(&self, canister_id: Principal, smtp_canister_id: Option<Principal>) {
            let mut smtp_canisters = self.smtp_canisters.lock().unwrap();
            match smtp_canister_id {
                Some(v) => smtp_canisters.insert(canister_id, v),
                None => smtp_canisters.remove(&canister_id),
            };
        }

        fn hang_capabilities(&self, canister_id: Principal) {
            self.hanging_capabilities.lock().unwrap().push(canister_id);
        }

        /// Message ids of the delivery calls to the canister
        fn deliveries(&self, canister_id: Principal) -> Vec<String> {
            let deliveries = self.deliveries.lock().unwrap();
            deliveries
                .iter()
                .filter(|(x, _)| *x == canister_id)
                .map(|(_, id)| id.clone())
                .collect()
        }

        /// How many messages the canister stored
        fn stored(&self, canister_id: Principal) -> usize {
            let stored = self.stored.lock().unwrap();
            stored.iter().filter(|(x, _)| *x == canister_id).count()
        }

        /// Stores the message unless it has it already
        fn store(&self, canister_id: Principal, message_id: &str) {
            let mut stored = self.stored.lock().unwrap();
            let key = (canister_id, message_id.to_string());
            if !stored.contains(&key) {
                stored.push(key);
            }
        }
    }

    #[async_trait::async_trait]
    impl Client for Canisters {
        async fn execute(
            &self,
            req: reqwest::Request,
        ) -> Result<reqwest::Response, reqwest::Error> {
            self.http_requests.fetch_add(1, Ordering::SeqCst);
            let canister_id = principal!(fqdn!(req.url().authority()).labels().next().unwrap());

            match self.behaviour(canister_id) {
                Behaviour::HangLookup => std::future::pending::<()>().await,
                Behaviour::SlowLookup(v) => tokio::time::sleep(v).await,
                _ => {}
            }

            let smtp_canister_id = self
                .smtp_canisters
                .lock()
                .unwrap()
                .get(&canister_id)
                .copied();
            let (status, body) =
                smtp_canister_id.map_or((404, String::new()), |v| (200, v.to_string()));
            Ok(reqwest::Response::from(
                http::response::Builder::new()
                    .status(status)
                    .body(reqwest::Body::from(body))
                    .unwrap(),
            ))
        }
    }

    #[async_trait]
    impl ExecutesIcSmtpRequest for Canisters {
        async fn canister_request(
            &self,
            canister_id: Principal,
            request: SmtpRequest,
            validate: bool,
        ) -> Result<SmtpResponse, IcSmtpDeliveryAgentError> {
            let behaviour = self.behaviour(canister_id);
            let refuse = |code| {
                Ok(SmtpResponse::Err(SmtpRequestError {
                    code,
                    message: "refused".into(),
                }))
            };

            if validate {
                self.validations.fetch_add(1, Ordering::SeqCst);
                if self.slow_validations.lock().unwrap().contains(&canister_id) {
                    tokio::time::sleep(SLOW_VALIDATION).await;
                }

                return match behaviour {
                    Behaviour::HangValidation => std::future::pending().await,
                    Behaviour::FailValidation => Err(IcSmtpDeliveryAgentError::Agent(
                        AgentError::InvalidReplicaStatus,
                    )),
                    Behaviour::RejectValidation(reject_code) => Err(
                        IcSmtpDeliveryAgentError::Agent(AgentError::UncertifiedReject {
                            reject: RejectResponse {
                                reject_code,
                                reject_message: "rejected".into(),
                                error_code: None,
                            },
                            operation: None,
                        }),
                    ),
                    Behaviour::RejectValidationWith(reject_code, error_code) => Err(
                        IcSmtpDeliveryAgentError::Agent(AgentError::UncertifiedReject {
                            reject: RejectResponse {
                                reject_code,
                                reject_message: "rejected".into(),
                                error_code: Some(error_code.into()),
                            },
                            operation: None,
                        }),
                    ),
                    Behaviour::RefuseValidation(code) => refuse(code),
                    Behaviour::UndecodableValidation => Err(IcSmtpDeliveryAgentError::Other(
                        anyhow::anyhow!("unable to decode SMTP response"),
                    )),
                    Behaviour::NoSmtp => Err(IcSmtpDeliveryAgentError::Agent(
                        AgentError::UncertifiedReject {
                            reject: RejectResponse {
                                // As the IC rejects it
                                reject_code: RejectCode::CanisterError,
                                reject_message: "method does not exist".into(),
                                error_code: Some("IC0536".into()),
                            },
                            operation: None,
                        },
                    )),
                    _ => Ok(SmtpResponse::Ok(SmtpOk {})),
                };
            }

            let message_id = request.message_id.unwrap();
            self.deliveries
                .lock()
                .unwrap()
                .push((canister_id, message_id.clone()));

            match behaviour {
                Behaviour::RefuseTemporarily => refuse(450),
                Behaviour::RefusePermanently => refuse(550),
                Behaviour::HangDelivery => std::future::pending().await,
                _ => {
                    self.store(canister_id, &message_id);
                    Ok(SmtpResponse::Ok(SmtpOk {}))
                }
            }
        }

        async fn canister_capabilities(
            &self,
            canister_id: Principal,
        ) -> Result<SmtpCapabilities, IcSmtpDeliveryAgentError> {
            self.capability_lookups.fetch_add(1, Ordering::SeqCst);

            if self
                .hanging_capabilities
                .lock()
                .unwrap()
                .contains(&canister_id)
            {
                std::future::pending::<()>().await;
            }

            if self.behaviour(canister_id) == Behaviour::FailCapabilities {
                return Err(IcSmtpDeliveryAgentError::Agent(
                    AgentError::InvalidReplicaStatus,
                ));
            }

            Ok(SmtpCapabilities::default())
        }
    }

    /// The custom domain of `canisters_agent()`
    const CUSTOM_DOMAIN: &str = "custom.example";

    /// How long a slow validation query of `Canisters` takes
    const SLOW_VALIDATION: Duration = Duration::from_millis(100);

    /// How long a slow lookup of an SMTP canister id of `Canisters` takes
    const SLOW_LOOKUP: Duration = Duration::from_secs(1);

    /// Custom domains that can move to another canister
    #[derive(Debug, Default)]
    struct MovingDomains(Mutex<HashMap<FQDN, Principal>>);

    impl MovingDomains {
        fn set(&self, domain: &str, canister_id: Principal) {
            self.0.lock().unwrap().insert(fqdn!(domain), canister_id);
        }

        fn remove(&self, domain: &str) {
            self.0.lock().unwrap().remove(&fqdn!(domain));
        }
    }

    impl LooksUpCustomDomain for MovingDomains {
        fn lookup_custom_domain(&self, hostname: &fqdn::Fqdn) -> Option<Principal> {
            self.0.lock().unwrap().get(hostname).copied()
        }
    }

    fn canisters_agent(canisters: &Arc<Canisters>) -> IcSmtpDeliveryAgent {
        canisters_agent_with(
            canisters,
            Arc::new(TestDomainResolver(HashMap::from_iter([(
                fqdn!(CUSTOM_DOMAIN),
                canister(7),
            )]))),
        )
    }

    fn canisters_agent_with(
        canisters: &Arc<Canisters>,
        custom_domains: Arc<dyn LooksUpCustomDomain>,
    ) -> IcSmtpDeliveryAgent {
        IcSmtpDeliveryAgent::new(
            canisters.clone(),
            custom_domains,
            canisters.clone(),
            "icp0.io",
            Duration::from_secs(600),
            1000,
            Metrics::new(&Registry::new()),
            None,
        )
        .with_upload_config(IcSmtpUploadConfig {
            call_timeout: Duration::from_secs(1),
            delivery_timeout: Duration::from_secs(5),
            ..test_upload_cfg()
        })
    }

    /// Recipients under domains that aren't served, or named by principals that
    /// can't be canister ids, are refused before any HTTP request or canister query
    #[tokio::test]
    async fn test_recipient_domain_and_canister_id_are_checked_first() {
        let canisters = Arc::new(Canisters::default());
        let agent = canisters_agent(&canisters);
        let from = email!("jane@doe.com");

        let user = Principal::from_slice(&[7; 29]);
        let derived = Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 1, 3]);
        let short = Principal::from_slice(&[0, 0, 0, 0, 0, 0, 1, 1, 1]);
        for rcpt in [
            // Unrelated domains
            format!("a@{}.example.org", canister(1)),
            format!("a@{}.icp0.io.example.org", canister(1)),
            format!("a@{}.sub.icp0.io", canister(1)),
            "a@icp0.io".into(),
            // Principals that are no canister ids
            format!("a@{user}.icp0.io"),
            format!("a@{}.icp0.io", Principal::anonymous()),
            format!("a@{}.icp0.io", Principal::management_canister()),
            format!("a@{derived}.icp0.io"),
            format!("a@{short}.ic0.app"),
        ] {
            assert!(
                matches!(
                    agent.resolve_recipient(&from, &email!(&rcpt)).await,
                    Err(RecipientResolveError::UnknownDomain)
                ),
                "{rcpt}"
            );
            assert_eq!(agent.recipient_destination(&email!(&rcpt)), None, "{rcpt}");
        }

        assert_eq!(Canisters::count(&canisters.http_requests), 0);
        assert_eq!(Canisters::count(&canisters.validations), 0);
        assert_eq!(Canisters::count(&canisters.capability_lookups), 0);

        // The IC's domains and the custom domains are served
        for (i, rcpt) in [
            format!("a@{}.icp0.io", canister(1)),
            format!("a@{}.IC0.app", canister(2)),
            format!("a@{}.raw.icp0.io", canister(3)),
            format!("a@{}.raw.ic0.app", canister(4)),
            format!("a@{CUSTOM_DOMAIN}"),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                agent.resolve_recipient(&from, &email!(&rcpt)).await.is_ok(),
                "{rcpt}"
            );
            assert_eq!(Canisters::count(&canisters.validations), i + 1);
        }

        // Others only when configured, the base domain always
        let agent = canisters_agent(&canisters).with_recipient_domains([fqdn!("example.org")]);
        for (rcpt, served) in [
            (format!("a@{}.example.org", canister(1)), true),
            (format!("a@{}.icp0.io", canister(1)), true),
            (format!("a@{}.ic0.app", canister(1)), false),
        ] {
            assert_eq!(
                agent.resolve_recipient(&from, &email!(&rcpt)).await.is_ok(),
                served,
                "{rcpt}"
            );
        }
    }

    #[test]
    fn test_is_canister_id() {
        for (v, expect) in [
            (principal!("qoctq-giaaa-aaaaa-aaaea-cai"), true),
            (principal!("rdmx6-jaaaa-aaaaa-aaadq-cai"), true),
            (canister(255), true),
            (Principal::management_canister(), false),
            (Principal::anonymous(), false),
            (Principal::from_slice(&[7; 29]), false),
            (
                Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 1, 3]),
                false,
            ),
            (
                Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1]),
                false,
            ),
        ] {
            assert_eq!(is_canister_id(&v), expect, "{v}");
        }
    }

    /// The destination is the SMTP canister of the canister that the domain names,
    /// once it's known: several canisters can share one
    #[tokio::test]
    async fn test_recipient_destination() {
        let canisters = Arc::new(Canisters::default());
        canisters.delegate(canister(1), Some(canister(11)));
        canisters.delegate(canister(2), Some(canister(11)));
        let agent = canisters_agent(&canisters);
        let destination = |x: &str| agent.recipient_destination(&email!(x));

        for (rcpt, expect) in [
            (format!("a@{}.icp0.io", canister(1)), Some(canister(11))),
            (format!("b@{}.ic0.app", canister(2)), Some(canister(11))),
            (format!("c@{}.icp0.io", canister(3)), Some(canister(3))),
            (format!("a@{CUSTOM_DOMAIN}"), Some(canister(7))),
            ("a@unknown.example".into(), None),
        ] {
            assert_eq!(destination(&rcpt), None, "{rcpt}");
            agent.resolve_canister_id(&email!(&rcpt)).await;
            assert_eq!(destination(&rcpt), expect.map(|x| x.to_text()), "{rcpt}");
        }
    }

    /// A failed validation call is not made again for each recipient of the
    /// canister for a while, nor a failed capability lookup ahead of a delivery
    #[tokio::test]
    async fn test_failed_lookups_are_not_repeated() {
        let canisters = Arc::new(Canisters::default());
        let agent = canisters_agent(&canisters);
        let from = email!("jane@doe.com");
        canisters.set(canister(1), Behaviour::FailValidation);
        canisters.set(canister(2), Behaviour::NoSmtp);
        canisters.set(canister(3), Behaviour::FailCapabilities);

        for i in 0..3 {
            let res = agent
                .resolve_recipient(&from, &email!(&format!("u{i}@{}.icp0.io", canister(1))))
                .await;
            assert!(
                matches!(res, Err(RecipientResolveError::Temporary(ref v)) if v == "canister call failed"),
                "{res:?}"
            );

            let res = agent
                .resolve_recipient(&from, &email!(&format!("u{i}@{}.icp0.io", canister(2))))
                .await;
            assert!(
                matches!(res, Err(RecipientResolveError::Permanent(ref v)) if v.contains("does not support SMTP")),
                "{res:?}"
            );
        }
        assert_eq!(Canisters::count(&canisters.validations), 2);
        // Their SMTP canister ids are looked up only once as well
        assert_eq!(Canisters::count(&canisters.http_requests), 2);

        // The capabilities that couldn't be looked up aren't asked again ahead of
        // deliveries, the recipients are still validated. They aren't looked up
        // for recipients that aren't accepted in the first place.
        for i in 0..3 {
            assert!(
                agent
                    .resolve_recipient(&from, &email!(&format!("u{i}@{}.icp0.io", canister(3))))
                    .await
                    .is_ok()
            );
        }
        assert_eq!(Canisters::count(&canisters.validations), 5);
        assert_eq!(Canisters::count(&canisters.capability_lookups), 1);

        // Nor for a delivery: they're unknown for a while
        assert!(agent.capabilities(canister(3)).await.is_none());
        assert_eq!(Canisters::count(&canisters.capability_lookups), 1);

        // Other canisters are unaffected
        assert!(
            agent
                .resolve_recipient(&from, &email!(&format!("a@{}.icp0.io", canister(4))))
                .await
                .is_ok()
        );
        assert_eq!(Canisters::count(&canisters.validations), 6);
    }

    /// The recipients of a canister that is refused deliveries for now get a
    /// temporary error at RCPT TO, without a query, the others are unaffected
    #[tokio::test]
    async fn test_refused_canister_is_deferred_at_rcpt_to() {
        let canisters = Arc::new(Canisters::default());
        let agent = canisters_agent(&canisters);
        let from = email!("jane@doe.com");
        agent.stalled_canisters.insert(canister(1));

        let res = agent
            .resolve_recipient(&from, &email!(&format!("a@{}.icp0.io", canister(1))))
            .await;
        assert!(
            matches!(res, Err(RecipientResolveError::Temporary(ref v)) if v.contains("recently did not answer")),
            "{res:?}"
        );
        assert_eq!(Canisters::count(&canisters.validations), 0);

        assert!(
            agent
                .resolve_recipient(&from, &email!(&format!("a@{}.icp0.io", canister(2))))
                .await
                .is_ok()
        );
        assert_eq!(Canisters::count(&canisters.validations), 1);
    }

    /// A session config that resolves recipients & delivers with the agent
    fn agent_session_config(agent: IcSmtpDeliveryAgent) -> SessionConfig {
        agent_session_config_arc(Arc::new(agent))
    }

    fn agent_session_config_arc(agent: Arc<IcSmtpDeliveryAgent>) -> SessionConfig {
        let mut cfg = SessionConfig::new("test", 4096);
        cfg.recipient_resolver = agent.clone();
        cfg.delivery_agent = agent;
        cfg
    }

    /// Opens a session from `remote_ip` & sends `RCPT TO:<rcpt>`: the reply
    async fn rcpt_to(cfg: SessionConfig, remote_ip: IpAddr, rcpt: String) -> String {
        let (mut session, out) = session_with_ehlo_ip(cfg, remote_ip);
        session
            .handle_mail_from(mail_from("jane@doe.com"))
            .await
            .unwrap();
        out.take();

        session
            .handle_rcpt_to(RcptTo {
                address: rcpt.as_str().into(),
                ..Default::default()
            })
            .await
            .unwrap();
        out.take()
    }

    /// Lets every task run until all of them wait
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    /// Recipient lookups are bounded per client, per network & globally: many
    /// sessions of a client, then of its whole network, naming distinct unknown
    /// canisters only get as many HTTP requests & canister queries out as their
    /// slots, while a client of another network still gets its recipients resolved.
    /// Past the deadline the others get a temporary error, nothing was sent for them.
    #[tokio::test(start_paused = true)]
    async fn test_recipient_lookups_are_bounded() {
        for hang in [Behaviour::HangLookup, Behaviour::HangValidation] {
            let canisters = Arc::new(Canisters::default());
            for i in 10..40 {
                canisters.set(canister(i), hang);
            }

            let mut cfg = agent_session_config(canisters_agent(&canisters));
            cfg.set_recipient_lookup_limits(8, 3, 2);
            // Below the SMTP canister id lookup's own timeout: its lookups don't
            // give up before the deadline
            cfg.recipient_lookup_timeout = SMTP_CANISTER_ID_LOOKUP_TIMEOUT - Duration::from_secs(1);

            // What is sent out for the lookups that hang
            let sent = || match hang {
                Behaviour::HangLookup => Canisters::count(&canisters.http_requests),
                _ => Canisters::count(&canisters.validations),
            };

            let rcpt = |i| format!("a@{}.icp0.io", canister(i));
            let mut sessions = vec![];

            // Sessions of one client
            for i in 10..20 {
                let ip = IpAddr::from([10, 0, 0, 1]);
                sessions.push(tokio::spawn(rcpt_to(cfg.clone(), ip, rcpt(i))));
            }
            settle().await;
            assert_eq!(sent(), 2, "{hang:?}");

            // Sessions of other clients of its network
            for i in 20..30 {
                let ip = IpAddr::from([10, 0, 0, i]);
                sessions.push(tokio::spawn(rcpt_to(cfg.clone(), ip, rcpt(i))));
            }
            settle().await;
            assert_eq!(sent(), 3, "{hang:?}");
            assert_eq!(Canisters::count(&canisters.http_requests), 3, "{hang:?}");

            // A client of another network is served meanwhile
            let ip = IpAddr::from([10, 0, 1, 1]);
            assert_eq!(
                rcpt_to(cfg.clone(), ip, rcpt(1)).await,
                "250 2.1.5 OK\r\n",
                "{hang:?}"
            );
            assert_eq!(sent(), 4, "{hang:?}");

            // Past the deadline, every one of them gets a temporary error. Something
            // was sent only for those that got the slots (some do as the others
            // time out), just as much as for the one served
            let mut replies = vec![];
            for v in sessions {
                replies.push(v.await.unwrap());
            }
            let count = |x: &str| replies.iter().filter(|v| v.contains(x)).count();
            let timed_out = count("451 4.4.3 Temporary error: recipient lookup timed out");
            let no_slot = count("451 4.4.3 Temporary error: too many recipient lookups");
            assert_eq!(timed_out + no_slot, 20, "{hang:?}: {replies:?}");
            assert!(timed_out >= 3, "{hang:?}: {replies:?}");
            assert_eq!(sent(), 1 + timed_out, "{hang:?}");
        }
    }

    /// An SMTP client talking to a session over an in-memory stream
    struct Mta(BufReader<DuplexStream>);

    impl Mta {
        /// The last line of the next reply
        async fn reply(&mut self) -> String {
            let mut line = String::new();
            loop {
                line.clear();
                self.0.read_line(&mut line).await.unwrap();
                if line.as_bytes().get(3) != Some(&b'-') {
                    return line;
                }
            }
        }

        async fn cmd(&mut self, cmd: &str) -> String {
            self.0
                .get_mut()
                .write_all(format!("{cmd}\r\n").as_bytes())
                .await
                .unwrap();
            self.reply().await
        }
    }

    /// Opens a session from `remote_ip` and says hello, as an MTA does
    async fn connect(
        cfg: &Arc<SessionConfig>,
        remote_ip: &str,
    ) -> (Mta, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mut session = Session::new(
            remote_ip.parse().unwrap(),
            server,
            cfg.clone(),
            crate::smtp::Metrics::new(&Registry::new()),
        );
        let session = tokio::spawn(async move {
            let _ = session
                .handle(tokio_util::sync::CancellationToken::new())
                .await;
        });

        let mut mta = Mta(BufReader::new(client));
        assert!(mta.reply().await.starts_with("220"));
        assert!(mta.cmd("EHLO foo.bar").await.starts_with("250"));
        (mta, session)
    }

    /// Sends the message in one session from `remote_ip`, as an MTA does: the
    /// replies to each RCPT TO, and to the end of DATA if a recipient was accepted
    async fn send(
        cfg: &Arc<SessionConfig>,
        remote_ip: &str,
        rcpts: &[String],
        body: &str,
    ) -> (Vec<String>, Option<String>) {
        let (mut mta, session) = connect(cfg, remote_ip).await;
        assert!(mta.cmd("MAIL FROM:<jane@doe.com>").await.starts_with("250"));

        let mut replies = vec![];
        for rcpt in rcpts {
            replies.push(mta.cmd(&format!("RCPT TO:<{rcpt}>")).await);
        }

        let data = if replies.iter().any(|x| x.starts_with("250")) {
            assert!(mta.cmd("DATA").await.starts_with("354"));
            Some(mta.cmd(&format!("{body}\r\n.")).await)
        } else {
            None
        };

        mta.cmd("QUIT").await;
        let _ = session.await;
        (replies, data)
    }

    const BODY: &str = "Subject: hello\r\n\r\nhi there";

    /// A transaction can't make one destination's outcome another's: the
    /// recipients of another destination are deferred to a transaction of their
    /// own. Whatever a destination does (fails temporarily, permanently or stalls)
    /// the other one gets the message exactly once across the sender's retries,
    /// as an MTA makes them.
    #[tokio::test(start_paused = true)]
    async fn test_each_destination_decides_for_its_own_recipients() {
        for behaviour in [
            Behaviour::RefuseTemporarily,
            Behaviour::RefusePermanently,
            Behaviour::HangDelivery,
        ] {
            let canisters = Arc::new(Canisters::default());
            let (healthy, other) = (canister(1), canister(2));
            canisters.set(other, behaviour);
            let cfg = Arc::new(agent_session_config(canisters_agent(&canisters)));

            let (a, b) = (format!("a@{healthy}.icp0.io"), format!("b@{other}.icp0.io"));
            let mut pending = vec![a.clone(), b.clone()];
            let (mut delivered, mut bounced) = (vec![], vec![]);
            let mut transcript = vec![];

            // What an MTA does with the replies: a recipient accepted at RCPT TO
            // gets the outcome of the message, the one deferred or refused with
            // a 4xx is retried in a later transaction & one refused with a 5xx
            // is bounced
            for _ in 0..4 {
                if pending.is_empty() {
                    break;
                }

                let (replies, data) = send(&cfg, "1.1.1.1", &pending, BODY).await;
                transcript.push((pending.clone(), replies.clone(), data.clone()));

                let (mut accepted, mut retry) = (vec![], vec![]);
                for (rcpt, reply) in std::mem::take(&mut pending).into_iter().zip(replies) {
                    match reply.as_bytes()[0] {
                        b'2' => accepted.push(rcpt),
                        b'5' => bounced.push(rcpt),
                        _ => retry.push(rcpt),
                    }
                }
                pending = retry;

                match data.map(|x| x.as_bytes()[0]) {
                    Some(b'2') => delivered.extend(accepted),
                    Some(b'5') => bounced.extend(accepted),
                    _ => pending.extend(accepted),
                }
            }

            // The healthy destination got the message once, in the first transaction,
            // where the other destination's recipient was deferred
            assert_eq!(
                canisters.deliveries(healthy).len(),
                1,
                "{behaviour:?}: {transcript:?}"
            );
            assert_eq!(canisters.stored(healthy), 1, "{behaviour:?}");
            assert_eq!(delivered, vec![a.clone()], "{behaviour:?}: {transcript:?}");
            let (_, replies, _) = &transcript[0];
            assert!(
                replies[1].starts_with("452 4.5.3"),
                "{behaviour:?}: {transcript:?}"
            );

            match behaviour {
                Behaviour::RefusePermanently => {
                    assert_eq!(bounced, vec![b.clone()], "{transcript:?}");
                    assert_eq!(canisters.deliveries(other).len(), 1);
                }
                Behaviour::RefuseTemporarily => {
                    assert_eq!(pending, vec![b.clone()], "{transcript:?}");
                    assert_eq!(canisters.deliveries(other).len(), 3);
                }
                _ => {
                    // Once it stalled, its recipient is deferred at RCPT TO
                    assert_eq!(pending, vec![b.clone()], "{transcript:?}");
                    assert_eq!(canisters.deliveries(other).len(), 1);
                    let (_, replies, data) = &transcript[2];
                    assert!(replies[0].starts_with("451 4.4.3"), "{transcript:?}");
                    assert!(
                        replies[0].contains("recently did not answer"),
                        "{transcript:?}"
                    );
                    assert_eq!(*data, None);
                }
            }
            assert_eq!(canisters.stored(other), 0, "{behaviour:?}");
        }
    }

    /// A validation call that the canister's own code rejected (a trap, an explicit
    /// reject) or whose reply couldn't be decoded can be the doing of the recipient
    /// that the sender picked: the failure isn't kept, the canister's other
    /// recipients are still validated. What fails any call to the canister is kept,
    /// also when its reject code is that of the canister's own traps.
    #[tokio::test]
    async fn test_request_dependent_validation_failures_are_not_kept() {
        let canisters = Arc::new(Canisters::default());
        let agent = canisters_agent(&canisters);
        let from = email!("jane@doe.com");

        for (i, behaviour, kept) in [
            (
                1,
                Behaviour::RejectValidation(RejectCode::CanisterError),
                false,
            ),
            (
                2,
                Behaviour::RejectValidation(RejectCode::CanisterReject),
                false,
            ),
            (3, Behaviour::UndecodableValidation, false),
            (
                4,
                Behaviour::RejectValidation(RejectCode::DestinationInvalid),
                true,
            ),
            (
                5,
                Behaviour::RejectValidation(RejectCode::SysTransient),
                true,
            ),
            (6, Behaviour::FailValidation, true),
            // Trapped, rejected explicitly
            (
                7,
                Behaviour::RejectValidationWith(RejectCode::CanisterError, "IC0503"),
                false,
            ),
            (
                8,
                Behaviour::RejectValidationWith(RejectCode::CanisterReject, "IC0406"),
                false,
            ),
            // No Wasm module, stopped, stopping
            (
                9,
                Behaviour::RejectValidationWith(RejectCode::CanisterError, "IC0537"),
                true,
            ),
            (
                10,
                Behaviour::RejectValidationWith(RejectCode::CanisterError, "IC0508"),
                true,
            ),
            (
                11,
                Behaviour::RejectValidationWith(RejectCode::CanisterError, "IC0509"),
                true,
            ),
        ] {
            canisters.set(canister(i), behaviour);
            let before = Canisters::count(&canisters.validations);

            for j in 0..3 {
                let rcpt = email!(&format!("u{j}@{}.icp0.io", canister(i)));
                let res = agent.resolve_recipient(&from, &rcpt).await;
                assert!(
                    matches!(res, Err(RecipientResolveError::Temporary(_))),
                    "{behaviour:?}: {res:?}"
                );
            }

            let calls = Canisters::count(&canisters.validations) - before;
            assert_eq!(calls, if kept { 1 } else { 3 }, "{behaviour:?}");
        }
    }

    /// The capability lookup made along with the validation call has a deadline of
    /// its own: a failed validation is answered (and kept) right away, a successful
    /// one isn't held up past that deadline. A lookup that runs into it is kept as
    /// a failed one.
    #[tokio::test(start_paused = true)]
    async fn test_validation_doesnt_wait_for_hanging_capabilities() {
        let canisters = Arc::new(Canisters::default());
        let agent = canisters_agent(&canisters);
        let from = email!("jane@doe.com");
        let (failing, healthy) = (canister(1), canister(2));
        canisters.set(failing, Behaviour::FailValidation);
        for v in [failing, healthy] {
            canisters.hang_capabilities(v);
            canisters.slow_validations.lock().unwrap().push(v);
        }
        let resolve = |canister_id, i| {
            let rcpt = email!(&format!("u{i}@{canister_id}.icp0.io"));
            let agent = &agent;
            let from = &from;
            async move {
                let start = tokio::time::Instant::now();
                let res = agent
                    .resolve_recipient(from, &rcpt)
                    .timeout(Duration::from_secs(60))
                    .await
                    .expect("must not wait for the capabilities");
                (res, start.elapsed())
            }
        };

        for i in 0..2 {
            let (res, elapsed) = resolve(failing, i).await;
            assert!(
                matches!(res, Err(RecipientResolveError::Temporary(_))),
                "{res:?}"
            );
            assert!(elapsed <= SLOW_VALIDATION, "{elapsed:?}");
        }
        assert_eq!(Canisters::count(&canisters.validations), 1);

        let (res, elapsed) = resolve(healthy, 0).await;
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(elapsed, CAPABILITY_LOOKUP_TIMEOUT);

        let lookups = Canisters::count(&canisters.capability_lookups);
        let (res, elapsed) = resolve(healthy, 1).await;
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(elapsed, SLOW_VALIDATION);
        assert_eq!(Canisters::count(&canisters.capability_lookups), lookups);
    }

    /// With the default lookup deadline, the capability lookup made along with the
    /// validation call ends before the recipient's lookup gets slow: a recipient
    /// that its canister accepts isn't refused for it, not even when slow lookups
    /// hold all the slots they may (and the lookups that get slow are given up)
    #[tokio::test(start_paused = true)]
    async fn test_capability_lookup_ends_before_the_recipient_lookup_gets_slow() {
        let canisters = Arc::new(Canisters::default());
        let mut cfg = agent_session_config(canisters_agent(&canisters));
        assert_eq!(
            cfg.recipient_lookup_timeout,
            DEFAULT_RECIPIENT_LOOKUP_TIMEOUT
        );
        // Slow lookups may hold 3 of the 4 slots
        cfg.set_recipient_lookup_limits(4, 2, 1);
        let rcpt = |i| format!("a@{}.icp0.io", canister(i));

        // Slow lookups take all they may
        let mut slow = vec![];
        for i in 1..=3 {
            canisters.set(canister(i), Behaviour::HangValidation);
            let ip = IpAddr::from([10, 0, i, 1]);
            slow.push(tokio::spawn(rcpt_to(cfg.clone(), ip, rcpt(i))));
        }
        tokio::time::sleep(DEFAULT_RECIPIENT_LOOKUP_TIMEOUT / 3).await;

        // A recipient whose canister accepts it, and doesn't answer the capability
        // lookup, is accepted once the lookup times out
        canisters.hang_capabilities(canister(4));
        let lookups = Canisters::count(&canisters.capability_lookups);
        let start = tokio::time::Instant::now();
        let reply = rcpt_to(cfg.clone(), IpAddr::from([10, 0, 4, 1]), rcpt(4)).await;
        assert_eq!(reply, "250 2.1.5 OK\r\n");
        assert_eq!(start.elapsed(), CAPABILITY_LOOKUP_TIMEOUT);
        assert_eq!(Canisters::count(&canisters.capability_lookups), lookups + 1);

        // So is the next one right away, the failed lookup is kept
        let reply = rcpt_to(cfg.clone(), IpAddr::from([10, 0, 5, 1]), rcpt(4)).await;
        assert_eq!(reply, "250 2.1.5 OK\r\n");
        assert_eq!(start.elapsed(), CAPABILITY_LOOKUP_TIMEOUT);
        assert_eq!(Canisters::count(&canisters.capability_lookups), lookups + 1);

        for v in slow {
            let reply = v.await.unwrap();
            assert!(reply.contains("recipient lookup timed out"), "{reply}");
        }
    }

    /// A capability lookup that starts a little after the recipient lookup (here,
    /// as the SMTP canister id takes a moment to look up) still runs into its own
    /// timeout before the recipient lookup stops waiting for it: it's kept as a
    /// failed one, and the next recipient lookup doesn't wait for it again
    #[tokio::test(start_paused = true)]
    async fn test_capability_lookup_that_starts_late_is_kept_as_failed() {
        let canisters = Arc::new(Canisters::default());
        let cfg = agent_session_config(canisters_agent(&canisters));
        let rcpt = format!("a@{}.icp0.io", canister(1));
        let delay = Duration::from_millis(100);
        assert!(delay < CAPABILITY_PREFETCH_BUDGET - CAPABILITY_LOOKUP_TIMEOUT);
        canisters.set(canister(1), Behaviour::SlowLookup(delay));
        canisters.hang_capabilities(canister(1));

        let start = tokio::time::Instant::now();
        let reply = rcpt_to(cfg.clone(), IpAddr::from([10, 0, 0, 1]), rcpt.clone()).await;
        assert_eq!(reply, "250 2.1.5 OK\r\n");
        assert_eq!(start.elapsed(), delay + CAPABILITY_LOOKUP_TIMEOUT);
        assert_eq!(Canisters::count(&canisters.capability_lookups), 1);

        let start = tokio::time::Instant::now();
        let reply = rcpt_to(cfg, IpAddr::from([10, 0, 1, 1]), rcpt).await;
        assert_eq!(reply, "250 2.1.5 OK\r\n");
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(Canisters::count(&canisters.capability_lookups), 1);
    }

    /// The capability lookup made along with the validation call is waited for only
    /// until `CAPABILITY_PREFETCH_BUDGET` after the start of the recipient lookup,
    /// which a slow lookup of the SMTP canister id takes some of: the recipient
    /// isn't refused for it, not even when slow lookups hold all the slots they may.
    /// The capability lookup is given up then, the next one runs into its own
    /// deadline and is kept as a failed one.
    #[tokio::test(start_paused = true)]
    async fn test_capability_lookup_counts_the_smtp_canister_lookup() {
        let canisters = Arc::new(Canisters::default());
        let mut cfg = agent_session_config(canisters_agent(&canisters));
        // Slow lookups may hold 3 of the 4 slots
        cfg.set_recipient_lookup_limits(4, 2, 1);
        let rcpt = |i| format!("a@{}.icp0.io", canister(i));

        // Slow lookups take all they may
        let mut slow = vec![];
        for i in 1..=3 {
            canisters.set(canister(i), Behaviour::HangValidation);
            let ip = IpAddr::from([10, 0, i, 1]);
            slow.push(tokio::spawn(rcpt_to(cfg.clone(), ip, rcpt(i))));
        }
        tokio::time::sleep(DEFAULT_RECIPIENT_LOOKUP_TIMEOUT / 3).await;

        canisters.set(canister(4), Behaviour::SlowLookup(SLOW_LOOKUP));
        canisters.hang_capabilities(canister(4));
        let lookups = Canisters::count(&canisters.capability_lookups);
        let start = tokio::time::Instant::now();
        let reply = rcpt_to(cfg.clone(), IpAddr::from([10, 0, 4, 1]), rcpt(4)).await;
        assert_eq!(reply, "250 2.1.5 OK\r\n");
        assert_eq!(start.elapsed(), CAPABILITY_PREFETCH_BUDGET);
        assert_eq!(Canisters::count(&canisters.capability_lookups), lookups + 1);

        // The SMTP canister id is cached now
        let start = tokio::time::Instant::now();
        let reply = rcpt_to(cfg.clone(), IpAddr::from([10, 0, 5, 1]), rcpt(4)).await;
        assert_eq!(reply, "250 2.1.5 OK\r\n");
        assert_eq!(start.elapsed(), CAPABILITY_LOOKUP_TIMEOUT);
        assert_eq!(Canisters::count(&canisters.capability_lookups), lookups + 2);

        let start = tokio::time::Instant::now();
        let reply = rcpt_to(cfg.clone(), IpAddr::from([10, 0, 6, 1]), rcpt(4)).await;
        assert_eq!(reply, "250 2.1.5 OK\r\n");
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(Canisters::count(&canisters.capability_lookups), lookups + 2);

        for v in slow {
            let reply = v.await.unwrap();
            assert!(reply.contains("recipient lookup timed out"), "{reply}");
        }
    }

    /// A recipient that the canister refuses gets its reply right away, without
    /// waiting for the capability lookup made along with the validation call: it's
    /// given up, and so isn't kept as a failed one
    #[tokio::test(start_paused = true)]
    async fn test_refused_recipient_doesnt_wait_for_capabilities() {
        let canisters = Arc::new(Canisters::default());
        let agent = canisters_agent(&canisters);
        let from = email!("jane@doe.com");

        for (i, code) in [(1, 550), (2, 554), (3, 450)] {
            canisters.set(canister(i), Behaviour::RefuseValidation(code));
            canisters.hang_capabilities(canister(i));
            canisters.slow_validations.lock().unwrap().push(canister(i));

            let start = tokio::time::Instant::now();
            let rcpt = email!(&format!("a@{}.icp0.io", canister(i)));
            let res = agent.resolve_recipient(&from, &rcpt).await;
            assert_eq!(start.elapsed(), SLOW_VALIDATION, "{code}");
            match code {
                550 => assert!(
                    matches!(res, Err(RecipientResolveError::UnknownRecipient)),
                    "{res:?}"
                ),
                554 => assert!(
                    matches!(res, Err(RecipientResolveError::Permanent(_))),
                    "{res:?}"
                ),
                _ => assert!(
                    matches!(res, Err(RecipientResolveError::Temporary(_))),
                    "{res:?}"
                ),
            }
            assert!(!agent.failed_capabilities.contains_key(&canister(i)));
        }
        assert_eq!(Canisters::count(&canisters.capability_lookups), 3);
    }

    /// Capabilities that couldn't be looked up (the lookup failed, or took longer
    /// than `CAPABILITY_LOOKUP_TIMEOUT`) aren't looked up again for a delivery for
    /// a while. A message that needs them gets a temporary error, not a bounce,
    /// and one that fits a single call is delivered. A delivery waits for them no
    /// longer than a recipient lookup does.
    #[tokio::test(start_paused = true)]
    async fn test_capabilities_that_couldnt_be_looked_up() {
        let canisters = Arc::new(Canisters::default());
        let agent = canisters_agent(&canisters);
        let (failing, hanging) = (canister(1), canister(2));
        canisters.set(failing, Behaviour::FailCapabilities);
        canisters.hang_capabilities(hanging);

        for canister_id in [failing, hanging] {
            for i in 0..2 {
                let start = tokio::time::Instant::now();
                let err = agent
                    .deliver_mail(test_meta(), Arc::new(message_for(canister_id)))
                    .await
                    .unwrap_err();
                assert!(
                    matches!(&err, DeliveryError::Temporary(v) if v.contains("could not be looked up")),
                    "{err:?}"
                );
                let waited = if canister_id == hanging && i == 0 {
                    CAPABILITY_LOOKUP_TIMEOUT
                } else {
                    Duration::ZERO
                };
                assert_eq!(start.elapsed(), waited);
            }

            let small = EmailMessage {
                rcpt_to: vec![email!(&format!("a@{canister_id}.icp0.io"))],
                ..big_message(1000)
            };
            agent
                .deliver_mail(test_meta(), Arc::new(small))
                .await
                .unwrap();
            assert_eq!(canisters.deliveries(canister_id).len(), 1);
        }
        assert_eq!(Canisters::count(&canisters.capability_lookups), 2);
    }

    /// Messages that fit a single call are delivered without their canisters'
    /// capabilities, which only decide how a bigger one is sent: deliveries to
    /// canisters whose capabilities aren't known (their lookup at RCPT TO was given
    /// up) make no capability query, so ones that hang hold up none of them. One
    /// that needs chunking looks them up.
    #[tokio::test(start_paused = true)]
    async fn test_message_that_fits_a_single_call_doesnt_look_up_capabilities() {
        let canisters = Arc::new(Canisters::default());
        let agent = canisters_agent(&canisters);
        for i in 1..=5 {
            canisters.hang_capabilities(canister(i));
        }

        let start = tokio::time::Instant::now();
        join_all((1..=5).map(|i| {
            let small = EmailMessage {
                rcpt_to: vec![email!(&format!("a@{}.icp0.io", canister(i)))],
                ..big_message(1000)
            };
            agent.deliver_mail(test_meta(), Arc::new(small))
        }))
        .await
        .into_iter()
        .for_each(|res| res.unwrap());
        assert_eq!(start.elapsed(), Duration::ZERO);
        for i in 1..=5 {
            assert_eq!(canisters.deliveries(canister(i)).len(), 1);
        }
        assert_eq!(Canisters::count(&canisters.capability_lookups), 0);

        let err = agent
            .deliver_mail(test_meta(), Arc::new(message_for(canister(1))))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Temporary(v) if v.contains("could not be looked up")),
            "{err:?}"
        );
        assert_eq!(start.elapsed(), CAPABILITY_LOOKUP_TIMEOUT);
        assert_eq!(Canisters::count(&canisters.capability_lookups), 1);
    }

    /// Custom domains that are known for one lookup only, their second one: as one
    /// that was added while its recipient waited for a lookup slot, and was removed
    /// again while the recipient was resolved
    #[derive(Debug)]
    struct FlappingDomains(Mutex<HashMap<FQDN, (Principal, usize)>>);

    impl LooksUpCustomDomain for FlappingDomains {
        fn lookup_custom_domain(&self, hostname: &fqdn::Fqdn) -> Option<Principal> {
            self.0
                .lock()
                .unwrap()
                .get_mut(hostname)
                .and_then(|(canister_id, lookups)| {
                    *lookups += 1;
                    (*lookups == 2).then_some(*canister_id)
                })
        }
    }

    /// A recipient whose destination changed while it was resolved (its custom
    /// domain was removed meanwhile) gets a temporary error: one accepted has the
    /// destination that it was validated for. So recipients whose custom domains
    /// came and went can't share a transaction without one.
    #[tokio::test]
    async fn test_recipient_routed_elsewhere_during_its_lookup_gets_a_temporary_error() {
        let canisters = Arc::new(Canisters::default());
        let domains = Arc::new(FlappingDomains(Mutex::new(HashMap::from_iter([
            (fqdn!("one.example"), (canister(7), 0)),
            (fqdn!("two.example"), (canister(8), 0)),
        ]))));
        let cfg = Arc::new(agent_session_config(canisters_agent_with(
            &canisters, domains,
        )));

        let (mut mta, session) = connect(&cfg, "1.1.1.1").await;
        assert!(mta.cmd("MAIL FROM:<jane@doe.com>").await.starts_with("250"));
        for rcpt in ["a@one.example", "b@two.example"] {
            let reply = mta.cmd(&format!("RCPT TO:<{rcpt}>")).await;
            assert!(reply.starts_with("451 4.4.3"), "{reply}");
            assert!(reply.contains("destination changed"), "{reply}");
        }
        assert_eq!(Canisters::count(&canisters.validations), 2);
        mta.cmd("QUIT").await;
        session.await.unwrap();
    }

    /// The same for one whose custom domain moves to another canister while it's
    /// validated: it's accepted where it goes then
    #[tokio::test(start_paused = true)]
    async fn test_recipient_moved_during_its_validation_gets_a_temporary_error() {
        let canisters = Arc::new(Canisters::default());
        let domains = Arc::new(MovingDomains::default());
        domains.set(CUSTOM_DOMAIN, canister(7));
        canisters.slow_validations.lock().unwrap().push(canister(7));
        let agent = canisters_agent_with(&canisters, domains.clone());
        let (from, rcpt) = (
            email!("jane@doe.com"),
            email!(&format!("a@{CUSTOM_DOMAIN}")),
        );
        let (res, ()) = tokio::join!(agent.resolve_recipient(&from, &rcpt), async {
            tokio::time::sleep(SLOW_VALIDATION / 2).await;
            domains.set(CUSTOM_DOMAIN, canister(8));
        });
        assert!(
            matches!(&res, Err(RecipientResolveError::Temporary(v)) if v.contains("destination changed")),
            "{res:?}"
        );

        assert_eq!(
            agent.resolve_recipient(&from, &rcpt).await.unwrap(),
            RecipientPolicy::AcceptFor(canister(8).to_text())
        );
    }

    /// Nor is one refused for good whose canister refused it, or whose canister's
    /// failure is cached, while its custom domain moved to another canister: it gets
    /// a temporary error, and the canister that it goes to then decides. One whose
    /// domain stays is refused.
    #[tokio::test(start_paused = true)]
    async fn test_recipient_moved_during_its_validation_is_not_refused() {
        let (from, rcpt) = (
            email!("jane@doe.com"),
            email!(&format!("a@{CUSTOM_DOMAIN}")),
        );

        for (behaviour, cached) in [
            (Behaviour::RefuseValidation(550), false),
            (Behaviour::RefuseValidation(554), false),
            (Behaviour::NoSmtp, false),
            // Its failure is cached, the domain moves while its SMTP canister is
            // looked up
            (Behaviour::SlowLookup(SLOW_LOOKUP), true),
        ] {
            for moves in [false, true] {
                let canisters = Arc::new(Canisters::default());
                let domains = Arc::new(MovingDomains::default());
                domains.set(CUSTOM_DOMAIN, canister(7));
                canisters.set(canister(7), behaviour);
                canisters.slow_validations.lock().unwrap().push(canister(7));
                let agent = canisters_agent_with(&canisters, domains.clone());
                if cached {
                    agent
                        .failed_validations
                        .insert(canister(7), FailedValidation::Unsupported);
                }

                let (res, ()) = tokio::join!(agent.resolve_recipient(&from, &rcpt), async {
                    if moves {
                        tokio::time::sleep(SLOW_VALIDATION / 2).await;
                        domains.set(CUSTOM_DOMAIN, canister(8));
                    }
                });

                if !moves {
                    assert!(
                        matches!(
                            &res,
                            Err(RecipientResolveError::UnknownRecipient
                                | RecipientResolveError::Permanent(_))
                        ),
                        "{behaviour:?}: {res:?}"
                    );
                    continue;
                }
                assert!(
                    matches!(&res, Err(RecipientResolveError::Temporary(v)) if v.contains("destination changed")),
                    "{behaviour:?}: {res:?}"
                );
                assert_eq!(
                    agent.resolve_recipient(&from, &rcpt).await.unwrap(),
                    RecipientPolicy::AcceptFor(canister(8).to_text())
                );
            }
        }
    }

    /// The same for one whose canister's SMTP canister changes while it's validated
    /// (the cached one expires, another lookup finds a new one): it gets a temporary
    /// error, and the new one decides. What the old one answered stands if it's
    /// still cached, or if nothing is (it expired, and wasn't looked up since).
    #[tokio::test(start_paused = true)]
    async fn test_recipient_whose_smtp_canister_changed_during_its_validation_is_not_refused() {
        let (from, rcpt) = (
            email!("jane@doe.com"),
            email!(&format!("a@{}.icp0.io", canister(7))),
        );
        let (old, new) = (canister(9), canister(10));

        for behaviour in [
            Behaviour::Accept,
            Behaviour::RefuseValidation(550),
            Behaviour::RefuseValidation(554),
            Behaviour::NoSmtp,
        ] {
            // Whether the cached SMTP canister expires, and whether a new one is
            // looked up then
            for (expires, changes) in [(false, false), (true, false), (true, true)] {
                let canisters = Arc::new(Canisters::default());
                canisters.delegate(canister(7), Some(old));
                canisters.set(old, behaviour);
                canisters.slow_validations.lock().unwrap().push(old);
                let agent = canisters_agent(&canisters);

                let (res, ()) = tokio::join!(agent.resolve_recipient(&from, &rcpt), async {
                    tokio::time::sleep(SLOW_VALIDATION / 2).await;
                    if expires {
                        agent.smtp_canister_id_cache.invalidate(&canister(7));
                    }
                    if changes {
                        canisters.delegate(canister(7), Some(new));
                        assert_eq!(agent.resolve_smtp_canister_id(canister(7)).await.0, new);
                    }
                });

                if !changes {
                    match behaviour {
                        Behaviour::Accept => assert_eq!(
                            res.unwrap(),
                            RecipientPolicy::AcceptFor(old.to_text()),
                            "{behaviour:?}, expires: {expires}"
                        ),
                        _ => assert!(
                            matches!(
                                &res,
                                Err(RecipientResolveError::UnknownRecipient
                                    | RecipientResolveError::Permanent(_))
                            ),
                            "{behaviour:?}, expires: {expires}: {res:?}"
                        ),
                    }
                    continue;
                }
                assert!(
                    matches!(&res, Err(RecipientResolveError::Temporary(v)) if v.contains("destination changed")),
                    "{behaviour:?}: {res:?}"
                );
                assert_eq!(
                    agent.resolve_recipient(&from, &rcpt).await.unwrap(),
                    RecipientPolicy::AcceptFor(new.to_text())
                );
            }
        }
    }

    /// Recipients accepted for one canister one of which has no destination when
    /// the message is delivered (its custom domain was removed meanwhile) get it
    /// delivered to none of them, with a temporary error: the sender's next attempt
    /// refuses that one at RCPT TO, and the others get it then. A caller of the
    /// agent without a session still gets a permanent error for it.
    #[tokio::test]
    async fn test_recipients_whose_domain_is_gone_after_rcpt_to_get_a_temporary_error() {
        let canisters = Arc::new(Canisters::default());
        let domains = Arc::new(MovingDomains::default());
        domains.set(CUSTOM_DOMAIN, canister(7));
        let cfg = Arc::new(agent_session_config(canisters_agent_with(
            &canisters,
            domains.clone(),
        )));
        let (a, b) = (
            format!("a@{CUSTOM_DOMAIN}"),
            format!("b@{}.icp0.io", canister(7)),
        );

        let (mut mta, session) = connect(&cfg, "1.1.1.1").await;
        assert!(mta.cmd("MAIL FROM:<jane@doe.com>").await.starts_with("250"));
        for rcpt in [&a, &b] {
            let reply = mta.cmd(&format!("RCPT TO:<{rcpt}>")).await;
            assert!(reply.starts_with("250"), "{reply}");
        }

        // The custom domain is removed before the message is sent
        domains.remove(CUSTOM_DOMAIN);
        assert!(mta.cmd("DATA").await.starts_with("354"));
        let reply = mta.cmd(&format!("{BODY}\r\n.")).await;
        assert!(reply.starts_with("450 4.5.0"), "{reply}");
        assert!(reply.contains("destination changed"), "{reply}");
        mta.cmd("QUIT").await;
        session.await.unwrap();
        assert!(canisters.deliveries(canister(7)).is_empty());

        // The next attempt
        let (replies, data) = send(&cfg, "1.1.1.1", &[a.clone(), b], BODY).await;
        assert!(replies[0].starts_with("550 5.1.1"), "{replies:?}");
        assert!(replies[1].starts_with("250"), "{replies:?}");
        assert!(data.unwrap().starts_with("250"));
        assert_eq!(canisters.deliveries(canister(7)).len(), 1);

        // Without a session
        let message = EmailMessage {
            rcpt_to: vec![email!(&a)],
            ..big_message(1000)
        };
        let err = canisters_agent_with(&canisters, domains)
            .deliver_mail(test_meta(), Arc::new(message))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DeliveryError::Permanent(v) if v == "Unknown domain"),
            "{err:?}"
        );
    }

    /// Recipients accepted for one canister that go to several when the message is
    /// delivered (a custom domain moved to another canister meanwhile) get it
    /// delivered to none of them, so that one canister's outcome can't be
    /// another's. The sender's next attempt splits them up as they go then.
    #[tokio::test]
    async fn test_recipients_routed_elsewhere_after_rcpt_to_get_nothing() {
        let canisters = Arc::new(Canisters::default());
        let domains = Arc::new(MovingDomains::default());
        domains.set(CUSTOM_DOMAIN, canister(7));
        let cfg = Arc::new(agent_session_config(canisters_agent_with(
            &canisters,
            domains.clone(),
        )));
        let (a, b) = (
            format!("a@{CUSTOM_DOMAIN}"),
            format!("b@{}.icp0.io", canister(7)),
        );

        let (mut mta, session) = connect(&cfg, "1.1.1.1").await;
        assert!(mta.cmd("MAIL FROM:<jane@doe.com>").await.starts_with("250"));
        for rcpt in [&a, &b] {
            let reply = mta.cmd(&format!("RCPT TO:<{rcpt}>")).await;
            assert!(reply.starts_with("250"), "{reply}");
        }

        // The custom domain moves to another canister before the message is sent
        domains.set(CUSTOM_DOMAIN, canister(8));
        assert!(mta.cmd("DATA").await.starts_with("354"));
        let reply = mta.cmd(&format!("{BODY}\r\n.")).await;
        assert!(reply.starts_with("450 4.5.0"), "{reply}");
        assert!(reply.contains("destination changed"), "{reply}");
        mta.cmd("QUIT").await;
        session.await.unwrap();
        assert!(canisters.deliveries(canister(7)).is_empty());
        assert!(canisters.deliveries(canister(8)).is_empty());

        // The next attempt
        let (replies, data) = send(&cfg, "1.1.1.1", &[a, b], BODY).await;
        assert!(replies[0].starts_with("250"), "{replies:?}");
        assert!(replies[1].starts_with("452 4.5.3"), "{replies:?}");
        assert!(data.unwrap().starts_with("250"));
        assert_eq!(canisters.deliveries(canister(8)).len(), 1);
        assert!(canisters.deliveries(canister(7)).is_empty());

        // A caller of the agent without a session may still send a message to
        // several canisters
        let message = EmailMessage {
            rcpt_to: vec![
                email!(&format!("a@{}.icp0.io", canister(7))),
                email!(&format!("a@{}.icp0.io", canister(9))),
            ],
            ..big_message(1000)
        };
        let agent = canisters_agent(&canisters);
        agent
            .deliver_mail(test_meta(), Arc::new(message))
            .await
            .unwrap();
        assert_eq!(canisters.deliveries(canister(7)).len(), 1);
        assert_eq!(canisters.deliveries(canister(9)).len(), 1);
    }

    /// The same when all of them move to another canister together (their custom
    /// domain did): they still go to one, but not to the one that validated them.
    /// The sender's next attempt has them validated by the new one.
    #[tokio::test]
    async fn test_recipients_moved_together_after_rcpt_to_get_nothing() {
        let canisters = Arc::new(Canisters::default());
        let domains = Arc::new(MovingDomains::default());
        domains.set(CUSTOM_DOMAIN, canister(7));
        let cfg = Arc::new(agent_session_config(canisters_agent_with(
            &canisters,
            domains.clone(),
        )));
        let rcpts = [format!("a@{CUSTOM_DOMAIN}"), format!("b@{CUSTOM_DOMAIN}")];

        let (mut mta, session) = connect(&cfg, "1.1.1.1").await;
        assert!(mta.cmd("MAIL FROM:<jane@doe.com>").await.starts_with("250"));
        for rcpt in &rcpts {
            let reply = mta.cmd(&format!("RCPT TO:<{rcpt}>")).await;
            assert!(reply.starts_with("250"), "{reply}");
        }
        assert_eq!(Canisters::count(&canisters.validations), 2);

        // The custom domain moves to another canister before the message is sent
        domains.set(CUSTOM_DOMAIN, canister(8));
        assert!(mta.cmd("DATA").await.starts_with("354"));
        let reply = mta.cmd(&format!("{BODY}\r\n.")).await;
        assert!(reply.starts_with("450 4.5.0"), "{reply}");
        assert!(reply.contains("destination changed"), "{reply}");
        mta.cmd("QUIT").await;
        session.await.unwrap();
        assert!(canisters.deliveries(canister(7)).is_empty());
        assert!(canisters.deliveries(canister(8)).is_empty());

        // The next attempt
        let (replies, data) = send(&cfg, "1.1.1.1", &rcpts, BODY).await;
        assert!(replies.iter().all(|x| x.starts_with("250")), "{replies:?}");
        assert!(data.unwrap().starts_with("250"));
        assert_eq!(Canisters::count(&canisters.validations), 4);
        assert_eq!(canisters.deliveries(canister(8)).len(), 1);
        assert!(canisters.deliveries(canister(7)).is_empty());
    }

    /// Recipients accepted for the SMTP canister that their canister delegates to
    /// get nothing if it delegates to another one when the message is delivered (or
    /// to none, e.g. the lookup failed): its SMTP canister id expired from the cache
    /// and was looked up again. The sender's next attempt has them validated and
    /// delivered by the new one.
    #[tokio::test]
    async fn test_recipients_whose_smtp_canister_changed_after_rcpt_to_get_nothing() {
        let canisters = Arc::new(Canisters::default());
        let agent = Arc::new(canisters_agent(&canisters));
        let cfg = Arc::new(agent_session_config_arc(agent.clone()));
        let old = canister(11);

        for (app, new) in [(canister(1), Some(canister(12))), (canister(2), None)] {
            canisters.delegate(app, Some(old));
            let rcpts = [format!("a@{app}.icp0.io"), format!("b@{app}.icp0.io")];

            let (mut mta, session) = connect(&cfg, "1.1.1.1").await;
            assert!(mta.cmd("MAIL FROM:<jane@doe.com>").await.starts_with("250"));
            for rcpt in &rcpts {
                let reply = mta.cmd(&format!("RCPT TO:<{rcpt}>")).await;
                assert!(reply.starts_with("250"), "{reply}");
            }

            // Its SMTP canister changes, and the cached one expires before the
            // message is sent
            canisters.delegate(app, new);
            agent.smtp_canister_id_cache.invalidate(&app);
            assert!(mta.cmd("DATA").await.starts_with("354"));
            let reply = mta.cmd(&format!("{BODY}\r\n.")).await;
            assert!(reply.starts_with("450 4.5.0"), "{reply}");
            assert!(reply.contains("destination changed"), "{reply}");
            mta.cmd("QUIT").await;
            session.await.unwrap();
            let new = new.unwrap_or(app);
            assert!(canisters.deliveries(old).is_empty());
            assert!(canisters.deliveries(new).is_empty());

            // The next attempt
            let validations = Canisters::count(&canisters.validations);
            let (replies, data) = send(&cfg, "1.1.1.1", &rcpts, BODY).await;
            assert!(replies.iter().all(|x| x.starts_with("250")), "{replies:?}");
            assert!(data.unwrap().starts_with("250"));
            assert_eq!(Canisters::count(&canisters.validations), validations + 2);
            assert_eq!(canisters.deliveries(new).len(), 1);
            assert!(canisters.deliveries(old).is_empty());
        }
    }

    /// Recipients of canisters that delegate to one SMTP canister share a
    /// transaction: they're delivered to it in one call, of which a canister that
    /// deduplicates messages by their `Message-ID` would otherwise drop the second.
    /// Those of another SMTP canister are deferred, once their own is known (cached)
    /// without a lookup.
    #[tokio::test]
    async fn test_canisters_sharing_an_smtp_canister_share_a_transaction() {
        let canisters = Arc::new(Canisters::default());
        let (one, two, other, smtp) = (canister(1), canister(2), canister(3), canister(11));
        canisters.delegate(one, Some(smtp));
        canisters.delegate(two, Some(smtp));
        let cfg = Arc::new(agent_session_config(canisters_agent(&canisters)));
        let (a, b, c) = (
            format!("a@{one}.icp0.io"),
            format!("b@{two}.icp0.io"),
            format!("c@{other}.icp0.io"),
        );

        let (replies, data) = send(&cfg, "1.1.1.1", &[a.clone(), b.clone(), c.clone()], BODY).await;
        assert!(replies[0].starts_with("250"), "{replies:?}");
        assert!(replies[1].starts_with("250"), "{replies:?}");
        assert!(replies[2].starts_with("452 4.5.3"), "{replies:?}");
        assert!(data.unwrap().starts_with("250"));
        assert_eq!(canisters.deliveries(smtp).len(), 1);
        assert_eq!(canisters.stored(smtp), 1);
        assert_eq!(Canisters::count(&canisters.validations), 3);

        let (replies, data) = send(&cfg, "1.1.1.1", &[c, b, a], BODY).await;
        assert!(replies[0].starts_with("250"), "{replies:?}");
        assert!(replies[1].starts_with("452 4.5.3"), "{replies:?}");
        assert!(replies[2].starts_with("452 4.5.3"), "{replies:?}");
        assert!(data.unwrap().starts_with("250"));
        assert_eq!(canisters.deliveries(other).len(), 1);
        assert_eq!(Canisters::count(&canisters.validations), 4);
    }

    /// Has the agent resolve every recipient, and expands `list@...` with `extra`
    /// afterwards, an address whose SMTP canister isn't cached then: a resolver
    /// that names no destination for an address of an expansion
    #[derive(Debug)]
    struct ExpandingResolver {
        agent: Arc<IcSmtpDeliveryAgent>,
        extra: EmailAddress,
    }

    #[async_trait]
    impl ResolvesRecipient for ExpandingResolver {
        async fn resolve_recipient(
            &self,
            from: &EmailAddress,
            rcpt: &EmailAddress,
        ) -> Result<RecipientPolicy, RecipientResolveError> {
            let res = self.agent.resolve_recipient(from, rcpt).await?;
            Ok(if rcpt.local() == "list" {
                RecipientPolicy::Expand(vec![self.extra.clone()])
            } else {
                res
            })
        }

        fn recipient_destination(&self, rcpt: &EmailAddress) -> Option<String> {
            self.agent.recipient_destination(rcpt)
        }
    }

    /// An address of an expansion whose destination isn't known at RCPT TO is
    /// taken to go to the transaction's. If it goes to another SMTP canister, the
    /// message is delivered to none, with a temporary error. The sender's next
    /// attempt has the expansion refused, as its destinations are known then.
    #[tokio::test]
    async fn test_expansion_to_another_smtp_canister_is_delivered_to_none() {
        let canisters = Arc::new(Canisters::default());
        let agent = Arc::new(canisters_agent(&canisters));
        let (one, two) = (canister(1), canister(2));
        let mut cfg = agent_session_config_arc(agent.clone());
        cfg.recipient_resolver = Arc::new(ExpandingResolver {
            agent,
            extra: email!(&format!("b@{two}.icp0.io")),
        });
        let cfg = Arc::new(cfg);
        let rcpts = [format!("a@{one}.icp0.io"), format!("list@{one}.icp0.io")];

        let (replies, data) = send(&cfg, "1.1.1.1", &rcpts, BODY).await;
        assert!(replies.iter().all(|x| x.starts_with("250")), "{replies:?}");
        let data = data.unwrap();
        assert!(data.starts_with("450 4.5.0"), "{data}");
        assert!(data.contains("destination changed"), "{data}");
        assert!(canisters.deliveries(one).is_empty());
        assert!(canisters.deliveries(two).is_empty());

        // The next attempt
        let (replies, data) = send(&cfg, "1.1.1.1", &rcpts, BODY).await;
        assert!(replies[0].starts_with("250"), "{replies:?}");
        assert!(replies[1].starts_with("550 5.5.3"), "{replies:?}");
        assert!(data.unwrap().starts_with("250"));
        assert_eq!(canisters.deliveries(one).len(), 1);
        assert!(canisters.deliveries(two).is_empty());
    }

    fn net(v: &str) -> IpAddr {
        network_key(v.parse().unwrap())
    }

    /// Limits the ingress size so that `small_message(.., true)` needs chunking,
    /// with as little work for it as can be: these tests depend on the time calls take
    fn small_ingress(cfg: IcSmtpUploadConfig) -> IcSmtpUploadConfig {
        IcSmtpUploadConfig {
            max_ingress_size: 64 * 1024,
            chunk_size: 16 * 1024,
            max_inflight_bytes: 64 * 1024,
            ..cfg
        }
    }

    /// A message for the canister with a distinct id: chunked or single-shot
    /// with `small_ingress()`
    fn small_message(canister_id: Principal, chunked: bool, id: usize) -> EmailMessage {
        EmailMessage {
            id: Uuid::from_u128(id as u128 + 1),
            rcpt_to: vec![email!(&format!("a@{canister_id}.icp0.io"))],
            ..big_message(if chunked { 70_000 } else { 1000 })
        }
    }

    /// A call that wastes time is charged to the network that made the canister's
    /// load at any time while it was in flight: more than one delivery making
    /// calls to it, and more than half of them (if several networks did, the one
    /// that had the most). Then only that network is refused, also for the slow
    /// calls of the others. Otherwise, with the load of a single delivery, however
    /// many calls it makes, or of several networks, the canister is refused for
    /// everyone.
    #[test]
    fn test_wasted_call_time_is_charged_to_who_made_the_load() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_secs(20),
            stall_penalty: Duration::from_secs(300),
            ..Default::default()
        };
        let stalled = StalledCanisters::new(&cfg, 10);
        let (a, b) = (net("10.0.0.1"), net("2001:db8::1"));
        let timeout = || Err::<(), _>(IcSmtpDeliveryAgentError::Timeout);
        let call_of =
            |delivery| ChargedCall::new(&stalled, delivery, Instant::now(), cfg.call_timeout / 4);
        // A call of a new delivery from the network
        let call = |canister_id, network| call_of(stalled.delivery(canister_id, network));
        // Another delivery from the network makes a call meanwhile
        let load = |canister_id, network| stalled.in_flight(stalled.delivery(canister_id, network));
        let refused = |canister_id| {
            [None, Some(a), Some(b)].map(|x| {
                stalled.cache.run_pending_tasks();
                stalled.networks.run_pending_tasks();
                stalled.refuses(canister_id, x)
            })
        };
        // Refused for everyone: the networks are refused, too
        let everyone = [true, true, true];

        // A single delivery
        call(canister(1), a).finish(&timeout());
        assert_eq!(refused(canister(1)), everyone);

        // A single delivery, however many of its calls are in flight: its chunks,
        // its abort
        let d = stalled.delivery(canister(2), a);
        let l = [stalled.in_flight(d), stalled.in_flight(d)];
        call_of(d).finish(&timeout());
        assert_eq!(refused(canister(2)), everyone);
        drop(l);

        // More than half, from one network: also the other's call is charged to it
        let l = [load(canister(3), a), load(canister(3), a)];
        call(canister(3), b).finish(&timeout());
        assert_eq!(refused(canister(3)), [false, true, false]);
        drop(l);

        // Half of them isn't more than half
        let l = [
            load(canister(4), a),
            load(canister(4), a),
            load(canister(4), b),
        ];
        call(canister(4), b).finish(&timeout());
        assert_eq!(refused(canister(4)), everyone);
        drop(l);

        // The load when the call started, if it's over when it ends
        let l = [load(canister(5), b), load(canister(5), b)];
        let c = call(canister(5), a);
        drop(l);
        c.finish(&timeout());
        assert_eq!(refused(canister(5)), [false, false, true]);

        // The load when it ends, if it started without
        let c = call(canister(6), a);
        let l = [load(canister(6), a), load(canister(6), a)];
        c.finish(&timeout());
        assert_eq!(refused(canister(6)), [false, true, false]);
        drop(l);

        // The time wasted adds up for the network & the canister apart
        let l = load(canister(7), a);
        let wasted = Duration::from_secs(12);
        let c = ChargedCall::new(
            &stalled,
            stalled.delivery(canister(7), a),
            Instant::now()
                .checked_sub(wasted + cfg.call_timeout / 4)
                .unwrap(),
            cfg.call_timeout / 4,
        );
        c.finish(&Ok(()));
        stalled.charge(canister(7), None, wasted);
        assert_eq!(refused(canister(7)), [false, false, false]);
        stalled.charge(canister(7), Some(a), wasted);
        assert_eq!(refused(canister(7)), [false, true, false]);
        drop(l);

        // The load made while it was in flight, whatever order the calls end in:
        // the first of two calls of one network ends last
        let c1 = call(canister(8), a);
        let c2 = call(canister(8), a);
        c2.finish(&Ok(()));
        c1.finish(&timeout());
        assert_eq!(refused(canister(8)), [false, true, false]);

        // Also the load made only between its start and its end. If several
        // networks had more than half of the deliveries meanwhile, the one that
        // had the most: `a` with all three, before `b` with two of three
        let c = call(canister(9), a);
        drop([load(canister(9), a), load(canister(9), a)]);
        let l = [load(canister(9), b), load(canister(9), b)];
        drop(l);
        let l = load(canister(9), b);
        c.finish(&timeout());
        assert_eq!(refused(canister(9)), [false, true, false]);
        drop(l);

        // Nothing is left of the load once the calls are over
        assert!(stalled.load.lock().unwrap().is_empty());
    }

    /// Canisters that answer every call just inside half of the call timeout (free
    /// of charge before) stop holding the shared slots after a few calls, on both
    /// paths, whether many clients of one network deliver to them, or clients of
    /// many networks: their deliveries are refused. With one call to a canister in
    /// flight at a time, that's for everyone. One answering in an ordinary time,
    /// which the same clients deliver to as much, is not refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_canisters_answering_within_half_the_call_timeout_stop_holding_the_slots() {
        const ROUNDS: usize = 12;
        let cfg = small_ingress(IcSmtpUploadConfig {
            global_concurrency: 8,
            // A single delivery making calls to a canister at a time: it's slow
            // for everyone, whoever delivers to it, see the tests of `InFlight::blame()`
            canister_concurrency: 1,
            client_concurrency: 2,
            network_concurrency: 4,
            call_timeout: Duration::from_secs(1),
            delivery_timeout: Duration::from_secs(60),
            ..test_upload_cfg()
        });
        let slow = (1..=4).map(canister).collect::<Vec<_>>();
        let ordinary = canister(5);
        let one_network = net("2001:db8:1::1");

        let scenario = |chunked: bool, from_one_network: bool| {
            let (cfg, slow) = (cfg.clone(), slow.clone());

            async move {
                let exec = Arc::new(ChunkingExecutor {
                    caps: ChunkingExecutor::chunking_caps(),
                    // Just inside half of the call timeout, and well inside a quarter
                    delays: slow
                        .iter()
                        .map(|&x| (x, Duration::from_millis(480)))
                        .chain([(ordinary, Duration::from_millis(50))])
                        .collect(),
                    ..Default::default()
                });
                let agent = Arc::new(create_chunking_agent(exec.clone(), cfg.clone()));

                // A new client for each delivery: of the network, or with a network of its own
                let mut deliveries = vec![];
                for round in 0..ROUNDS {
                    for (i, &canister_id) in slow.iter().chain([&ordinary]).enumerate() {
                        let ip = if from_one_network {
                            format!("2001:db8:1:{}::1", round * 8 + i)
                        } else {
                            format!("10.{round}.{i}.1")
                        };
                        let message = small_message(canister_id, chunked, round * 8 + i);

                        let agent = agent.clone();
                        deliveries.push((
                            canister_id,
                            tokio::spawn(async move {
                                agent.deliver_mail(meta_from(&ip), Arc::new(message)).await
                            }),
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }

                let mut done = HashMap::<Principal, usize>::default();
                for (canister_id, v) in deliveries {
                    match v.await.unwrap() {
                        Ok(()) => *done.entry(canister_id).or_default() += 1,
                        Err(e) => assert!(
                            matches!(&e, DeliveryError::Temporary(v) if v.contains("did not answer delivery calls in time")),
                            "{e:?}"
                        ),
                    }
                }

                let label = format!("chunked: {chunked}, one network: {from_one_network}");
                assert_eq!(done.get(&ordinary), Some(&ROUNDS), "{label}");
                assert!(!agent.stalled_canisters.refuses(ordinary, Some(one_network)));

                for &x in &slow {
                    // A few deliveries, as many calls as wasting the call timeout takes
                    let done = done.get(&x).copied().unwrap_or(0);
                    assert!(done <= if chunked { 1 } else { 8 }, "{label}: {done}");
                    assert!(agent.stalled_canisters.refuses(x, None), "{label}");
                }

                assert_eq!(agent.single_shot.slots.available(), cfg.global_concurrency);
                assert_eq!(agent.uploads.slots.available(), cfg.global_concurrency);
            }
        };

        let scenarios = [(false, true), (false, false), (true, true), (true, false)]
            .map(|(chunked, from_one_network)| tokio::spawn(scenario(chunked, from_one_network)));
        for v in scenarios {
            v.await.unwrap();
        }
    }

    /// The clients of a network, however many, only get the network's share of the
    /// slots, and the networks of an IPv6 /32 the /32's. Many IPv6 /64s of one /48
    /// (and the addresses of an IPv4 /24, and many /48s of one /32 besides) deliver
    /// to many canisters that answer slowly, but not so slowly as to be refused, and
    /// have many more deliveries waiting: another client's delivery gets one of the
    /// next slots that free up and is done well inside the delivery timeout, on both
    /// paths. Without the network's share, with the slots handed out first come,
    /// first served, it would wait for most of the others' calls. Without the
    /// /32's, for a call of each of its /48s. The same when many /48s of /32s that
    /// hold all of the slots between them make the load: without the /32s' turns,
    /// as their slots free up, it would wait for a call of each of their /48s.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_networks_with_many_clients_dont_hold_up_other_deliveries() {
        let cfg = small_ingress(IcSmtpUploadConfig {
            global_concurrency: 4,
            canister_concurrency: 2,
            client_concurrency: 2,
            network_concurrency: 2,
            prefix_concurrency: 2,
            call_timeout: Duration::from_secs(2),
            delivery_timeout: Duration::from_secs(10),
            ..test_upload_cfg()
        });
        let delay = Duration::from_millis(400);
        let slow = (1..=40).map(canister).collect::<Vec<_>>();
        let healthy = principal!("gjxif-ryaaa-aaaad-ae4ka-cai");

        let scenario = |chunked: bool, only_prefixes: bool| {
            let (cfg, slow) = (cfg.clone(), slow.clone());

            async move {
                let exec = Arc::new(ChunkingExecutor {
                    caps: ChunkingExecutor::chunking_caps(),
                    delays: slow.iter().map(|&x| (x, delay)).collect(),
                    ..Default::default()
                });
                let agent = Arc::new(create_chunking_agent(exec.clone(), cfg.clone()));

                let slots = if chunked {
                    &agent.uploads.slots
                } else {
                    &agent.single_shot.slots
                };

                let busy = slow
                    .iter()
                    .enumerate()
                    .flat_map(|(i, &canister_id)| {
                        let ips = if only_prefixes {
                            vec![format!("3fff:0:{i}::1"), format!("3ffe:0:{i}::1")]
                        } else {
                            vec![
                                format!("2001:db8:1:{i}::1"),
                                format!("10.1.1.{i}"),
                                format!("3fff:0:{i}::1"),
                            ]
                        };
                        ips.into_iter().map(move |ip| (ip, canister_id))
                    })
                    .enumerate()
                    .map(|(n, (ip, canister_id))| {
                        let agent = agent.clone();
                        let message = small_message(canister_id, chunked, n);
                        tokio::spawn(async move {
                            agent.deliver_mail(meta_from(&ip), Arc::new(message)).await
                        })
                    })
                    .collect::<Vec<_>>();

                // They take all of the slots, the others wait
                async {
                    while slots.available() > 0 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
                .timeout(Duration::from_secs(5))
                .await
                .unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;

                let start = Instant::now();
                agent
                    .deliver_mail(
                        meta_from("192.0.2.1"),
                        Arc::new(small_message(healthy, chunked, 1000)),
                    )
                    .await
                    .unwrap();
                let elapsed = start.elapsed();

                // The networks never hold more than their share, nor the /32
                assert!(slots.held(net("2001:db8:1::1")) <= cfg.network_concurrency);
                assert!(slots.held(net("10.1.1.1")) <= cfg.network_concurrency);
                assert!(slots.held_in_prefix(net("3fff::1")) <= cfg.prefix_concurrency);
                assert!(slots.held_in_prefix(net("3ffe::1")) <= cfg.prefix_concurrency);
                assert!(busy.iter().any(|v| !v.is_finished()));
                for v in busy {
                    v.abort();
                }

                elapsed
            }
        };

        let scenarios = [(false, false), (true, false), (false, true), (true, true)]
            .map(|(chunked, only_prefixes)| tokio::spawn(scenario(chunked, only_prefixes)));
        let mut elapsed = vec![];
        for v in scenarios {
            elapsed.push(v.await.unwrap());
        }
        // A slot frees up within a call's time, the chunked one needs 3 turns of
        // two chunks, all in a few of the calls' time rather than 80 of them
        for v in elapsed.chunks(2) {
            assert!(v[0] < 3 * delay, "{elapsed:?}");
            assert!(v[1] < 6 * delay, "{elapsed:?}");
        }
    }

    /// However small the messages, the single-shot calls in flight are bounded per
    /// client and per canister: many sessions of one client delivering to one
    /// canister at once make only the client's share of calls to it, those of many
    /// clients the canister's share. The others wait, and those that don't get a
    /// call by the delivery timeout are deferred.
    #[tokio::test]
    async fn test_single_shot_calls_are_bounded_per_client_and_canister() {
        let cfg = IcSmtpUploadConfig {
            global_concurrency: 8,
            canister_concurrency: 3,
            client_concurrency: 2,
            delivery_timeout: Duration::from_millis(700),
            ..test_upload_cfg()
        };
        let target = canister(1);
        let message = Arc::new(EmailMessage {
            rcpt_to: vec![email!(&format!("a@{target}.icp0.io"))],
            ..big_message(10)
        });

        for (clients, limit) in [(1, cfg.client_concurrency), (30, cfg.canister_concurrency)] {
            let exec = Arc::new(ChunkingExecutor {
                delays: HashMap::from_iter([(target, Duration::from_millis(100))]),
                ..Default::default()
            });
            let agent = Arc::new(create_chunking_agent(exec.clone(), cfg.clone()));

            let res = join_all((0..30).map(|i| {
                let (agent, message) = (agent.clone(), message.clone());
                async move {
                    agent
                        .deliver_mail(meta_from(&format!("10.{}.0.1", i % clients)), message)
                        .await
                }
            }))
            .await;

            assert_eq!(exec.in_flight(target).1, limit, "{clients}");
            let delivered = res.iter().filter(|x| x.is_ok()).count();
            assert!((limit..30).contains(&delivered), "{clients}: {delivered}");
            for r in res.iter().filter(|x| x.is_err()) {
                assert!(
                    matches!(r, Err(DeliveryError::Temporary(v)) if v.starts_with("delivery timed out")),
                    "{r:?}"
                );
            }

            assert_eq!(exec.single_shot.lock().unwrap().len(), delivered);
        }
    }

    /// A burst of deliveries from one network that makes the canister's calls time
    /// out gets only that network refused for it: once the burst is over, a
    /// delivery from another network is made as usual, without waiting for the
    /// penalty, while the burst's network is refused at the end of DATA. A canister
    /// that lets a call time out without such a load is slow for everyone: it's
    /// refused all deliveries, its recipients are deferred at RCPT TO.
    #[tokio::test(start_paused = true)]
    async fn test_burst_from_one_network_gets_only_that_network_refused() {
        let canisters = Arc::new(Canisters::default());
        let agent = Arc::new(canisters_agent(&canisters));
        let mut cfg = SessionConfig::new("test", 4096);
        cfg.recipient_resolver = agent.clone();
        cfg.delivery_agent = agent.clone();
        let cfg = Arc::new(cfg);

        let victim = canister(1);
        let rcpt = vec![format!("a@{victim}.icp0.io")];

        // Its calls don't get answered while the burst lasts
        canisters.set(victim, Behaviour::HangDelivery);
        let burst = join_all((0..6).map(|_| send(&cfg, "10.0.0.1", &rcpt, BODY))).await;
        for (replies, data) in &burst {
            assert!(replies[0].starts_with("250"), "{burst:?}");
            assert!(data.as_ref().unwrap().starts_with("450"), "{burst:?}");
        }
        // The canister's share of the calls was made, the others were refused
        assert_eq!(canisters.deliveries(victim).len(), 4);
        assert!(
            agent
                .stalled_canisters
                .refuses(victim, Some(net("10.0.0.1")))
        );
        assert!(!agent.stalled_canisters.refuses(victim, None));

        // Another network's delivery is made right after
        canisters.set(victim, Behaviour::Accept);
        let (replies, data) = send(&cfg, "10.0.1.1", &rcpt, BODY).await;
        assert!(replies[0].starts_with("250"), "{replies:?}");
        assert!(data.unwrap().starts_with("250"));
        assert_eq!(canisters.deliveries(victim).len(), 5);
        assert_eq!(canisters.stored(victim), 1);

        // The burst's network is refused, before any call
        let (replies, data) = send(&cfg, "10.0.0.2", &rcpt, BODY).await;
        assert!(replies[0].starts_with("250"), "{replies:?}");
        let data = data.unwrap();
        assert!(
            data.starts_with("450") && data.contains("recently did not answer"),
            "{data}"
        );
        assert_eq!(canisters.deliveries(victim).len(), 5);

        // A canister slow with a single delivery is slow for everyone
        let other = canister(2);
        let rcpt = vec![format!("a@{other}.icp0.io")];
        canisters.set(other, Behaviour::HangDelivery);
        let (_, data) = send(&cfg, "10.0.2.1", &rcpt, BODY).await;
        assert!(data.unwrap().starts_with("450"));
        let (replies, data) = send(&cfg, "10.0.3.1", &rcpt, BODY).await;
        assert!(
            replies[0].starts_with("451") && replies[0].contains("recently did not answer"),
            "{replies:?}"
        );
        assert_eq!(data, None);
        assert_eq!(canisters.deliveries(other).len(), 1);
    }

    /// A message from `big_message()` to the canister, with a distinct id
    fn message_to(canister_id: Principal, id: u128) -> Arc<EmailMessage> {
        Arc::new(EmailMessage {
            id: Uuid::from_u128(id),
            rcpt_to: vec![email!(&format!("a@{canister_id}.icp0.io"))],
            ..big_message(10)
        })
    }

    /// Only the deliveries making calls to a canister are its load. More deliveries
    /// of a network than another's calls wait for the slots that these hold: when
    /// the calls time out, only the network that made them is refused, and the
    /// waiting deliveries are made.
    #[tokio::test(start_paused = true)]
    async fn test_deliveries_waiting_for_the_slots_are_no_load() {
        let canisters = Arc::new(Canisters::default());
        let agent = Arc::new(canisters_agent(&canisters));
        let target = canister(1);
        let (calling, waiting) = ("10.0.0.1", "10.0.1.1");
        let deliver = |ip: &'static str, id: u128| {
            let agent = agent.clone();
            tokio::spawn(async move {
                agent
                    .deliver_mail(meta_from(ip), message_to(target, id))
                    .await
            })
        };

        // A network's calls take all of the canister's slots, and get no answer
        canisters.set(target, Behaviour::HangDelivery);
        let calls = (0..4).map(|i| deliver(calling, i)).collect::<Vec<_>>();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(canisters.deliveries(target).len(), 4);
        assert_eq!(agent.single_shot.slots.held_by(target), 4);

        // More of another network's deliveries wait for them
        canisters.set(target, Behaviour::Accept);
        let queued = (4..9).map(|i| deliver(waiting, i)).collect::<Vec<_>>();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(canisters.deliveries(target).len(), 4);

        for v in calls {
            assert!(v.await.unwrap().is_err());
        }
        for v in queued {
            v.await.unwrap().unwrap();
        }
        assert_eq!(canisters.stored(target), 5);

        let stalled = &agent.stalled_canisters;
        assert!(stalled.refuses(target, Some(net(calling))));
        assert!(!stalled.refuses(target, Some(net(waiting))));
        assert!(stalled.load.lock().unwrap().is_empty());
    }

    /// An abort is the load of its delivery while it's made, even once the
    /// delivery is over: aborts of a network's deliveries that run into the call
    /// timeout get only that network refused. Its aborts aren't sent anymore,
    /// another's still are.
    #[tokio::test(start_paused = true)]
    async fn test_aborts_are_the_load_of_their_deliveries() {
        let cfg = IcSmtpUploadConfig {
            call_timeout: Duration::from_secs(1),
            ..test_upload_cfg()
        };
        let exec = Arc::new(ChunkingExecutor {
            caps: ChunkingExecutor::chunking_caps(),
            stall_abort: true,
            ..Default::default()
        });
        let agent = create_chunking_agent(exec.clone(), cfg);
        let canister_id = principal!(STALLING);

        spawn_abort(&agent, canister_id, CLIENT);
        spawn_abort(&agent, canister_id, CLIENT);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 2);

        let stalled = &agent.stalled_canisters;
        assert!(stalled.refuses(canister_id, Some(network_key(CLIENT))));
        assert!(!stalled.refuses(canister_id, None));

        // The network's aborts aren't sent anymore, whichever of its clients made
        // the delivery
        spawn_abort(&agent, canister_id, CLIENT);
        spawn_abort(&agent, canister_id, client_key("1.1.1.2".parse().unwrap()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 2);

        spawn_abort(&agent, canister_id, client_key("2.2.2.2".parse().unwrap()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exec.aborts.load(Ordering::SeqCst), 3);
    }

    /// A config whose client limit was raised (as with `..Default::default()`) has
    /// the limits of a network and an IPv6 /32 raised along, to their least: a
    /// network's client gets as many calls as its own limit
    #[tokio::test(start_paused = true)]
    async fn test_upload_config_raises_the_network_and_prefix_limits() {
        let canisters = Arc::new(Canisters::default());
        let cfg = IcSmtpUploadConfig {
            global_concurrency: 64,
            canister_concurrency: 2,
            client_concurrency: 8,
            ..Default::default()
        };
        assert_eq!((cfg.network_concurrency, cfg.prefix_concurrency), (4, 4));
        let agent = canisters_agent(&canisters).with_upload_config(cfg);
        assert_eq!(
            (
                agent.upload_cfg.network_concurrency,
                agent.upload_cfg.prefix_concurrency
            ),
            (8, 8)
        );

        for limits in [&agent.single_shot, &agent.uploads] {
            let client = IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
            let mut held = vec![];
            for i in 1..=10 {
                let call = limits.acquire(client, canister(i));
                if let Ok(v) = tokio::time::timeout(Duration::from_secs(1), call).await {
                    held.push(v.unwrap());
                }
            }
            assert_eq!(held.len(), 8);
        }

        // Limits that are consistent already are kept
        let cfg = IcSmtpUploadConfig {
            global_concurrency: 64,
            client_concurrency: 8,
            network_concurrency: 12,
            prefix_concurrency: 16,
            ..Default::default()
        };
        let agent = canisters_agent(&canisters).with_upload_config(cfg.clone());
        assert_eq!(agent.upload_cfg, cfg);
    }

    /// The calls of a network's clients that wait for a canister holding all of
    /// its slots don't take any of the network's: another client of the network
    /// delivers to another canister right away. They're made once the canister
    /// has slots again.
    #[tokio::test(start_paused = true)]
    async fn test_calls_waiting_for_a_canister_dont_hold_up_their_network() {
        let cfg = IcSmtpUploadConfig {
            global_concurrency: 8,
            canister_concurrency: 2,
            client_concurrency: 2,
            network_concurrency: 2,
            call_timeout: Duration::from_secs(1),
            delivery_timeout: Duration::from_secs(5),
            ..test_upload_cfg()
        };
        let canisters = Arc::new(Canisters::default());
        let agent = Arc::new(canisters_agent(&canisters).with_upload_config(cfg.clone()));
        let (busy, other) = (canister(1), canister(2));

        // Others hold all of the canister's slots
        let mut held = vec![];
        for _ in 0..cfg.canister_concurrency {
            held.push(
                agent
                    .single_shot
                    .slots
                    .acquire(OTHER_NETWORK, busy)
                    .await
                    .unwrap(),
            );
        }

        // As many calls as the network may make wait for them
        let waiting = (0..cfg.network_concurrency)
            .map(|i| {
                let agent = agent.clone();
                tokio::spawn(async move {
                    agent
                        .deliver_mail(meta_from("10.0.0.1"), message_to(busy, i as u128))
                        .await
                })
            })
            .collect::<Vec<_>>();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(agent.single_shot.slots.waiting(), cfg.network_concurrency);

        let start = tokio::time::Instant::now();
        agent
            .deliver_mail(meta_from("10.0.0.2"), message_to(other, 100))
            .await
            .unwrap();
        assert!(start.elapsed() < cfg.call_timeout);
        assert_eq!(canisters.stored(other), 1);

        drop(held);
        for v in waiting {
            v.await.unwrap().unwrap();
        }
        assert_eq!(canisters.stored(busy), cfg.network_concurrency);
    }
}

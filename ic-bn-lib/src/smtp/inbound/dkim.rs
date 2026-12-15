//! DKIM verification split into its network & CPU-bound parts.
//!
//! Verifying a signature needs a DNS lookup of a name taken from the message,
//! so the sender picks it & can make it take as long as the resolver allows.
//! The lookups are made first, on their own, & the verification itself
//! (parsing, hashing, public-key operations) is then answered from their
//! results only: it never waits on the network, so whatever limits it limits
//! CPU work only. The lookups have limits of their own, and a deadline that
//! leaves time for verifying whatever they came up with.

use std::{
    borrow::Borrow,
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    hash::Hash,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use ahash::AHashMap;
use futures::{FutureExt, StreamExt, stream};
use mail_auth::{
    AuthenticatedMessage, DkimResult, DnsCache, DnsError, Error, MessageAuthenticator, NoCache,
    Parameters, ResolverCache, TxtRecord,
    dkim::{AtpsRecord, DomainKey, Signature, VerifySignature},
    dns::ToFqdn,
};
use tokio::{
    sync::{Semaphore, oneshot},
    time::{Instant as TokioInstant, timeout, timeout_at},
};

use crate::smtp::inbound::{default_slow_lookups, headers::header_block_len};

/// Kind of record a lookup is for
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    /// The public key of a signature (`<s>._domainkey.<d>`)
    Key,
    /// An RFC 6541 ATPS authorization
    Atps,
}

/// A TXT record that verifying the signatures of a message will look up
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lookup {
    name: String,
    kind: Kind,
}

/// Lists the lookups that verifying the DKIM signatures of the message makes:
/// the key of every signature & the ATPS record of the ones with an `atps=` tag.
/// The RFC 6651 report records are left out, they don't change the results.
pub fn lookups(message: &[u8]) -> Vec<Lookup> {
    // A full parse hashes the body too, the signatures are all in the header block
    let Some(parsed) = AuthenticatedMessage::parse(&message[..header_block_len(message)]) else {
        return vec![];
    };

    let mut lookups = Vec::with_capacity(parsed.dkim_signatures().len());
    for signature in parsed.dkim_signatures().iter().map(|x| &x.header) {
        lookups.push(Lookup {
            name: signature.domain_key(),
            kind: Kind::Key,
        });

        if let Some(atps) = &signature.atps {
            lookups.push(Lookup {
                name: atps_name(signature, atps),
                kind: Kind::Atps,
            });
        }
    }

    lookups
}

/// Name of the ATPS record that the verifier looks up for the signature,
/// built the same way (RFC 6541 section 4.2)
fn atps_name(signature: &Signature, atps: &str) -> String {
    let mut name = signature.atpsh.as_ref().map_or_else(
        || signature.d.clone(),
        |v| base32(v.hash(signature.d.as_bytes()).as_ref()),
    );

    name.push_str("._atps.");
    name.push_str(atps);
    name.push('.');
    name
}

/// RFC 4648 base32, without padding
pub fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0);

    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;

        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }

    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }

    out
}

/// The network of a client: its IPv4 /24 or IPv6 /48.
///
/// A sender often has a whole one of those, and so many clients (see
/// `client_key()`): together they only get the network's share of the lookups.
pub const fn network_key(remote_ip: IpAddr) -> IpAddr {
    match remote_ip.to_canonical() {
        IpAddr::V4(v) => IpAddr::V4(Ipv4Addr::from_bits(v.to_bits() & (u32::MAX << 8))),
        IpAddr::V6(v) => IpAddr::V6(Ipv6Addr::from_bits(v.to_bits() & (u128::MAX << 80))),
    }
}

/// The prefix of a client's network: its IPv6 /32, or its IPv4 network.
///
/// A /32 is what ISPs & hosting companies get, and they hand out /48s from it:
/// a sender can have hundreds of /48s of one, and so count as that many networks
/// (see `network_key()`). Together they only get the prefix's share of the lookups.
/// IPv4 networks are scarce enough to count as they are.
pub const fn prefix_key(remote_ip: IpAddr) -> IpAddr {
    match remote_ip.to_canonical() {
        IpAddr::V6(v) => IpAddr::V6(Ipv6Addr::from_bits(v.to_bits() & (u128::MAX << 96))),
        v @ IpAddr::V4(_) => network_key(v),
    }
}

/// The slots that the lookups of a message are made with: one of each kind for
/// each lookup, taken in this order
pub struct LookupLimits {
    /// The client's own (see `client_key()`), `client_limit` of them
    pub client: Arc<Semaphore>,
    pub client_limit: usize,
    /// Those of the client's network
    pub network: Arc<Semaphore>,
    /// The client's network, see `network_key()`
    pub network_key: IpAddr,
    /// Those of the prefix of the client's network, see `prefix_key()`
    pub prefix: Arc<Semaphore>,
    /// The global ones
    pub global: Arc<LookupSlots>,
    /// How long a lookup may take, and so hold a global slot
    pub lookup_timeout: Duration,
}

impl LookupLimits {
    /// How long a lookup may hold its global slot before it's a slow one
    fn slow_after(&self) -> Duration {
        self.lookup_timeout / 4
    }

    /// How long the network of a slow lookup is a slow one afterwards
    const fn slow_for(&self) -> Duration {
        self.lookup_timeout.saturating_mul(12)
    }
}

/// Makes the lookups, all at once as far as the limits on the lookups in flight
/// allow: the client's own, its network's, its prefix's, then the global one.
///
/// The outcome of each is kept whatever it is, so that the verification ends up
/// with the same result for the signature as if it had made the lookup itself.
/// The ones that don't finish by the deadline are left out, so the verification
/// gives their signatures a temporary error and still verifies the others.
///
/// A lookup may take at most `lookup_timeout`, and only as long as lets every
/// lookup of the message get a turn of the client's `client_limit` slots by the
/// deadline, even if all the earlier ones hold their slots that long. One that
/// takes more than a quarter of `lookup_timeout` is a slow one, see `LookupSlots`.
pub async fn prefetch(
    authenticator: &MessageAuthenticator,
    lookups: Vec<Lookup>,
    limits: &LookupLimits,
    deadline: TokioInstant,
) -> Prefetched {
    // Each name once, keyed the same way as the verifier's lookups are
    let mut names = HashSet::with_capacity(lookups.len());
    let lookups = lookups
        .into_iter()
        .filter_map(|Lookup { name, kind }| {
            let name = Box::<str>::from(name.to_fqdn());
            names.insert(name.clone()).then_some((name, kind))
        })
        .collect::<Vec<_>>();

    // The lookups get the client's slots in turns of `client_limit`
    let turns = lookups.len().div_ceil(limits.client_limit.max(1)).max(1);
    let lookup_timeout = (deadline.saturating_duration_since(TokioInstant::now())
        / u32::try_from(turns).unwrap_or(u32::MAX))
    .min(limits.lookup_timeout);

    let concurrency = lookups.len().max(1);
    let mut lookups = stream::iter(lookups)
        .map(|(name, kind)| async move {
            let _client_slot = limits.client.acquire().await.ok()?;
            let _network_slot = limits.network.acquire().await.ok()?;
            let _prefix_slot = limits.prefix.acquire().await.ok()?;
            let mut slot = limits.global.acquire(limits.network_key).await?;

            let record = {
                let mut lookup = pin!(timeout(lookup_timeout, async {
                    match kind {
                        Kind::Key => authenticator
                            .txt_lookup::<DomainKey>(name.as_ref(), None::<&NoCache>)
                            .await
                            .map(TxtRecord::DomainKey),

                        Kind::Atps => authenticator
                            .txt_lookup::<AtpsRecord>(name.as_ref(), None::<&NoCache>)
                            .await
                            .map(TxtRecord::Atps),
                    }
                }));

                // A slow one goes on only if slow ones may hold one more slot
                match timeout(limits.slow_after(), &mut lookup).await {
                    Ok(v) => v.ok(),
                    Err(_) if slot.stalled(limits.slow_for()) => lookup.await.ok(),
                    Err(_) => None,
                }
            }
            .unwrap_or_else(|| Err(not_in_time()));

            // As `TxtRecord::Error`, a failure is the answer to a lookup of any kind
            Some((name, record.unwrap_or_else(TxtRecord::Error)))
        })
        .buffer_unordered(concurrency);

    let mut records = HashMap::with_capacity(names.len());
    while let Ok(Some(v)) = timeout_at(deadline, lookups.next()).await {
        records.extend(v);
    }

    Prefetched(records)
}

/// Error of a lookup that wasn't made in time: a temporary one, like a
/// resolver timeout
fn not_in_time() -> Error {
    Error::Dns(DnsError::Resolver("not looked up in time".into()))
}

/// Parses the message & verifies its DKIM signatures with the prefetched records only.
///
/// It's CPU-bound work only & never waits for anything.
pub fn verify(
    authenticator: &MessageAuthenticator,
    message: &[u8],
    records: &Prefetched,
) -> Result<Vec<DkimResult>, &'static str> {
    let message = AuthenticatedMessage::parse(message).ok_or("message parsing failed")?;

    // Every lookup is answered by `records` right away. The only one that isn't
    // is for a name that was prefetched as another kind of record, which only a
    // crafted message has: it would go to the network, so give up instead.
    let outputs = authenticator
        .verify_dkim(Parameters::new(&message).with_cache(records))
        .now_or_never()
        .ok_or("verification needs a lookup that was not made beforehand")?;

    Ok(outputs.into_iter().map(|x| x.result().clone()).collect())
}

/// Records looked up for verifying a message, by their name.
///
/// Used as the verifier's DNS cache, which answers every lookup:
/// names that weren't prefetched (in time) get a temporary error.
#[derive(Default)]
pub struct Prefetched(HashMap<Box<str>, TxtRecord>);

impl ResolverCache<Box<str>, TxtRecord> for Prefetched {
    fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        Some(
            self.0
                .get(name)
                .cloned()
                .unwrap_or_else(|| TxtRecord::Error(not_in_time())),
        )
    }

    fn remove<Q>(&self, _name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    // Nothing that is looked up during the verification is kept
    fn insert(&self, _key: Box<str>, _value: TxtRecord, _valid_until: Instant) {}
}

impl DnsCache for Prefetched {
    type Txt = Self;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(self)
    }

    fn mx(&self) -> Option<&Self::Mx> {
        None
    }

    fn ipv4(&self) -> Option<&Self::Ipv4> {
        None
    }

    fn ipv6(&self) -> Option<&Self::Ipv6> {
        None
    }

    fn ptr(&self) -> Option<&Self::Ptr> {
        None
    }
}

/// The global lookup slots, shared by all the sessions of a config.
///
/// The sender picks the names, so it decides how long its lookups hold their
/// slots, up to the lookup time limit. When all of them are taken they are not
/// handed out first come, first served: else a sender with enough clients, each
/// with its own share of stalled lookups queued up, would be ahead of everyone
/// else for good. A slot that frees up goes to the network (see `network_key()`)
/// holding the fewest, among those to the one that got a slot the longest ago
/// (or came the longest ago, if it didn't get one yet), and then to its lookup
/// that waits the longest.
///
/// Slow networks come after all the others though: those with a lookup that held
/// its slot for long (see `LookupSlot::stalled()`) a short while ago. Slow lookups
/// (theirs, and those that held their slots for long) hold at most `max_slow` of
/// the slots between them, and one that gets slow when that many are held is
/// given up. So however many networks they come from, the other slots are free
/// or held by lookups that free them up soon, and those of a network that isn't
/// a slow one only wait for the networks like it that came before them.
///
/// Among networks of one kind, the lookups of a network holding none wait only
/// for the networks that came before them to get a slot, and for each of those
/// that held one when they came to get one more.
pub struct LookupSlots(Mutex<SlotsState>);

struct SlotsState {
    /// Slots nobody holds. There are some only when no lookup that may have
    /// one waits for one.
    free: usize,
    /// Slots held by slow lookups
    slow: usize,
    /// How many slow lookups may hold at most
    max_slow: usize,
    /// How many there are
    slots: usize,
    /// The networks that hold slots, have lookups waiting for one or are slow ones
    networks: AHashMap<IpAddr, NetworkSlots>,
    /// The networks that have lookups waiting, in the order they get slots
    queue: BTreeSet<QueueKey>,
    /// Counter for the networks' turns & the waiting lookups
    counter: u64,
}

/// Whether it's a slow network, slots held, turn & the network
type QueueKey = (bool, usize, u64, IpAddr);

struct NetworkSlots {
    held: usize,
    /// When it last got a slot, or came if it didn't get one since
    turn: u64,
    /// Until when it's a slow network
    slow_until: Option<TokioInstant>,
    /// Its lookups that wait for a slot, in the order they came
    waiting: VecDeque<(u64, oneshot::Sender<LookupSlot>)>,
    /// Its place in the queue, if it has lookups waiting
    queued: Option<QueueKey>,
}

impl NetworkSlots {
    fn is_slow(&self, now: TokioInstant) -> bool {
        self.slow_until.is_some_and(|x| x > now)
    }

    /// It's still needed: it holds slots, has lookups waiting or is a slow one
    fn is_active(&self, now: TokioInstant) -> bool {
        self.held > 0 || !self.waiting.is_empty() || self.is_slow(now)
    }
}

impl SlotsState {
    const fn tick(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn is_slow(&self, network: IpAddr, now: TokioInstant) -> bool {
        self.networks.get(&network).is_some_and(|x| x.is_slow(now))
    }

    /// Changes what a network has, and its place in the queue with it.
    /// It's forgotten once it holds no slot, has no lookup waiting & isn't a
    /// slow one anymore.
    fn update<T>(
        &mut self,
        network: IpAddr,
        now: TokioInstant,
        f: impl FnOnce(&mut NetworkSlots) -> T,
    ) -> T {
        // Forget the slow ones that aren't anymore, before the map has to grow.
        // This keeps it at most ~2x the networks that are still needed.
        if !self.networks.contains_key(&network) && self.networks.len() >= self.networks.capacity()
        {
            self.networks.retain(|_, x| x.is_active(now));
        }

        let counter = &mut self.counter;
        let slots = self.networks.entry(network).or_insert_with(|| {
            *counter += 1;
            NetworkSlots {
                held: 0,
                turn: *counter,
                slow_until: None,
                waiting: VecDeque::new(),
                queued: None,
            }
        });

        if let Some(key) = slots.queued.take() {
            self.queue.remove(&key);
        }

        let out = f(slots);

        if !slots.waiting.is_empty() {
            let key = (slots.is_slow(now), slots.held, slots.turn, network);
            self.queue.insert(key);
            slots.queued = Some(key);
        } else if !slots.is_active(now) {
            self.networks.remove(&network);
        }

        out
    }

    /// Gives a free slot to the network
    fn grant(&mut self, network: IpAddr, slow: bool, now: TokioInstant) {
        let turn = self.tick();
        self.update(network, now, |x| {
            x.held += 1;
            x.turn = turn;
        });
        self.slow += usize::from(slow);
    }

    /// Gives a free slot to the first waiting lookup of the network next in the
    /// queue, unless it's a slow one & slow lookups hold all they may
    fn grant_next(
        &mut self,
        now: TokioInstant,
    ) -> Option<(IpAddr, bool, oneshot::Sender<LookupSlot>)> {
        let &(.., network) = self.queue.first()?;
        // As of now: it may not be one anymore, it wasn't updated since
        let slow = self.is_slow(network, now);
        if slow && self.slow >= self.max_slow {
            return None;
        }

        let turn = self.tick();
        let tx = self.update(network, now, |x| {
            let (_, tx) = x.waiting.pop_front()?;
            x.held += 1;
            x.turn = turn;
            Some(tx)
        })?;

        self.slow += usize::from(slow);
        Some((network, slow, tx))
    }

    /// Takes back a slot of the network & gives it to the next waiting lookup, if any
    fn release(
        &mut self,
        network: IpAddr,
        slow: bool,
        now: TokioInstant,
    ) -> Option<(IpAddr, bool, oneshot::Sender<LookupSlot>)> {
        self.slow -= usize::from(slow);
        self.update(network, now, |x| x.held = x.held.saturating_sub(1));

        let next = self.grant_next(now);
        if next.is_none() {
            self.free += 1;
        }

        next
    }

    /// Takes a lookup that doesn't wait anymore out of the queue
    fn cancel(&mut self, network: IpAddr, id: u64, now: TokioInstant) {
        let waits = self
            .networks
            .get(&network)
            .is_some_and(|x| x.waiting.iter().any(|(v, _)| *v == id));

        if waits {
            self.update(network, now, |x| x.waiting.retain(|(v, _)| *v != id));
        }
    }
}

impl LookupSlots {
    /// The slots, of which slow lookups may hold three quarters
    pub fn new(slots: usize) -> Self {
        Self::with_max_slow(slots, default_slow_lookups(slots))
    }

    /// The slots, of which slow lookups may hold `max_slow`
    pub fn with_max_slow(slots: usize, max_slow: usize) -> Self {
        let slots = slots.max(1);

        Self(Mutex::new(SlotsState {
            free: slots,
            slow: 0,
            max_slow: max_slow.clamp(1, slots),
            slots,
            networks: AHashMap::new(),
            queue: BTreeSet::new(),
            counter: 0,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, SlotsState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many there are
    pub fn slots(&self) -> usize {
        self.lock().slots
    }

    /// Waits for a slot for a lookup of a client in the network
    pub async fn acquire(self: &Arc<Self>, network: IpAddr) -> Option<LookupSlot> {
        let mut waiting = {
            let now = TokioInstant::now();
            let mut state = self.lock();
            let slow = state.is_slow(network, now);

            if state.free > 0 && (!slow || state.slow < state.max_slow) {
                state.free -= 1;
                state.grant(network, slow, now);
                drop(state);

                return Some(LookupSlot {
                    slots: self.clone(),
                    network,
                    slow,
                });
            }

            let (tx, rx) = oneshot::channel();
            let id = state.tick();
            state.update(network, now, |x| {
                // One that has nothing comes now, even if it's remembered as a slow one
                if x.held == 0 && x.waiting.is_empty() {
                    x.turn = id;
                }
                x.waiting.push_back((id, tx));
            });
            drop(state);

            Waiting {
                slots: self,
                network,
                id,
                rx,
            }
        };

        (&mut waiting.rx).await.ok()
    }

    /// Slots nobody holds
    #[cfg(test)]
    pub fn available_permits(&self) -> usize {
        self.lock().free
    }

    /// Slots held by the network
    #[cfg(test)]
    pub fn held(&self, network: IpAddr) -> usize {
        self.lock().networks.get(&network).map_or(0, |x| x.held)
    }

    /// Lookups waiting for a slot
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.lock().networks.values().map(|x| x.waiting.len()).sum()
    }

    /// Slots held by slow lookups
    #[cfg(test)]
    pub fn slow(&self) -> usize {
        self.lock().slow
    }

    /// How many slow lookups may hold at most
    #[cfg(test)]
    pub fn max_slow(&self) -> usize {
        self.lock().max_slow
    }

    /// Whether the network is a slow one
    #[cfg(test)]
    pub fn is_slow(&self, network: IpAddr) -> bool {
        self.lock().is_slow(network, TokioInstant::now())
    }
}

/// A global lookup slot held by a network, given back when dropped
pub struct LookupSlot {
    slots: Arc<LookupSlots>,
    network: IpAddr,
    /// Whether it's held by a slow lookup
    slow: bool,
}

impl LookupSlot {
    /// Its lookup has held it for long: makes the network a slow one for
    /// `slow_for` (or longer, if it already is one for longer), and the lookup
    /// a slow one if slow lookups may hold one more slot. If they may not, it
    /// returns false: the lookup has to give up its slot.
    pub fn stalled(&mut self, slow_for: Duration) -> bool {
        let now = TokioInstant::now();
        // Only an absurd time would overflow, a day is as good as forever then
        let until = now
            .checked_add(slow_for)
            .unwrap_or_else(|| now + Duration::from_secs(86400));

        let mut state = self.slots.lock();
        state.update(self.network, now, |x| {
            x.slow_until = x.slow_until.max(Some(until));
        });

        if !self.slow && state.slow < state.max_slow {
            state.slow += 1;
            self.slow = true;
        }
        drop(state);

        self.slow
    }
}

impl Drop for LookupSlot {
    fn drop(&mut self) {
        let next = self
            .slots
            .lock()
            .release(self.network, self.slow, TokioInstant::now());

        // Outside of the lock: if the lookup has just stopped waiting, the
        // slot comes back right away (dropping it locks)
        if let Some((network, slow, tx)) = next {
            let _ = tx.send(Self {
                slots: self.slots.clone(),
                network,
                slow,
            });
        }
    }
}

/// A lookup waiting for a slot
struct Waiting<'a> {
    slots: &'a LookupSlots,
    network: IpAddr,
    id: u64,
    rx: oneshot::Receiver<LookupSlot>,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        // Gives up its place if it's still waiting. If it already got a slot,
        // that's in `rx` and comes back when it's dropped, after the lock is.
        self.slots
            .lock()
            .cancel(self.network, self.id, TokioInstant::now());
    }
}

#[cfg(test)]
mod test {
    use tokio_test::{assert_ready, task::spawn};

    use super::*;
    use crate::smtp::inbound::MAX_VERIFIED_DKIM_SIGNATURES;

    fn ip(v: &str) -> IpAddr {
        v.parse().unwrap()
    }

    #[test]
    fn test_network_key() {
        let key = |v: &str| network_key(ip(v));

        assert_eq!(key("1.2.3.4"), ip("1.2.3.0"));
        assert_eq!(key("1.2.3.255"), ip("1.2.3.0"));
        assert_ne!(key("1.2.4.1"), key("1.2.3.1"));
        // An IPv4 client on a dual-stack listener
        assert_eq!(key("::ffff:1.2.3.4"), ip("1.2.3.0"));

        assert_eq!(key("2001:db8:1:2:3:4:5:6"), ip("2001:db8:1::"));
        assert_eq!(key("2001:db8:1:ffff::1"), ip("2001:db8:1::"));
        assert_ne!(key("2001:db8:2::1"), key("2001:db8:1::1"));
    }

    #[test]
    fn test_prefix_key() {
        let key = |v: &str| prefix_key(ip(v));

        // IPv4: the network itself
        assert_eq!(key("1.2.3.4"), ip("1.2.3.0"));
        assert_eq!(key("::ffff:1.2.3.4"), ip("1.2.3.0"));
        assert_ne!(key("1.2.4.1"), key("1.2.3.1"));

        // IPv6: the /32 that all of its /48s are in
        assert_eq!(key("2001:db8:1:2:3:4:5:6"), ip("2001:db8::"));
        assert_eq!(key("2001:db8:ffff:ffff::1"), ip("2001:db8::"));
        assert_eq!(key("2001:db8:1::1"), key("2001:db8:2::1"));
        assert_ne!(key("2001:db9::1"), key("2001:db8::1"));
    }

    /// A free slot goes to the network holding the fewest, among those to the
    /// one that got a slot the longest ago, and then to its oldest waiting lookup
    #[test]
    fn test_lookup_slots_fairness() {
        let slots = Arc::new(LookupSlots::new(3));
        let (a, b, c) = (ip("10.0.1.0"), ip("10.0.2.0"), ip("10.0.3.0"));

        let acquire = || slots.acquire(a).now_or_never().unwrap().unwrap();
        let (h1, h2, h3) = (acquire(), acquire(), acquire());
        assert_eq!(slots.available_permits(), 0);
        assert_eq!(slots.held(a), 3);

        let mut a1 = spawn(slots.acquire(a));
        let mut b1 = spawn(slots.acquire(b));
        let mut a2 = spawn(slots.acquire(a));
        let mut c1 = spawn(slots.acquire(c));
        let mut b2 = spawn(slots.acquire(b));
        for v in [&mut a1, &mut b1, &mut a2, &mut c1, &mut b2] {
            assert!(v.poll().is_pending());
        }
        assert_eq!(slots.waiting(), 5);

        // b & c hold none: they're first, in the order they came
        drop(h1);
        let b1 = assert_ready!(b1.poll()).unwrap();
        drop(h2);
        let c1 = assert_ready!(c1.poll()).unwrap();
        assert!(a1.poll().is_pending());
        assert!(b2.poll().is_pending());

        // a holds none now, b one
        drop(h3);
        let a1 = assert_ready!(a1.poll()).unwrap();
        assert!(b2.poll().is_pending());

        // Both hold one: b got its own the longest ago
        drop(c1);
        let b2 = assert_ready!(b2.poll()).unwrap();
        drop(b1);
        let a2 = assert_ready!(a2.poll()).unwrap();
        assert_eq!((slots.held(a), slots.held(b)), (2, 1));

        drop((a1, a2, b2));
        assert_eq!(slots.available_permits(), 3);
        assert_eq!(slots.waiting(), 0);
        assert!(slots.lock().networks.is_empty());
        assert!(slots.lock().queue.is_empty());
    }

    /// Among the networks holding as few, a slot goes to the one that got one the
    /// longest ago, or came the longest ago if it didn't get one yet: a network
    /// that comes waits for those that held one then to get one more at most, and
    /// one that comes back is behind those already waiting
    #[test]
    fn test_lookup_slots_round_robin() {
        let slots = Arc::new(LookupSlots::new(2));
        let (a, b, c, d) = (
            ip("10.0.1.0"),
            ip("10.0.2.0"),
            ip("10.0.3.0"),
            ip("10.0.4.0"),
        );

        let ha = slots.acquire(a).now_or_never().unwrap().unwrap();
        let hb = slots.acquire(b).now_or_never().unwrap().unwrap();
        let mut a1 = spawn(slots.acquire(a));
        let mut b1 = spawn(slots.acquire(b));
        let mut c1 = spawn(slots.acquire(c));
        for v in [&mut a1, &mut b1, &mut c1] {
            assert!(v.poll().is_pending());
        }

        // a & b got theirs before c came
        drop(ha);
        let a1 = assert_ready!(a1.poll()).unwrap();
        drop(hb);
        let b1 = assert_ready!(b1.poll()).unwrap();
        assert!(c1.poll().is_pending());

        // Then it's c's turn, even with d waiting
        let mut d1 = spawn(slots.acquire(d));
        assert!(d1.poll().is_pending());
        drop(a1);
        let c1 = assert_ready!(c1.poll()).unwrap();

        // a comes back, behind d
        let mut a2 = spawn(slots.acquire(a));
        assert!(a2.poll().is_pending());
        drop(b1);
        let d1 = assert_ready!(d1.poll()).unwrap();
        assert!(a2.poll().is_pending());
        drop(c1);
        let a2 = assert_ready!(a2.poll()).unwrap();

        drop((a2, d1));
        assert_eq!(slots.available_permits(), 2);
        assert!(slots.lock().networks.is_empty());
        assert!(slots.lock().queue.is_empty());
    }

    /// A lookup that stops waiting gives up its place, and a slot handed to one
    /// that stopped waiting before it took it comes back
    /// Lookups that give up while waiting race with the slots being handed to
    /// them on other threads: no slot may get lost, nor any network left behind
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_lookup_slots_cancel_races() {
        const SLOTS: usize = 4;
        let slots = Arc::new(LookupSlots::new(SLOTS));

        // Rounds, as the races happen only some of the time
        for _ in 0..20 {
            let tasks = (0..4000u32)
                .map(|i| {
                    let slots = slots.clone();
                    let network = IpAddr::V4(Ipv4Addr::new(10, 0, u8::try_from(i % 7).unwrap(), 0));
                    // From giving up right away to waiting a little, so that slots are
                    // handed to lookups just as they give up
                    let wait = Duration::from_micros(u64::from(i % 50) * 20);

                    tokio::spawn(async move {
                        if let Ok(Some(slot)) =
                            tokio::time::timeout(wait, slots.acquire(network)).await
                        {
                            tokio::task::yield_now().await;
                            drop(slot);
                        }
                    })
                })
                .collect::<Vec<_>>();

            for task in tasks {
                task.await.unwrap();
            }

            assert_eq!(slots.available_permits(), SLOTS);
            assert_eq!(slots.waiting(), 0);
            let state = slots.lock();
            assert!(state.networks.is_empty());
            assert!(state.queue.is_empty());
        }
    }

    /// Slow lookups hold at most `max_slow` slots between them, the others are
    /// kept for networks that aren't slow ones, which come first: a slot goes to
    /// a slow network only if no other one waits for it
    #[tokio::test(start_paused = true)]
    async fn test_lookup_slots_slow() {
        let slots = Arc::new(LookupSlots::with_max_slow(4, 2));
        let (a, b, q) = (ip("10.0.1.0"), ip("10.0.2.0"), ip("10.0.3.0"));
        let slow_for = Duration::from_secs(10);
        let acquire = |network| slots.acquire(network).now_or_never().unwrap().unwrap();

        // Lookups of a & b hold their slots for long: only two of them may go on
        let (mut a1, mut a2, mut b1) = (acquire(a), acquire(a), acquire(b));
        assert!(a1.stalled(slow_for));
        assert!(a2.stalled(slow_for));
        assert!(!b1.stalled(slow_for));
        // Still a slow one
        assert!(a1.stalled(slow_for));
        assert_eq!(slots.slow(), 2);
        assert!(slots.is_slow(a) && slots.is_slow(b) && !slots.is_slow(q));

        // b's has to give up its slot: it's free, but not for slow networks
        drop(b1);
        assert_eq!(slots.available_permits(), 2);
        let mut a3 = spawn(slots.acquire(a));
        let mut b2 = spawn(slots.acquire(b));
        assert!(a3.poll().is_pending());
        assert!(b2.poll().is_pending());

        // A quick one gets them right away, and comes first when they're taken
        let (q1, q2) = (acquire(q), acquire(q));
        assert_eq!(slots.available_permits(), 0);
        let mut q3 = spawn(slots.acquire(q));
        assert!(q3.poll().is_pending());
        drop(a1);
        let q3 = assert_ready!(q3.poll()).unwrap();
        assert!(a3.poll().is_pending());
        assert!(b2.poll().is_pending());
        assert_eq!(slots.slow(), 1);

        // Then a slow one, while slow ones may hold one more: b holds none
        drop(q1);
        let b2 = assert_ready!(b2.poll()).unwrap();
        assert_eq!(slots.slow(), 2);
        drop(q2);
        assert!(a3.poll().is_pending());
        assert_eq!(slots.available_permits(), 1);

        // A network is a slow one for a while only: when a slot frees up
        // after that, a's lookup gets it as a quick one
        tokio::time::advance(slow_for).await;
        assert!(!slots.is_slow(a) && !slots.is_slow(b));
        drop(q3);
        let a3 = assert_ready!(a3.poll()).unwrap();
        assert_eq!(slots.slow(), 2);
        assert_eq!(slots.available_permits(), 1);

        drop((a2, a3, b2));
        assert_eq!(slots.available_permits(), 4);
        assert_eq!(slots.slow(), 0);
        assert!(slots.lock().networks.is_empty());
        assert!(slots.lock().queue.is_empty());
    }

    /// A slow network is remembered as one even when it has nothing, until it
    /// isn't one anymore: then it's forgotten, at the latest when the networks
    /// would need more room
    #[tokio::test(start_paused = true)]
    async fn test_lookup_slots_slow_networks_are_remembered() {
        let slots = Arc::new(LookupSlots::with_max_slow(2, 1));
        let slow_for = Duration::from_secs(10);
        let network = |i: u32| IpAddr::V4(Ipv4Addr::from_bits(0x0a00_0000 + (i << 8)));
        let stall = |network| {
            let mut slot = slots.acquire(network).now_or_never().unwrap().unwrap();
            slot.stalled(slow_for)
        };

        assert!(stall(network(0)));
        assert!(slots.is_slow(network(0)));
        assert_eq!(slots.lock().networks.len(), 1);

        // Its lookups are slow ones, from the start
        let slot = slots.acquire(network(0)).now_or_never().unwrap().unwrap();
        assert_eq!(slots.slow(), 1);
        drop(slot);
        assert_eq!(slots.slow(), 0);

        for i in 1..1000 {
            assert!(stall(network(i)));
        }
        assert_eq!(slots.lock().networks.len(), 1000);

        // Not slow ones anymore: as many others take their place
        tokio::time::advance(slow_for).await;
        assert!(!slots.is_slow(network(0)));
        for i in 1000..4000 {
            assert!(stall(network(i)));
        }

        let state = slots.lock();
        assert!((0..1000).all(|i| !state.networks.contains_key(&network(i))));
        assert!(state.networks.len() <= 3000);
        assert_eq!(state.free, 2);
        assert_eq!(state.slow, 0);
    }

    /// Lookups that give up while waiting, or get slow, race with the slots being
    /// handed out on other threads: no slot may get lost or stay a slow one, nor
    /// any network be left behind holding slots or waiting for one
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_lookup_slots_slow_races() {
        const SLOTS: usize = 4;
        let slots = Arc::new(LookupSlots::with_max_slow(SLOTS, 2));

        // Rounds, as the races happen only some of the time
        for _ in 0..20 {
            let tasks = (0..4000u32)
                .map(|i| {
                    let slots = slots.clone();
                    let network = IpAddr::V4(Ipv4Addr::new(10, 0, u8::try_from(i % 7).unwrap(), 0));
                    let wait = Duration::from_micros(u64::from(i % 50) * 20);

                    tokio::spawn(async move {
                        if let Ok(Some(mut slot)) =
                            tokio::time::timeout(wait, slots.acquire(network)).await
                        {
                            // Short, so that networks are slow ones some of the time only
                            if i % 3 == 0 && !slot.stalled(Duration::from_micros(500)) {
                                return;
                            }
                            tokio::task::yield_now().await;
                            drop(slot);
                        }
                    })
                })
                .collect::<Vec<_>>();

            for task in tasks {
                task.await.unwrap();
            }

            assert_eq!(slots.available_permits(), SLOTS);
            assert_eq!(slots.slow(), 0);
            assert_eq!(slots.waiting(), 0);
            let state = slots.lock();
            assert!(state.queue.is_empty());
            assert!(
                state
                    .networks
                    .values()
                    .all(|x| x.held == 0 && x.waiting.is_empty() && x.queued.is_none())
            );
            drop(state);
        }
    }

    #[test]
    fn test_lookup_slots_cancel() {
        let slots = Arc::new(LookupSlots::new(1));
        let (a, b, c, d) = (
            ip("10.0.1.0"),
            ip("10.0.2.0"),
            ip("10.0.3.0"),
            ip("10.0.4.0"),
        );

        let held = slots.acquire(a).now_or_never().unwrap().unwrap();
        let mut b1 = spawn(slots.acquire(b));
        assert!(b1.poll().is_pending());
        let mut c1 = spawn(slots.acquire(c));
        assert!(c1.poll().is_pending());
        assert_eq!(slots.waiting(), 2);

        drop(b1);
        assert_eq!(slots.waiting(), 1);
        drop(held);
        let c1 = assert_ready!(c1.poll()).unwrap();

        let mut d1 = spawn(slots.acquire(d));
        assert!(d1.poll().is_pending());
        drop(c1);
        assert_eq!(slots.held(d), 1);
        drop(d1);

        assert_eq!(slots.available_permits(), 1);
        assert_eq!(slots.waiting(), 0);
        assert!(slots.lock().networks.is_empty());
        assert!(slots.lock().queue.is_empty());
    }

    #[test]
    fn test_base32() {
        // RFC 4648 section 10, without the padding
        for (data, encoded) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(data.as_bytes()), encoded);
        }

        assert_eq!(base32(&[0xff; 32]).len(), 52);
    }

    /// The limit on the signatures of a message relies on `mail-auth` verifying
    /// exactly `MAX_VERIFIED_DKIM_SIGNATURES` of them: if this fails, it changed
    /// its limit and the constant has to follow it.
    #[test]
    fn test_mail_auth_signature_limit() {
        let msg = "DKIM-Signature: v=1; a=rsa-sha256; d=b.c; s=s; h=from; bh=AAAA; b=AAAA\r\n"
            .repeat(MAX_VERIFIED_DKIM_SIGNATURES + 1)
            + "From: a@b.c\r\n\r\nbody";
        let parsed = AuthenticatedMessage::parse(msg.as_bytes()).unwrap();
        assert_eq!(parsed.dkim_signatures().len(), MAX_VERIFIED_DKIM_SIGNATURES);
        assert!(!parsed.has_dkim_errors());
    }

    /// Only the signatures in the header block are looked up, all of them
    #[test]
    fn test_lookups() {
        let lookups = |v: &str| {
            super::lookups(v.as_bytes())
                .into_iter()
                .map(|x| (x.name, x.kind))
                .collect::<Vec<_>>()
        };

        assert_eq!(lookups("From: a@b.c\r\n\r\nbody"), vec![]);
        assert_eq!(lookups("no headers"), vec![]);
        assert_eq!(
            lookups(
                "DKIM-Signature: v=1; a=rsa-sha256; d=Example.COM; s=Sel; h=from; bh=AAAA; b=AAAA\r\n\
                 DKIM-Signature: v=1; a=rsa-sha256; d=b.c; s=s; h=from; bh=AAAA; b=AAAA; atps=a.b\r\n\
                 From: a@b.c\r\n\
                 \r\n\
                 DKIM-Signature: v=1; a=rsa-sha256; d=d.e; s=s; h=from; bh=AAAA; b=AAAA\r\n"
            ),
            vec![
                ("sel._domainkey.example.com.".into(), Kind::Key),
                ("s._domainkey.b.c.".into(), Kind::Key),
                ("b.c._atps.a.b.".into(), Kind::Atps),
            ]
        );
    }
}

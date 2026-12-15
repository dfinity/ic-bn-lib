use std::{
    collections::{BTreeSet, VecDeque},
    fmt::Debug,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use ahash::AHashMap;
use candid::Principal;
use tokio::sync::oneshot;

use crate::smtp::inbound::prefix_key;

/// The shared slots that one kind of delivery calls (single-shot requests, or
/// chunk uploads & aborts) is made with: as many as given across all destination
/// canisters, at most `canister_slots` of them for the calls to one canister,
/// at most `network_slots` for the calls of the clients of one network, and at
/// most `prefix_slots` for those of the networks of one prefix (see `prefix_key()`).
///
/// The sender picks the destination canisters, and so how long its calls hold
/// their slots, up to the call timeout. When they're all taken they are not
/// handed out first come, first served: else a sender with enough clients and
/// canisters, each with its share of calls queued up, would be ahead of everyone
/// else for good. A slot that frees up goes to the network (see `network_key()`)
/// holding the fewest, among those to the one that got or gave back a slot the
/// longest ago (or came the longest ago, if it did neither yet), and then to its
/// call that waits the longest. A call to a canister that holds all of its own
/// slots is passed over, it doesn't hold up the others: it gets a slot in the
/// same order once one of its canister's frees up. So is a call of a network
/// that holds all of its own, or whose prefix's networks do: only the slots held
/// count, so its calls waiting for a canister don't keep its calls to the others
/// waiting.
///
/// So however many calls the others have waiting, whatever their clients,
/// networks and canisters, a call of a network holding none (to a canister, and
/// of a prefix, with slots left) waits only for one call of each network that
/// held none and had calls waiting when it came, and whose prefix had slots
/// left: as long as there are fewer such networks than slots, at most for as
/// long as a call may hold its slot. However many networks of a prefix there
/// are (a sender can have hundreds of the /48s of an IPv6 /32), they hold no
/// more than its slots.
pub struct CallSlots {
    state: Mutex<SlotsState>,
    canister_slots: usize,
    network_slots: usize,
    prefix_slots: usize,
}

struct SlotsState {
    /// Slots nobody holds. There are some while calls wait only when their
    /// canisters or networks hold all of their own.
    free: usize,
    /// Slots held by the calls to each canister
    canisters: AHashMap<Principal, usize>,
    /// Slots held by the networks of each prefix (see `prefix_key()`)
    prefixes: AHashMap<IpAddr, usize>,
    /// The networks that hold slots or have calls waiting for one
    networks: AHashMap<IpAddr, NetworkSlots>,
    /// The networks that have calls waiting, in the order they get slots
    queue: BTreeSet<QueueKey>,
    /// Counter for the networks' turns & the waiting calls
    counter: u64,
}

/// Slots held, turn & the network
type QueueKey = (usize, u64, IpAddr);

struct NetworkSlots {
    held: usize,
    /// When it last got or gave back a slot, or came if it did neither since
    turn: u64,
    /// Its calls that wait for a slot, in the order they came
    waiting: VecDeque<Waiter>,
}

struct Waiter {
    id: u64,
    canister_id: Principal,
    tx: oneshot::Sender<CallSlot>,
}

/// A slot given to a waiting call, to be sent to it outside of the lock
struct Grant {
    network: IpAddr,
    canister_id: Principal,
    tx: oneshot::Sender<CallSlot>,
}

impl SlotsState {
    const fn tick(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn held_by(&self, canister_id: Principal) -> usize {
        self.canisters.get(&canister_id).copied().unwrap_or(0)
    }

    fn held_in(&self, network: IpAddr) -> usize {
        self.networks.get(&network).map_or(0, |x| x.held)
    }

    /// Slots held by the networks of the network's prefix
    fn held_in_prefix(&self, network: IpAddr) -> usize {
        self.prefixes
            .get(&prefix_key(network))
            .copied()
            .unwrap_or(0)
    }

    /// Changes what a network has, and its place in the queue with it.
    /// It's forgotten once it holds no slot & has no call waiting.
    fn update<T>(&mut self, network: IpAddr, f: impl FnOnce(&mut NetworkSlots) -> T) -> T {
        let counter = &mut self.counter;
        let slots = self.networks.entry(network).or_insert_with(|| {
            *counter += 1;
            NetworkSlots {
                held: 0,
                turn: *counter,
                waiting: VecDeque::new(),
            }
        });

        let key = |x: &NetworkSlots| (x.held, x.turn, network);
        if !slots.waiting.is_empty() {
            self.queue.remove(&key(slots));
        }

        let out = f(slots);

        if !slots.waiting.is_empty() {
            self.queue.insert(key(slots));
        } else if slots.held == 0 {
            self.networks.remove(&network);
        }

        out
    }

    /// Gives a free slot to a call of the network to the canister
    fn take(&mut self, network: IpAddr, canister_id: Principal) {
        self.free -= 1;
        *self.canisters.entry(canister_id).or_default() += 1;
        *self.prefixes.entry(prefix_key(network)).or_default() += 1;

        let turn = self.tick();
        self.update(network, |x| {
            x.held += 1;
            x.turn = turn;
        });
    }

    /// Gives a free slot to the first waiting call, in the queue's order, whose
    /// network, its prefix and canister don't hold all of their own
    fn grant_next(
        &mut self,
        canister_slots: usize,
        network_slots: usize,
        prefix_slots: usize,
    ) -> Option<Grant> {
        if self.free == 0 {
            return None;
        }

        // In the queue's order, the networks that hold all of their own come last
        let (network, index) = self
            .queue
            .iter()
            .take_while(|&&(held, ..)| held < network_slots)
            .filter(|&&(.., network)| self.held_in_prefix(network) < prefix_slots)
            .find_map(|&(.., network)| {
                let index = self
                    .networks
                    .get(&network)?
                    .waiting
                    .iter()
                    .position(|x| self.held_by(x.canister_id) < canister_slots)?;
                Some((network, index))
            })?;

        let waiter = self.update(network, |x| x.waiting.remove(index))?;
        self.take(network, waiter.canister_id);

        Some(Grant {
            network,
            canister_id: waiter.canister_id,
            tx: waiter.tx,
        })
    }

    /// Takes back a slot & gives out every one that waiting calls can take now
    fn release(
        &mut self,
        network: IpAddr,
        canister_id: Principal,
        canister_slots: usize,
        network_slots: usize,
        prefix_slots: usize,
    ) -> Vec<Grant> {
        let turn = self.tick();
        self.update(network, |x| {
            x.held = x.held.saturating_sub(1);
            x.turn = turn;
        });
        match self.canisters.get_mut(&canister_id) {
            Some(v) if *v > 1 => *v -= 1,
            _ => {
                self.canisters.remove(&canister_id);
            }
        }
        match self.prefixes.get_mut(&prefix_key(network)) {
            Some(v) if *v > 1 => *v -= 1,
            _ => {
                self.prefixes.remove(&prefix_key(network));
            }
        }
        self.free += 1;

        let mut grants = vec![];
        while let Some(v) = self.grant_next(canister_slots, network_slots, prefix_slots) {
            grants.push(v);
        }
        grants
    }

    /// Takes a call that doesn't wait anymore out of the queue
    fn cancel(&mut self, network: IpAddr, id: u64) {
        let waits = self
            .networks
            .get(&network)
            .is_some_and(|x| x.waiting.iter().any(|v| v.id == id));

        if waits {
            self.update(network, |x| x.waiting.retain(|v| v.id != id));
        }
    }
}

impl CallSlots {
    /// The slots, of which the networks of a prefix may hold all
    pub fn new(slots: usize, canister_slots: usize, network_slots: usize) -> Self {
        let slots = slots.max(1);

        Self {
            state: Mutex::new(SlotsState {
                free: slots,
                canisters: AHashMap::new(),
                prefixes: AHashMap::new(),
                networks: AHashMap::new(),
                queue: BTreeSet::new(),
                counter: 0,
            }),
            canister_slots: canister_slots.max(1),
            network_slots: network_slots.max(1),
            prefix_slots: slots,
        }
    }

    /// The same, of which the networks of a prefix (see `prefix_key()`) may
    /// hold `prefix_slots`
    pub fn with_prefix_slots(mut self, prefix_slots: usize) -> Self {
        self.prefix_slots = prefix_slots.max(1);
        self
    }

    fn lock(&self) -> MutexGuard<'_, SlotsState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends the slots given to waiting calls. Outside of the lock: if a call
    /// has just stopped waiting, its slot comes back right away (dropping it locks).
    fn send(self: &Arc<Self>, grants: Vec<Grant>) {
        for v in grants {
            let _ = v.tx.send(CallSlot {
                slots: self.clone(),
                network: v.network,
                canister_id: v.canister_id,
            });
        }
    }

    /// Waits for a slot for a call of a client in the network to the canister
    pub async fn acquire(
        self: &Arc<Self>,
        network: IpAddr,
        canister_id: Principal,
    ) -> Option<CallSlot> {
        let mut waiting = {
            let mut state = self.lock();

            // Slots are free while calls wait only if those can't take them
            if state.free > 0
                && state.held_by(canister_id) < self.canister_slots
                && state.held_in(network) < self.network_slots
                && state.held_in_prefix(network) < self.prefix_slots
            {
                state.take(network, canister_id);
                drop(state);

                return Some(CallSlot {
                    slots: self.clone(),
                    network,
                    canister_id,
                });
            }

            let (tx, rx) = oneshot::channel();
            let id = state.tick();
            state.update(network, |x| {
                x.waiting.push_back(Waiter {
                    id,
                    canister_id,
                    tx,
                });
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
    pub fn available(&self) -> usize {
        self.lock().free
    }

    /// Slots held by the calls to the canister
    #[cfg(test)]
    pub fn held_by(&self, canister_id: Principal) -> usize {
        self.lock().held_by(canister_id)
    }

    /// Slots held by the network
    #[cfg(test)]
    pub fn held(&self, network: IpAddr) -> usize {
        self.lock().held_in(network)
    }

    /// Slots held by the networks of the network's prefix
    #[cfg(test)]
    pub fn held_in_prefix(&self, network: IpAddr) -> usize {
        self.lock().held_in_prefix(network)
    }

    /// Calls waiting for a slot
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.lock().networks.values().map(|x| x.waiting.len()).sum()
    }
}

impl Debug for CallSlots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.lock();
        f.debug_struct("CallSlots")
            .field("free", &state.free)
            .field("canister_slots", &self.canister_slots)
            .field("network_slots", &self.network_slots)
            .field("prefix_slots", &self.prefix_slots)
            .finish_non_exhaustive()
    }
}

/// A slot held by a call, given back when dropped
pub struct CallSlot {
    slots: Arc<CallSlots>,
    network: IpAddr,
    canister_id: Principal,
}

impl Debug for CallSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallSlot")
            .field("network", &self.network)
            .field("canister_id", &self.canister_id)
            .finish_non_exhaustive()
    }
}

impl Drop for CallSlot {
    fn drop(&mut self) {
        let grants = self.slots.lock().release(
            self.network,
            self.canister_id,
            self.slots.canister_slots,
            self.slots.network_slots,
            self.slots.prefix_slots,
        );
        self.slots.send(grants);
    }
}

/// A call waiting for a slot
struct Waiting<'a> {
    slots: &'a CallSlots,
    network: IpAddr,
    id: u64,
    rx: oneshot::Receiver<CallSlot>,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        // Gives up its place if it's still waiting. If it already got a slot,
        // that's in `rx` and comes back when it's dropped, after the lock is.
        self.slots.lock().cancel(self.network, self.id);
    }
}

#[cfg(test)]
mod test {
    use tokio_test::{assert_pending, assert_ready, task::spawn};

    use super::*;

    fn ip(v: &str) -> IpAddr {
        v.parse().unwrap()
    }

    fn canister(i: u8) -> Principal {
        Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, i, 1, 1])
    }

    /// Up to the slots are handed out right away, at most the canister's own to
    /// the calls to one canister. A call to a canister that holds all of its own
    /// doesn't hold up the calls to the others.
    #[test]
    fn test_call_slots_are_bounded() {
        let slots = Arc::new(CallSlots::new(3, 2, 3));
        let net = ip("10.0.0.0");

        let a1 = assert_ready!(spawn(slots.acquire(net, canister(1))).poll()).unwrap();
        let a2 = assert_ready!(spawn(slots.acquire(net, canister(1))).poll()).unwrap();
        assert_eq!(slots.held_by(canister(1)), 2);

        // The canister holds all of its own: its call waits, another canister's
        // doesn't wait for it
        let mut a3 = spawn(slots.acquire(net, canister(1)));
        assert_pending!(a3.poll());
        let b1 = assert_ready!(spawn(slots.acquire(net, canister(2))).poll()).unwrap();
        assert_eq!(slots.available(), 0);

        // All of them are taken
        let mut b2 = spawn(slots.acquire(net, canister(2)));
        assert_pending!(b2.poll());
        assert_eq!(slots.waiting(), 2);

        // The call that came first is passed over: its canister still holds all
        // of its own
        drop(b1);
        let b2 = assert_ready!(b2.poll()).unwrap();
        assert_pending!(a3.poll());

        // Until one of them frees up
        drop(a1);
        let a3 = assert_ready!(a3.poll()).unwrap();
        assert_eq!(slots.held_by(canister(1)), 2);

        drop((a2, a3, b2));
        assert_eq!(slots.available(), 3);
        assert_eq!(slots.waiting(), 0);
        assert!(slots.lock().networks.is_empty());
        assert!(slots.lock().canisters.is_empty());
    }

    /// A slot that frees up goes to the network that holds the fewest, however
    /// many calls the others have waiting & however long they wait: the calls of
    /// many clients of a network, to many canisters, don't hold up other networks.
    /// Among the networks that hold as many, to the one that got or gave back a
    /// slot the longest ago.
    #[test]
    fn test_call_slots_are_handed_out_fairly() {
        let slots = Arc::new(CallSlots::new(2, 2, 2));
        let (busy, other, third) = (ip("2001:db8::"), ip("10.0.0.0"), ip("10.0.1.0"));

        // A network takes all of the slots, and queues up many more calls
        let mut held = (0..2)
            .map(|i| assert_ready!(spawn(slots.acquire(busy, canister(i))).poll()).unwrap())
            .collect::<Vec<_>>();
        let mut queued = (10..30)
            .map(|i| spawn(slots.acquire(busy, canister(i))))
            .collect::<Vec<_>>();
        for v in &mut queued {
            assert_pending!(v.poll());
        }

        // Then come the others
        let mut a = spawn(slots.acquire(other, canister(100)));
        assert_pending!(a.poll());
        let mut b = spawn(slots.acquire(third, canister(101)));
        assert_pending!(b.poll());

        // They get the slots that free up first, in the order they came
        drop(held.pop());
        let a = assert_ready!(a.poll()).unwrap();
        assert_pending!(b.poll());
        drop(held.pop());
        let b = assert_ready!(b.poll()).unwrap();
        assert!(queued.iter_mut().all(|v| v.poll().is_pending()));
        assert_eq!(slots.held(busy), 0);

        // `other` has another call waiting when it gives back its slot. `busy`
        // gave back its own before: it's first among those holding none.
        let mut a2 = spawn(slots.acquire(other, canister(100)));
        assert_pending!(a2.poll());
        drop(a);
        let q = assert_ready!(queued[0].poll()).unwrap();
        assert_pending!(a2.poll());

        // Then `other` again, holding fewer than `busy`
        drop(b);
        let a2 = assert_ready!(a2.poll()).unwrap();
        assert!(queued.iter_mut().skip(1).all(|v| v.poll().is_pending()));
        assert_eq!(slots.held(busy), 1);
        assert_eq!(slots.held(other), 1);
        assert_eq!(slots.waiting(), 19);

        drop((q, a2, queued));
        assert_eq!(slots.available(), 2);
        assert!(slots.lock().networks.is_empty());
    }

    /// A network holds at most its own slots, and only the slots held count: its
    /// calls waiting for a canister that holds all of its own don't keep the
    /// network's calls to other canisters waiting
    #[test]
    fn test_network_holds_at_most_its_own_slots() {
        let slots = Arc::new(CallSlots::new(4, 1, 2));
        let (net, other) = (ip("10.0.0.0"), ip("10.0.1.0"));

        // Another network holds the canister's only slot, many calls of the
        // network wait for it
        let held = assert_ready!(spawn(slots.acquire(other, canister(1))).poll()).unwrap();
        let mut waiting = (0..10)
            .map(|_| spawn(slots.acquire(net, canister(1))))
            .collect::<Vec<_>>();
        for v in &mut waiting {
            assert_pending!(v.poll());
        }

        // Its calls to other canisters get slots, up to its own
        let a = assert_ready!(spawn(slots.acquire(net, canister(2))).poll()).unwrap();
        let b = assert_ready!(spawn(slots.acquire(net, canister(3))).poll()).unwrap();
        let mut c = spawn(slots.acquire(net, canister(4)));
        assert_pending!(c.poll());
        assert_eq!(slots.held(net), 2);

        // The slot left goes to another network
        assert_eq!(slots.available(), 1);
        let d = assert_ready!(spawn(slots.acquire(ip("10.0.2.0"), canister(4))).poll()).unwrap();

        // Once one of the network's own is free, it goes to its first call that
        // can take it
        drop(d);
        assert_pending!(c.poll());
        drop(a);
        let c = assert_ready!(c.poll()).unwrap();
        assert!(waiting.iter_mut().all(|v| v.poll().is_pending()));

        // The canister's slot doesn't go to it while it holds all of its own
        drop(held);
        assert!(waiting.iter_mut().all(|v| v.poll().is_pending()));
        drop(b);
        let w = assert_ready!(waiting[0].poll()).unwrap();
        assert!(waiting.iter_mut().skip(1).all(|v| v.poll().is_pending()));
        assert_eq!(slots.held(net), 2);

        drop((c, w, waiting));
        assert_eq!(slots.available(), 4);
        assert!(slots.lock().networks.is_empty());
        assert!(slots.lock().canisters.is_empty());
    }

    /// The networks of an IPv6 /32 hold at most the prefix's slots between them,
    /// however many they are and however few each holds: once they do, their calls
    /// are passed over, and the free slots go to the others. One of the prefix's
    /// slots that frees up goes to its networks again, in the queue's order. IPv4
    /// networks aren't grouped further.
    #[test]
    fn test_prefix_holds_at_most_its_own_slots() {
        let slots = Arc::new(CallSlots::new(6, 6, 2).with_prefix_slots(2));
        let prefix = |i: u8| ip(&format!("2001:db8:{i:x}::"));
        let (v4, v4_other) = (ip("10.0.0.0"), ip("10.0.1.0"));

        // Two of its networks hold the prefix's slots, its many others wait
        let mut held = (1..=2)
            .map(|i| assert_ready!(spawn(slots.acquire(prefix(i), canister(i))).poll()).unwrap())
            .collect::<Vec<_>>();
        let mut waiting = (3..40)
            .map(|i| spawn(slots.acquire(prefix(i), canister(i))))
            .collect::<Vec<_>>();
        for v in &mut waiting {
            assert_pending!(v.poll());
        }
        assert_eq!(slots.held_in_prefix(prefix(1)), 2);
        assert_eq!(slots.available(), 4);

        // The others get the slots left, as many as their networks may hold
        let others = [v4, v4, v4_other, v4_other]
            .map(|net| assert_ready!(spawn(slots.acquire(net, canister(100))).poll()).unwrap());
        assert_eq!(slots.available(), 0);

        // Another's slot that frees up doesn't go to the prefix's networks
        let [o1, others @ ..] = others;
        drop(o1);
        assert!(waiting.iter_mut().all(|v| v.poll().is_pending()));
        assert_eq!(slots.available(), 1);

        // One of the prefix's does, to the first of them
        drop(held.pop());
        held.push(assert_ready!(waiting[0].poll()).unwrap());
        assert!(waiting.iter_mut().skip(1).all(|v| v.poll().is_pending()));
        assert_eq!(slots.held_in_prefix(prefix(1)), 2);
        assert_eq!(slots.available(), 1);

        drop((held, others, waiting));
        assert_eq!(slots.available(), 6);
        assert!(slots.lock().networks.is_empty());
        assert!(slots.lock().prefixes.is_empty());
        assert!(slots.lock().canisters.is_empty());
    }

    /// A call that stops waiting gives up its place, and a slot that it was given
    /// meanwhile comes back
    #[test]
    fn test_cancelled_call_gives_back_its_slot() {
        let slots = Arc::new(CallSlots::new(1, 1, 1));
        let net = ip("10.0.0.0");

        let held = assert_ready!(spawn(slots.acquire(net, canister(1))).poll()).unwrap();
        let mut a = spawn(slots.acquire(net, canister(2)));
        assert_pending!(a.poll());
        let mut b = spawn(slots.acquire(ip("10.0.1.0"), canister(3)));
        assert_pending!(b.poll());

        // Stops waiting before it gets one
        drop(a);
        assert_eq!(slots.waiting(), 1);

        // Gets one, but stops waiting before it sees it
        drop(held);
        assert_eq!(slots.waiting(), 0);
        drop(b);
        assert_eq!(slots.available(), 1);
        assert!(slots.lock().networks.is_empty());
        assert!(slots.lock().canisters.is_empty());
    }
}

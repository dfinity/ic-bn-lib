//! Pacing of the orders that the dispatched tasks create at the CA (see `OrderBudget`)

use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    hash::Hash,
};

use candid::Principal;
use ic_custom_domains_canister_api::{OrderLimits as OrderLimitsArg, OrderRate};
use ic_stable_structures::{Storable, storable::Bound};

use crate::{registry::Registrant, state::UtcTimestamp, task_index::OrderNeed};

/// A token bucket's limits: it holds up to `burst` tokens and gains one every `interval` seconds
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub burst: u32,
    pub interval: u64,
}

/// The limits that `OrderBudget` applies
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderLimits {
    /// Orders of new certificates (see `OrderNeed::New`) of the whole ACME account
    pub account: Rate,
    /// Orders of new certificates for the names under one registrable domain
    pub domain: Rate,
    /// Orders of new certificates for the names of one canister
    pub canister: Rate,
    /// Most times that failed orders of a registrant halve its rate and burst
    pub max_shrink: u32,
    /// Time after which one failed order of a registrant no longer shrinks its rate, counted
    /// from its last one (see `RegistrantBudget`)
    pub failure_decay: u64,
}

// Let's Encrypt allows an account 300 new orders every 3 hours, refilled at 1 every 36 seconds
// ("New Orders per Account", https://letsencrypt.org/docs/rate-limits/, as of 2026-08). Renewals,
// i.e. orders for the exact set of names of an earlier certificate, are exempt from it. It
// allows 50 new certificates per registered domain every 7 days, refilled at 1 every 202
// minutes, whichever account orders them ("New Certificates per Registered Domain"), and 5
// failed authorizations per name and account every hour ("Authorization Failures per Identifier
// per Account").

/// Orders of new certificates of the account: a third of Let's Encrypt's burst (300) and three
/// quarters of its rate (1 every 36s), so that the account never runs out, whatever else orders
/// certificates with it
const ACCOUNT_RATE: Rate = Rate {
    burst: 100,
    interval: 48,
};

/// Orders of new certificates for one registrable domain: about 10 times the rate at which Let's
/// Encrypt issues new certificates for one, which leaves room for retries
const DOMAIN_RATE: Rate = Rate {
    burst: 10,
    interval: 20 * 60,
};

/// Orders of new certificates for one canister: higher, as a canister may serve the domains of
/// many registrants (e.g. a hosting service). Its burst and rate let it onboard 1000 domains
/// (`MAX_UNISSUED_PER_CANISTER`) within a day, a bit over half of the account's rate.
const CANISTER_RATE: Rate = Rate {
    burst: 100,
    interval: 90,
};

/// A registrant whose orders keep failing gets down to 1/64 of its rate (e.g. one order every
/// 21 hours for a registrable domain), and one at a time
const MAX_SHRINK: u32 = 6;

/// Failed orders of a registrant are forgotten one a day after its last one (see
/// `RegistrantBudget`)
const FAILURE_DECAY: u64 = 24 * 60 * 60;

impl Default for OrderLimits {
    fn default() -> Self {
        Self {
            account: ACCOUNT_RATE,
            domain: DOMAIN_RATE,
            canister: CANISTER_RATE,
            max_shrink: MAX_SHRINK,
            failure_decay: FAILURE_DECAY,
        }
    }
}

impl From<OrderRate> for Rate {
    fn from(rate: OrderRate) -> Self {
        // Zeros are refused when set (see `check_order_limits`)
        Self {
            burst: rate.burst.max(1),
            interval: rate.interval_secs.max(1),
        }
    }
}

impl From<OrderLimitsArg> for OrderLimits {
    fn from(limits: OrderLimitsArg) -> Self {
        Self {
            account: limits.account.into(),
            domain: limits.registrable_domain.into(),
            canister: limits.canister.into(),
            ..Self::default()
        }
    }
}

/// Checks the order limits of the init argument (see `InitArg::order_limits`): each rate needs a
/// burst and an interval. A zero burst wouldn't stop the orders, as a budget holds at least one,
/// and a zero interval isn't a rate.
pub fn check_order_limits(limits: &OrderLimitsArg) -> Result<(), String> {
    for (name, rate) in [
        ("account", limits.account),
        ("registrable_domain", limits.registrable_domain),
        ("canister", limits.canister),
    ] {
        if rate.burst == 0 || rate.interval_secs == 0 {
            return Err(format!(
                "the {name} rate needs a positive burst and interval_secs ({rate:?})"
            ));
        }
    }
    Ok(())
}

/// The order limits set with the init argument (see `InitArg::order_limits`), if any, as kept in
/// stable memory (see `storage::ORDER_LIMITS`): a version (1, or 0 if none are set), then the
/// burst (u32) and the interval (u64) of the account's, the registrable domain's and the
/// canister's rates, little-endian. A version that this one doesn't know of reads as none set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoredOrderLimits(pub Option<OrderLimitsArg>);

const STORED_ORDER_LIMITS_SIZE: u32 = 37;

impl Storable for StoredOrderLimits {
    const BOUND: Bound = Bound::Bounded {
        max_size: STORED_ORDER_LIMITS_SIZE,
        is_fixed_size: true,
    };

    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(STORED_ORDER_LIMITS_SIZE as usize);
        bytes.push(u8::from(self.0.is_some()));
        let limits = self.0.map_or([(0, 0); 3], |limits| {
            [limits.account, limits.registrable_domain, limits.canister]
                .map(|rate| (rate.burst, rate.interval_secs))
        });
        for (burst, interval) in limits {
            bytes.extend_from_slice(&burst.to_le_bytes());
            bytes.extend_from_slice(&interval.to_le_bytes());
        }
        bytes
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        if bytes.len() != STORED_ORDER_LIMITS_SIZE as usize || bytes[0] != 1 {
            return Self(None);
        }
        let rate = |i: usize| {
            let at = 1 + 12 * i;
            OrderRate {
                burst: u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()),
                interval_secs: u64::from_le_bytes(bytes[at + 4..at + 12].try_into().unwrap()),
            }
        };
        Self(Some(OrderLimitsArg {
            account: rate(0),
            registrable_domain: rate(1),
            canister: rate(2),
        }))
    }
}

/// Longest pause of orders after a rate limit of the whole account: the window of Let's
/// Encrypt's new orders per account (3 hours). Bounds what a wrong retry time does.
pub const MAX_ACCOUNT_PAUSE: u64 = 3 * 60 * 60;

/// Pause of orders after a rate limit of the whole account, if the CA gave no retry time
pub const DEFAULT_ACCOUNT_PAUSE: u64 = 5 * 60;

/// Most tasks held back by one registrant's budget that it keeps, for orders given back to it to
/// let go earlier (see `OrderBudget::give_back`): as many as one canister may have registrations
/// pending (`MAX_UNISSUED_PER_CANISTER`). Others just wait until their time.
const MAX_KEPT_HELD_BACK: usize = 1_000;

/// A task that the budget of its registrant held back (see `OrderBudget::hold_back`), for an
/// order given back to that budget to let go earlier (see `OrderBudget::give_back`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBack {
    /// The name of the task
    pub name: String,
    /// When it was held back until (its `deferred_until`)
    pub until: UtcTimestamp,
    /// Its registrant, whose other budget has to let it go as well
    pub registrant: Registrant,
    /// When its registration expires if it's still held back then, if it does (see
    /// `OrderBudget::hold_back`)
    pub expires_at: Option<UtcTimestamp>,
    /// The time that it reserved of the budget that holds it back (see
    /// `RegistrantBudget::held_back_until`): one interval of the budget's rate then, or none if
    /// its registration expires before its time. A task let go gives it back if no task held
    /// back after it reserved one (see `RegistrantBudgets::release`).
    pub reserved: u64,
}

/// A token bucket, refilled as time goes on (see `Rate`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bucket {
    /// Tokens at `refilled_at`
    tokens: u32,
    /// Time up to which tokens were added
    refilled_at: UtcTimestamp,
}

impl Bucket {
    /// A full bucket
    const fn full(rate: Rate, now: UtcTimestamp) -> Self {
        Self {
            tokens: rate.burst,
            refilled_at: now,
        }
    }

    /// Tokens at `now`
    fn available(&self, rate: Rate, now: UtcTimestamp) -> u32 {
        let gained = now.saturating_sub(self.refilled_at) / rate.interval.max(1);
        u32::try_from(gained)
            .unwrap_or(u32::MAX)
            .saturating_add(self.tokens)
            .min(rate.burst)
    }

    /// When it holds a token, at `now` or later
    fn next_token_at(&self, rate: Rate, now: UtcTimestamp) -> UtcTimestamp {
        if self.available(rate, now) > 0 {
            now
        } else {
            self.refilled_at.saturating_add(rate.interval.max(1))
        }
    }

    /// Adds the tokens gained by `now`
    fn refill(&mut self, rate: Rate, now: UtcTimestamp) {
        let interval = rate.interval.max(1);
        let gained = now.saturating_sub(self.refilled_at) / interval;
        self.tokens = self.available(rate, now);
        self.refilled_at = if self.tokens >= rate.burst {
            now
        } else {
            self.refilled_at
                .saturating_add(gained.saturating_mul(interval))
        };
    }

    /// Takes a token at `now`, if it has one
    fn take(&mut self, rate: Rate, now: UtcTimestamp) {
        self.refill(rate, now);
        self.tokens = self.tokens.saturating_sub(1);
    }

    /// Gives a token back at `now`
    fn give_back(&mut self, rate: Rate, now: UtcTimestamp) {
        self.refill(rate, now);
        self.tokens = self.tokens.saturating_add(1).min(rate.burst);
    }
}

/// The order budget of a registrant (a registrable domain or a canister): a token bucket whose
/// rate and burst halve with every failed order (up to `OrderLimits::max_shrink` times) until
/// the failures decay or successful orders make up for them. They decay one per
/// `OrderLimits::failure_decay` after the last one, and a new one starts that over: six failures
/// at once take six days to be forgotten without other results, and a registrant whose orders
/// keep failing stays at its smallest rate (e.g. one order every 21 hours for a registrable
/// domain) as long as one of them fails every day. Each successful order makes up for one at
/// once, so a registrant whose orders succeed again gets its rate back after as many.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RegistrantBudget {
    bucket: Bucket,
    /// Failed orders at `failed_at`
    failures: u32,
    /// Time of the last failed order, or a whole number of decay intervals after it (see
    /// `RegistrantBudgets::record_success`), from which the failures decay
    failed_at: UtcTimestamp,
    /// The time up to which the tasks that this budget holds back have its orders reserved,
    /// one interval of its rate after each other (see `OrderBudget::hold_back`): the next one
    /// is held back until an interval later. Only tasks whose registrations don't expire before
    /// their times reserve them. A task let go for an order given back gives its time back if
    /// it's the last one (see `RegistrantBudgets::release`).
    held_back_until: UtcTimestamp,
    /// The tasks that this budget holds back, by time, up to `MAX_KEPT_HELD_BACK` (see
    /// `HeldBack`)
    held_back: VecDeque<HeldBack>,
}

impl RegistrantBudget {
    const fn new(base: Rate, now: UtcTimestamp) -> Self {
        Self {
            bucket: Bucket::full(base, now),
            failures: 0,
            failed_at: now,
            held_back_until: 0,
            held_back: VecDeque::new(),
        }
    }

    /// Failed orders that count at `now`
    fn failures_at(&self, limits: &OrderLimits, now: UtcTimestamp) -> u32 {
        let decayed = now.saturating_sub(self.failed_at) / limits.failure_decay.max(1);
        self.failures
            .saturating_sub(u32::try_from(decayed).unwrap_or(u32::MAX))
    }

    /// Its rate at `now`
    fn rate(&self, base: Rate, limits: &OrderLimits, now: UtcTimestamp) -> Rate {
        let shrink = self.failures_at(limits, now).min(limits.max_shrink).min(16);
        Rate {
            burst: (base.burst >> shrink).max(1),
            interval: base.interval.saturating_mul(1 << shrink),
        }
    }

    /// Whether it is as a new one at `now`, so that it needn't be kept
    fn is_fresh(&self, base: Rate, limits: &OrderLimits, now: UtcTimestamp) -> bool {
        self.failures_at(limits, now) == 0
            && self.held_back_until <= now
            && self.held_back.back().is_none_or(|task| task.until <= now)
            && self.bucket.available(self.rate(base, limits, now), now) >= base.burst
    }

    /// Forgets the tasks that it holds back whose times came at `now`, which are dispatched as
    /// any other task, and if `expired`, those whose registrations expired while held back
    /// (see `HeldBack::expires_at`), which are gone
    fn forget_held_back(&mut self, now: UtcTimestamp, expired: bool) {
        while self.held_back.front().is_some_and(|held| held.until <= now) {
            self.held_back.pop_front();
        }
        if expired {
            self.held_back
                .retain(|held| held.expires_at.is_none_or(|at| at > now));
        }
    }
}

/// The budgets of the registrants of one kind (registrable domains or canisters)
#[derive(Debug)]
struct RegistrantBudgets<K> {
    base: Rate,
    budgets: HashMap<K, RegistrantBudget>,
}

impl<K: Hash + Eq + Clone> RegistrantBudgets<K> {
    fn new(base: Rate) -> Self {
        Self {
            base,
            budgets: HashMap::new(),
        }
    }

    /// When `key` may order next, at `now` or later
    fn next_order_at(&self, key: &K, limits: &OrderLimits, now: UtcTimestamp) -> UtcTimestamp {
        self.budgets.get(key).map_or(now, |budget| {
            let rate = budget.rate(self.base, limits, now);
            budget.bucket.next_token_at(rate, now)
        })
    }

    /// Number of orders that `key` has left at `now`
    fn available(&self, key: &K, limits: &OrderLimits, now: UtcTimestamp) -> u32 {
        self.budgets.get(key).map_or(self.base.burst, |budget| {
            let rate = budget.rate(self.base, limits, now);
            budget.bucket.available(rate, now)
        })
    }

    /// The earliest time after the tasks of `key` held back so far that another one may order
    /// at, if any are held back at `now`: one interval of its rate after the last one
    fn after_held_back(&self, key: &K, limits: &OrderLimits, now: UtcTimestamp) -> UtcTimestamp {
        self.budgets
            .get(key)
            .filter(|budget| budget.held_back_until > now)
            .map_or(now, |budget| {
                let rate = budget.rate(self.base, limits, now);
                budget.held_back_until.saturating_add(rate.interval)
            })
    }

    /// The time that `key` would hold a task back until if it has no order left at `now` once
    /// `taken` more are taken: when it has one, after the tasks it holds back (see
    /// `after_held_back`). `None` if it has one left.
    fn hold_back_until(
        &self,
        key: &K,
        taken: u32,
        limits: &OrderLimits,
        now: UtcTimestamp,
    ) -> Option<UtcTimestamp> {
        let (rate, mut bucket) = self
            .budgets
            .get(key)
            .map_or((self.base, Bucket::full(self.base, now)), |budget| {
                (budget.rate(self.base, limits, now), budget.bucket)
            });
        for _ in 0..taken {
            bucket.take(rate, now);
        }
        let next = bucket.next_token_at(rate, now);
        (next > now).then(|| next.max(self.after_held_back(key, limits, now)))
    }

    /// Holds back `task` (until `task.until`, see `hold_back_until`), reserving that time of
    /// `key` (see `HeldBack::reserved`), and keeps it for an order given back to it to let go
    /// earlier (see `release`). One whose registration expires before then (see
    /// `HeldBack::expires_at`) reserves nothing, as it won't use the time: the next one is held
    /// back until the same time. A reservation thus never outlives its task, as a pending task
    /// can't be removed or replaced before its registration expires.
    fn hold_back(&mut self, key: &K, mut task: HeldBack, limits: &OrderLimits, now: UtcTimestamp) {
        self.update(key, limits, now, |budget, rate| {
            let lives = task
                .expires_at
                .is_none_or(|expires_at| task.until < expires_at);
            task.reserved = if lives { rate.interval } else { 0 };
            if lives {
                budget.held_back_until = budget.held_back_until.max(task.until);
            }
            // Those whose times came are dispatched as any other task, and those whose
            // registrations expired make room if it keeps too many
            budget.forget_held_back(now, false);
            if budget.held_back.len() >= MAX_KEPT_HELD_BACK {
                budget.forget_held_back(now, true);
            }
            if budget.held_back.len() < MAX_KEPT_HELD_BACK {
                // After those held back until the same time, which came first
                let at = budget
                    .held_back
                    .partition_point(|held| held.until <= task.until);
                budget.held_back.insert(at, task);
            }
        });
    }

    /// Lets go the first task that `key` holds back until later than `now` (whose registration
    /// hasn't expired) that the registrant's other budget lets go earlier, for an order given
    /// back to it. If it had the last time reserved (see `HeldBack::reserved`), it gives that
    /// back: the next task held back comes after the last one that a task held back still has.
    /// Otherwise the tasks held back after it keep their times, and the next one comes after
    /// them, so that no two have the same: its time isn't reserved anymore, and the order that
    /// the budget gains then goes to whichever task asks first. `other` tells the time that the
    /// other budget would hold a task back until, if any (see `hold_back_until`). Returns the
    /// task, and that time. The tasks before it stay held back as they are.
    fn release(
        &mut self,
        key: &K,
        now: UtcTimestamp,
        other: impl Fn(&HeldBack) -> Option<UtcTimestamp>,
    ) -> Option<(HeldBack, Option<UtcTimestamp>)> {
        let budget = self.budgets.get_mut(key)?;
        budget.forget_held_back(now, true);
        let (at, until) = budget.held_back.iter().enumerate().find_map(|(at, task)| {
            let until = other(task);
            until
                .is_none_or(|until| until < task.until)
                .then_some((at, until))
        })?;
        let task = budget.held_back.remove(at)?;
        // The tasks held back after it keep their times, which the next one mustn't get as well.
        // If it had the last one, the last one is now that of the last task that reserved one.
        if task.reserved > 0 && task.until >= budget.held_back_until {
            budget.held_back_until = budget
                .held_back
                .iter()
                .rev()
                .find(|held| held.reserved > 0)
                .map_or(0, |held| held.until);
        }
        Some((task, until))
    }

    /// Changes the budget of `key` with `f`
    fn update(
        &mut self,
        key: &K,
        limits: &OrderLimits,
        now: UtcTimestamp,
        f: impl FnOnce(&mut RegistrantBudget, Rate),
    ) {
        let base = self.base;
        let budget = self
            .budgets
            .entry(key.clone())
            .or_insert_with(|| RegistrantBudget::new(base, now));
        let rate = budget.rate(base, limits, now);
        f(budget, rate);
    }

    fn take(&mut self, key: &K, limits: &OrderLimits, now: UtcTimestamp) {
        self.update(key, limits, now, |budget, rate| {
            budget.bucket.take(rate, now)
        });
    }

    fn give_back(&mut self, key: &K, limits: &OrderLimits, now: UtcTimestamp) {
        self.update(key, limits, now, |budget, rate| {
            budget.bucket.give_back(rate, now)
        });
    }

    fn record_failure(&mut self, key: &K, limits: &OrderLimits, now: UtcTimestamp) {
        let base = self.base;
        self.update(key, limits, now, |budget, rate| {
            // Tokens gained before the failure at the rate until then
            budget.bucket.refill(rate, now);
            budget.failures = budget
                .failures_at(limits, now)
                .saturating_add(1)
                .min(limits.max_shrink);
            budget.failed_at = now;
            // A smaller burst applies from now on
            let rate = budget.rate(base, limits, now);
            budget.bucket.tokens = budget.bucket.tokens.min(rate.burst);
        });
    }

    /// Records a successful order, which makes up for a failed one. The others keep decaying as
    /// they did: the time since the last whole decay interval still counts.
    fn record_success(&mut self, key: &K, limits: &OrderLimits, now: UtcTimestamp) {
        if let Some(budget) = self.budgets.get_mut(key) {
            let rate = budget.rate(self.base, limits, now);
            budget.bucket.refill(rate, now);
            let decay = limits.failure_decay.max(1);
            let decayed = now.saturating_sub(budget.failed_at) / decay;
            budget.failures = budget.failures_at(limits, now).saturating_sub(1);
            budget.failed_at = budget
                .failed_at
                .saturating_add(decayed.saturating_mul(decay));
        }
    }

    /// Forgets the budgets that are as new ones
    fn prune(&mut self, limits: &OrderLimits, now: UtcTimestamp) {
        let base = self.base;
        self.budgets
            .retain(|_, budget| !budget.is_fresh(base, limits, now));
    }
}

/// Paces the orders of certificates that the dispatched tasks create at the CA, which all
/// tasks share as they use one ACME account. Kept on the heap only, so an upgrade resets it,
/// and the tasks that it held back go in their turns (see `Registry::held_back_at_load`).
///
/// - Orders of new certificates (see `OrderNeed::New`) are paced below the CA's limit of new
///   orders per account (see `ACCOUNT_RATE`). Renewals of certificates are not, as Let's
///   Encrypt exempts them from it: they keep being dispatched when new orders can't be.
/// - Orders of new certificates are paced per registrant as well, by registrable domain and by
///   canister (see `Registrant`), with a rate that shrinks with every failed order of the
///   registrant (see `RegistrantBudget`): one registrant's names can only use a bounded share of
///   the account's orders, which shrinks further the more of them fail at the CA.
/// - After a rate limit of the whole account, no orders of that kind (new certificates, or any
///   if a renewal got it) are dispatched until the time the CA said, or `DEFAULT_ACCOUNT_PAUSE`
///   (at most `MAX_ACCOUNT_PAUSE`).
#[derive(Debug)]
pub struct OrderBudget {
    limits: OrderLimits,
    /// Orders of new certificates of the account
    account: Bucket,
    /// No orders of new certificates until then
    new_orders_paused_until: UtcTimestamp,
    /// No orders at all until then
    orders_paused_until: UtcTimestamp,
    domains: RegistrantBudgets<String>,
    canisters: RegistrantBudgets<Principal>,
}

impl Default for OrderBudget {
    fn default() -> Self {
        Self::new(OrderLimits::default())
    }
}

impl OrderBudget {
    pub fn new(limits: OrderLimits) -> Self {
        Self {
            limits,
            account: Bucket::full(limits.account, 0),
            new_orders_paused_until: 0,
            orders_paused_until: 0,
            domains: RegistrantBudgets::new(limits.domain),
            canisters: RegistrantBudgets::new(limits.canister),
        }
    }

    /// Whether tasks with each order need (see `OrderNeed`, by index) may be dispatched at `now`
    pub fn allowed(&self, now: UtcTimestamp) -> [bool; OrderNeed::COUNT] {
        let orders = now >= self.orders_paused_until;
        let new_orders = orders
            && now >= self.new_orders_paused_until
            && self.account.available(self.limits.account, now) > 0;
        let mut allowed = [false; OrderNeed::COUNT];
        allowed[OrderNeed::None as usize] = true;
        allowed[OrderNeed::Renewal as usize] = orders;
        allowed[OrderNeed::New as usize] = new_orders;
        allowed
    }

    /// When `registrant` may order a new certificate next, at `now` or later
    pub fn next_order_at(&self, registrant: &Registrant, now: UtcTimestamp) -> UtcTimestamp {
        let by_domain = self
            .domains
            .next_order_at(&registrant.domain, &self.limits, now);
        let by_canister = registrant.canister.map_or(now, |canister| {
            self.canisters.next_order_at(&canister, &self.limits, now)
        });
        by_domain.max(by_canister)
    }

    /// Holds back the task `name` of `registrant` that may not order a new certificate at `now`
    /// (see `next_order_at`), and returns when it may. Each budget of the registrant that has no
    /// order left would hold it back on its own: until it has one, after the tasks it holds
    /// back, one interval of its rate after each other. So the tasks held back take turns,
    /// rather than all trying again whenever the budget allows one order, and a budget that has
    /// orders left keeps them for its other tasks. Only the budget that would hold it back
    /// longer does, and keeps it, for an order given back to it to let it go earlier (see
    /// `give_back`). The other one is asked again when that time comes, and holds it back then
    /// if its other tasks took its orders meanwhile: a time that it reserved now would be one
    /// that the task can't use, but other tasks could. Neither reserves one if the task's
    /// registration expires before then: `expires_at` tells when it does if it's held back
    /// until a time, if it does.
    pub fn hold_back(
        &mut self,
        registrant: &Registrant,
        name: &str,
        expires_at: impl FnOnce(UtcTimestamp) -> Option<UtcTimestamp>,
        now: UtcTimestamp,
    ) -> UtcTimestamp {
        let by_domain = self
            .domains
            .hold_back_until(&registrant.domain, 0, &self.limits, now);
        let by_canister = registrant.canister.and_then(|canister| {
            self.canisters
                .hold_back_until(&canister, 0, &self.limits, now)
        });

        let task = |until| HeldBack {
            name: name.to_string(),
            until,
            registrant: registrant.clone(),
            expires_at: expires_at(until),
            reserved: 0,
        };
        match (by_domain, by_canister, registrant.canister) {
            (_, Some(until), Some(canister)) if by_domain.is_none_or(|at| at < until) => {
                self.canisters
                    .hold_back(&canister, task(until), &self.limits, now);
                until
            }
            (Some(until), _, _) => {
                self.domains
                    .hold_back(&registrant.domain, task(until), &self.limits, now);
                until
            }
            _ => now,
        }
    }

    /// Takes what a dispatched task with the order need `need` (of `registrant`, for a new
    /// certificate) may spend
    pub fn take(&mut self, need: OrderNeed, registrant: Option<&Registrant>, now: UtcTimestamp) {
        if need != OrderNeed::New {
            return;
        }
        self.account.take(self.limits.account, now);
        if let Some(registrant) = registrant {
            self.domains.take(&registrant.domain, &self.limits, now);
            if let Some(canister) = &registrant.canister {
                self.canisters.take(canister, &self.limits, now);
            }
        }
    }

    /// Gives back what `take` took for a task that created no order. Each budget of
    /// `registrant` that it's given back to lets go a task that it holds back (see
    /// `hold_back`): the first that the task's other budget lets go earlier than its time, now
    /// if it has an order left (after what the tasks let go before take), or else when it does,
    /// which holds it back then. Returns those tasks, as they were held back, with the times
    /// they are let go at, which apply if they're still held back as they were.
    pub fn give_back(
        &mut self,
        need: OrderNeed,
        registrant: Option<&Registrant>,
        now: UtcTimestamp,
    ) -> Vec<(HeldBack, UtcTimestamp)> {
        if need != OrderNeed::New {
            return Vec::new();
        }
        // Not during a pause after a rate limit of the account (of new orders, or of all), which
        // emptied it
        if now >= self.new_orders_paused_until.max(self.orders_paused_until) {
            self.account.give_back(self.limits.account, now);
        }
        let Some(registrant) = registrant else {
            return Vec::new();
        };
        let limits = self.limits;
        self.domains.give_back(&registrant.domain, &limits, now);
        if let Some(canister) = &registrant.canister {
            self.canisters.give_back(canister, &limits, now);
        }

        // A task of the registrable domain, which waits for its canister
        let mut released = Vec::new();
        let canisters = &self.canisters;
        let task = self.domains.release(&registrant.domain, now, |task| {
            let canister = task.registrant.canister?;
            canisters.hold_back_until(&canister, 0, &limits, now)
        });
        if let Some((task, until)) = task {
            if let (Some(until), Some(canister)) = (until, task.registrant.canister) {
                let held_back = HeldBack {
                    until,
                    ..task.clone()
                };
                self.canisters.hold_back(&canister, held_back, &limits, now);
            }
            released.push((task, until.unwrap_or(now)));
        }

        // A task of the canister, which waits for its registrable domain. The task let go above,
        // if it goes now, takes an order of each of its budgets.
        let Some(canister) = &registrant.canister else {
            return released;
        };
        let goes_now = released
            .first()
            .filter(|(_, at)| *at <= now)
            .map(|(task, _)| task.registrant.clone());
        let taken = u32::from(
            goes_now
                .as_ref()
                .is_some_and(|other| other.canister == Some(*canister)),
        );
        if self.canisters.available(canister, &limits, now) <= taken {
            return released;
        }
        let domains = &self.domains;
        let task = self.canisters.release(canister, now, |task| {
            let domain = &task.registrant.domain;
            let taken = u32::from(
                goes_now
                    .as_ref()
                    .is_some_and(|other| other.domain == *domain),
            );
            domains.hold_back_until(domain, taken, &limits, now)
        });
        if let Some((task, until)) = task {
            if let Some(until) = until {
                let held_back = HeldBack {
                    until,
                    ..task.clone()
                };
                self.domains
                    .hold_back(&task.registrant.domain, held_back, &limits, now);
            }
            released.push((task, until.unwrap_or(now)));
        }
        released
    }

    /// Records that an order of a new certificate of `registrant` failed at the CA
    pub fn record_failure(&mut self, registrant: &Registrant, now: UtcTimestamp) {
        self.domains
            .record_failure(&registrant.domain, &self.limits, now);
        if let Some(canister) = &registrant.canister {
            self.canisters.record_failure(canister, &self.limits, now);
        }
    }

    /// Records that an order of a new certificate of `registrant` succeeded, which makes up for
    /// a failed one
    pub fn record_success(&mut self, registrant: &Registrant, now: UtcTimestamp) {
        self.domains
            .record_success(&registrant.domain, &self.limits, now);
        if let Some(canister) = &registrant.canister {
            self.canisters.record_success(canister, &self.limits, now);
        }
    }

    /// Pauses the orders with the need `need` after the CA rate-limited the whole account for
    /// one, until `retry_at` (if the CA said, see `DEFAULT_ACCOUNT_PAUSE` and
    /// `MAX_ACCOUNT_PAUSE`). Returns when orders with that need may be dispatched again, after
    /// this pause and any longer one.
    pub fn pause(
        &mut self,
        need: OrderNeed,
        retry_at: Option<UtcTimestamp>,
        now: UtcTimestamp,
    ) -> UtcTimestamp {
        let until = retry_at
            .filter(|at| *at > now)
            .unwrap_or(now.saturating_add(DEFAULT_ACCOUNT_PAUSE))
            .min(now.saturating_add(MAX_ACCOUNT_PAUSE));

        match need {
            OrderNeed::None => {}
            // The CA doesn't exempt renewals, so it limits all orders
            OrderNeed::Renewal => {
                self.orders_paused_until = self.orders_paused_until.max(until);
            }
            OrderNeed::New => {
                self.new_orders_paused_until = self.new_orders_paused_until.max(until);
            }
        }
        // The account has no orders of new certificates left until the pause ends, when it has
        // one, and the next ones at its rate. That one isn't taken earlier, as none are
        // dispatched (see `allowed`) or given back (see `give_back`) during the pause. Not
        // backdated by an interval, which a very long one (up to `u64::MAX`) would clamp to 0.
        let end = self.new_orders_paused_until.max(self.orders_paused_until);
        if need != OrderNeed::None {
            self.account = Bucket {
                tokens: 1,
                refilled_at: end,
            };
        }
        match need {
            OrderNeed::None => now,
            OrderNeed::Renewal => self.orders_paused_until,
            OrderNeed::New => end,
        }
    }

    /// When orders of new certificates and when any orders are paused until, if they are at
    /// `now`
    pub fn paused_until(&self, now: UtcTimestamp) -> (Option<UtcTimestamp>, Option<UtcTimestamp>) {
        let until = |at: UtcTimestamp| (at > now).then_some(at);
        (
            until(self.new_orders_paused_until.max(self.orders_paused_until)),
            until(self.orders_paused_until),
        )
    }

    /// Forgets the registrants whose budgets are as new ones, so that only those of recent
    /// registrants are kept
    pub fn prune(&mut self, now: UtcTimestamp) {
        self.domains.prune(&self.limits, now);
        self.canisters.prune(&self.limits, now);
    }

    /// Number of registrable domains and of canisters whose budgets are kept
    pub fn registrants(&self) -> (usize, usize) {
        (self.domains.budgets.len(), self.canisters.budgets.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registrant(domain: &str, canister: Option<u8>) -> Registrant {
        Registrant::new(domain, canister.map(|c| Principal::from_slice(&[c])))
    }

    /// Orders that `budget` lets `registrants` place, each one as soon as it may, from `start`
    /// until `end`, with each one failing if `fail`
    fn orders_placed(
        budget: &mut OrderBudget,
        registrants: &[Registrant],
        start: UtcTimestamp,
        end: UtcTimestamp,
        fail: bool,
    ) -> u32 {
        let mut now = start;
        let mut placed = 0;
        loop {
            let (next, registrant) = registrants
                .iter()
                .map(|registrant| (budget.next_order_at(registrant, now), registrant))
                .min_by_key(|(at, _)| *at)
                .unwrap();
            now = next;
            if now >= end {
                return placed;
            }
            budget.take(OrderNeed::New, Some(registrant), now);
            if fail {
                budget.record_failure(registrant, now);
            } else {
                budget.record_success(registrant, now);
            }
            placed += 1;
        }
    }

    #[test]
    fn test_stored_order_limits() {
        let limits = OrderLimitsArg {
            account: OrderRate {
                burst: 1,
                interval_secs: 2,
            },
            registrable_domain: OrderRate {
                burst: 3,
                interval_secs: 4,
            },
            canister: OrderRate {
                burst: u32::MAX,
                interval_secs: u64::MAX,
            },
        };
        let stored = StoredOrderLimits(Some(limits));
        let bytes = stored.into_bytes();
        assert_eq!(
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            concat!(
                "01",
                "01000000",
                "0200000000000000",
                "03000000",
                "0400000000000000",
                "ffffffff",
                "ffffffffffffffff"
            )
        );
        assert_eq!(StoredOrderLimits::from_bytes(Cow::Owned(bytes)), stored);
        let none = StoredOrderLimits(None).into_bytes();
        assert_eq!(none, vec![0; STORED_ORDER_LIMITS_SIZE as usize]);
        assert_eq!(
            StoredOrderLimits::from_bytes(Cow::Owned(none)),
            StoredOrderLimits(None)
        );
        // A later version
        let mut later = stored.into_bytes();
        later[0] = 2;
        assert_eq!(
            StoredOrderLimits::from_bytes(Cow::Owned(later)),
            StoredOrderLimits(None)
        );

        // Applied with the other limits' defaults, and at least one order per second
        let applied = OrderLimits::from(limits);
        assert_eq!(
            applied.domain,
            Rate {
                burst: 3,
                interval: 4
            }
        );
        assert_eq!(applied.max_shrink, MAX_SHRINK);
        let zero = OrderRate {
            burst: 0,
            interval_secs: 0,
        };
        let applied = OrderLimits::from(OrderLimitsArg {
            account: zero,
            ..limits
        });
        assert_eq!(
            applied.account,
            Rate {
                burst: 1,
                interval: 1
            }
        );
    }

    /// Order limits with a zero burst or interval are refused, in any of their rates
    #[test]
    fn test_order_limits_need_bursts_and_intervals() {
        let rate = |burst, interval_secs| OrderRate {
            burst,
            interval_secs,
        };
        let limits = OrderLimitsArg {
            account: rate(1, 1),
            registrable_domain: rate(u32::MAX, u64::MAX),
            canister: rate(1, 1),
        };
        assert_eq!(check_order_limits(&limits), Ok(()));

        let setters: [fn(&mut OrderLimitsArg) -> &mut OrderRate; 3] = [
            |limits| &mut limits.account,
            |limits| &mut limits.registrable_domain,
            |limits| &mut limits.canister,
        ];
        for (set, name) in setters
            .into_iter()
            .zip(["account", "registrable_domain", "canister"])
        {
            for zero in [rate(0, 1), rate(1, 0), rate(0, 0)] {
                let mut limits = limits;
                *set(&mut limits) = zero;
                let err = check_order_limits(&limits).unwrap_err();
                assert!(err.contains(name), "{err}");
            }
        }
    }

    #[test]
    fn test_bucket_refills_at_its_rate() {
        let rate = Rate {
            burst: 3,
            interval: 10,
        };
        let mut bucket = Bucket::full(rate, 100);
        for _ in 0..3 {
            assert_eq!(bucket.next_token_at(rate, 100), 100);
            bucket.take(rate, 100);
        }
        assert_eq!(bucket.available(rate, 100), 0);
        assert_eq!(bucket.next_token_at(rate, 105), 110);
        assert_eq!(bucket.available(rate, 119), 1);
        assert_eq!(bucket.available(rate, 1000), 3);

        // Partial intervals aren't lost
        bucket.take(rate, 115);
        assert_eq!(bucket.available(rate, 115), 0);
        assert_eq!(bucket.next_token_at(rate, 115), 120);

        bucket.give_back(rate, 116);
        bucket.give_back(rate, 116);
        bucket.give_back(rate, 116);
        bucket.give_back(rate, 116);
        assert_eq!(bucket.available(rate, 116), 3);
    }

    #[test]
    fn test_registrant_budget_bounds_its_orders() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let day = 24 * 3600;

        // Succeeding orders: the burst and then the rate of the registrable domain
        let honest = [registrant("a.honest.com", None)];
        let placed = orders_placed(&mut budget, &honest, 0, day, false);
        assert_eq!(
            u64::from(placed),
            u64::from(limits.domain.burst) + (day - 1) / limits.domain.interval
        );

        // Failing orders shrink the budget: a few orders a day at most
        let failing = [registrant("x.failing.com", None)];
        let placed = orders_placed(&mut budget, &failing, 0, day, true);
        assert!(placed < 10, "{placed}");
        // ...and on the next days, as long as they keep failing
        let placed = orders_placed(&mut budget, &failing, day, 8 * day, true);
        assert!(placed <= 8, "{placed}");
        // The other registrable domain isn't affected
        assert_eq!(budget.next_order_at(&honest[0], 8 * day), 8 * day);

        // The names of other registrable domains share the budget of their canister
        let mut budget = OrderBudget::new(limits);
        let failing: Vec<_> = (0..1000)
            .map(|i| registrant(&format!("x.failing{i}.com"), Some(1)))
            .collect();
        let placed = orders_placed(&mut budget, &failing, 0, day, true);
        assert!(placed < 40, "{placed}");
        let other = registrant("a.other.com", Some(2));
        assert_eq!(budget.next_order_at(&other, day), day);
    }

    #[test]
    fn test_failures_decay_and_successes_make_up_for_them() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let registrant = registrant("a.example.com", Some(1));

        for _ in 0..20 {
            budget.record_failure(&registrant, 0);
        }
        let domain = &budget.domains.budgets[&registrant.domain];
        assert_eq!(domain.failures_at(&limits, 0), limits.max_shrink);
        assert_eq!(
            domain.rate(limits.domain, &limits, 0),
            Rate {
                burst: 1,
                interval: limits.domain.interval << limits.max_shrink
            }
        );

        // A day later, one failure less counts
        let at = limits.failure_decay;
        let domain = &budget.domains.budgets[&registrant.domain];
        assert_eq!(domain.failures_at(&limits, at), limits.max_shrink - 1);

        // A success makes up for one
        budget.record_success(&registrant, at);
        let domain = &budget.domains.budgets[&registrant.domain];
        assert_eq!(domain.failures_at(&limits, at), limits.max_shrink - 2);

        // Once the failures decayed and the bucket refilled, the budget is forgotten
        let later = at + u64::from(limits.max_shrink) * limits.failure_decay;
        budget.prune(at);
        assert_eq!(budget.registrants(), (1, 1));
        budget.prune(later);
        assert_eq!(budget.registrants(), (0, 0));
    }

    /// A success makes up for one failure, and the others keep decaying as they did: one just
    /// before a failure would decay doesn't put that off by a day
    #[test]
    fn test_successes_keep_the_decay_of_other_failures() {
        let limits = OrderLimits::default();
        let decay = limits.failure_decay;
        let registrant = registrant("a.example.com", Some(1));
        let canister = registrant.canister.unwrap();

        for (failures, success_at) in [(2, decay - 60), (3, decay + decay / 2)] {
            let mut budget = OrderBudget::new(limits);
            for _ in 0..failures {
                budget.record_failure(&registrant, 0);
            }
            budget.record_success(&registrant, success_at);

            let next_decay = (success_at / decay + 1) * decay;
            let domain = &budget.domains.budgets[&registrant.domain];
            assert_eq!(domain.failures_at(&limits, next_decay - 1), 1, "{failures}");
            assert_eq!(domain.failures_at(&limits, next_decay), 0, "{failures}");
            let canister = &budget.canisters.budgets[&canister];
            assert_eq!(canister.failures_at(&limits, next_decay), 0, "{failures}");
        }
    }

    #[test]
    fn test_held_back_tasks_take_turns() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let now = 1_000_000;
        let interval = limits.domain.interval;
        let held = registrant("a.example.com", Some(1));
        for _ in 0..limits.domain.burst {
            budget.take(OrderNeed::New, Some(&held), now);
        }
        assert_eq!(budget.next_order_at(&held, now), now + interval);

        // One after the other, at the rate of the budget
        let times: Vec<_> = (0..3)
            .map(|_| budget.hold_back(&held, "x", |_| None, now))
            .collect();
        assert_eq!(
            times,
            [now + interval, now + 2 * interval, now + 3 * interval]
        );
        // ...and after those already held back, later on
        assert_eq!(
            budget.hold_back(&held, "x", |_| None, now + 10),
            now + 4 * interval
        );

        // Others of the same canister aren't held back
        let other = registrant("b.other.com", Some(1));
        assert_eq!(budget.next_order_at(&other, now), now);

        // A budget is kept as long as tasks are held back for it, after it refilled. The
        // canister's, which had orders left, held none back.
        let refilled = now + u64::from(limits.domain.burst) * interval;
        let mut last = 0;
        while last <= refilled {
            last = budget.hold_back(&held, "x", |_| None, now + 10);
        }
        budget.prune(refilled);
        assert_eq!(budget.registrants(), (1, 0));
        budget.prune(last);
        assert_eq!(budget.registrants(), (0, 0));
    }

    /// A budget that has orders left doesn't hold tasks back for another budget of their
    /// registrant: the tasks held back by a registrable domain don't make the others of its
    /// canister wait behind them
    #[test]
    fn test_held_back_tasks_reserve_only_exhausted_budgets() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let now = 1_000_000;
        let interval = limits.domain.interval;

        // 90 tasks held back by a registrable domain that used its burst
        let a = registrant("x.a.com", Some(1));
        for _ in 0..limits.domain.burst {
            budget.take(OrderNeed::New, Some(&a), now);
        }
        for i in 1..=90 {
            assert_eq!(
                budget.hold_back(&a, "x.a.com", |_| None, now),
                now + i * interval
            );
        }

        // Another registrable domain of the canister uses its own burst, and its next task
        // waits for its own budget only, while the canister has orders left
        let b = registrant("x.b.com", Some(1));
        for _ in 0..limits.domain.burst {
            assert_eq!(budget.next_order_at(&b, now), now);
            budget.take(OrderNeed::New, Some(&b), now);
        }
        assert_eq!(
            budget.hold_back(&b, "x.b.com", |_| None, now),
            now + interval
        );

        // A task held back by the canister as well waits for both
        let mut budget = OrderBudget::new(OrderLimits {
            canister: Rate {
                burst: 1,
                interval: 3 * interval,
            },
            ..limits
        });
        for _ in 0..limits.domain.burst {
            budget.take(OrderNeed::New, Some(&a), now);
        }
        assert_eq!(budget.hold_back(&a, "x", |_| None, now), now + 3 * interval);
        assert_eq!(budget.hold_back(&a, "y", |_| None, now), now + 6 * interval);
        // ...and one of another registrable domain waits for the canister only
        assert_eq!(budget.hold_back(&b, "z", |_| None, now), now + 9 * interval);
    }

    /// Only the budget that holds a task back longer reserves a time for it: the tasks that a
    /// registrable domain holds back for long don't make the other registrable domains of
    /// their canister wait behind them, even if the canister has no orders left either
    #[test]
    fn test_held_back_tasks_reserve_only_times_they_can_use() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let now = 1_000_000;
        let (domain, canister) = (limits.domain.interval, limits.canister.interval);

        // A registrable domain uses its burst, and others the rest of their canister's
        let a = registrant("x.a.com", Some(1));
        for _ in 0..limits.domain.burst {
            budget.take(OrderNeed::New, Some(&a), now);
        }
        for i in 0..limits.canister.burst - limits.domain.burst {
            let other = registrant(&format!("x.other{i}.com"), Some(1));
            budget.take(OrderNeed::New, Some(&other), now);
        }

        // 90 tasks are held back for the registrable domain
        for i in 1..=90 {
            let name = format!("x{i}.a.com");
            assert_eq!(budget.hold_back(&a, &name, |_| None, now), now + i * domain);
        }
        // Another registrable domain's task waits for the canister's next order, not behind
        // 90 orders of the canister
        let b = registrant("x.b.com", Some(1));
        assert_eq!(
            budget.hold_back(&b, "x.b.com", |_| None, now),
            now + canister
        );
        budget.take(OrderNeed::New, Some(&b), now + canister);
        // ...and the canister has an order for the first of the 90 when its time comes
        assert_eq!(budget.next_order_at(&a, now + domain), now + domain);
    }

    /// An order given back to a budget lets the first task that it holds back go: now, if the
    /// registrant's other budget has an order left for it, or else when it does
    #[test]
    fn test_orders_given_back_let_held_back_tasks_go() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let now = 1_000_000;
        let interval = limits.domain.interval;
        let a = registrant("x.a.com", Some(1));
        for _ in 0..limits.domain.burst {
            budget.take(OrderNeed::New, Some(&a), now);
        }
        for i in 1..=3 {
            budget.hold_back(&a, &format!("x{i}.a.com"), |_| None, now);
        }

        // One per order given back, first held back first
        let released = budget.give_back(OrderNeed::New, Some(&a), now + 1);
        let held_back = |name: &str, until, registrant: &Registrant, reserved| HeldBack {
            name: name.into(),
            until,
            registrant: registrant.clone(),
            expires_at: None,
            reserved,
        };
        assert_eq!(
            released,
            [(held_back("x1.a.com", now + interval, &a, interval), now + 1)]
        );
        // Those whose time came aren't
        let released = budget.give_back(OrderNeed::New, Some(&a), now + 2 * interval);
        assert_eq!(released[0].0.name, "x3.a.com");
        assert!(
            budget
                .give_back(OrderNeed::New, Some(&a), now + 2 * interval)
                .is_empty()
        );
        // Nor anything for orders that take nothing from the budgets
        budget.hold_back(&a, "x4.a.com", |_| None, now + 2 * interval);
        assert!(
            budget
                .give_back(OrderNeed::Renewal, Some(&a), now + 2 * interval)
                .is_empty()
        );

        // A task held back longer by the canister is let go by its orders, when its
        // registrable domain lets it go
        let mut budget = OrderBudget::new(OrderLimits {
            canister: Rate {
                burst: 1,
                interval: 3 * interval,
            },
            ..limits
        });
        for _ in 0..limits.domain.burst {
            budget.take(OrderNeed::New, Some(&a), now);
        }
        budget.hold_back(&a, "x", |_| None, now);
        let other = registrant("y.b.com", Some(1));
        let released = budget.give_back(OrderNeed::New, Some(&other), now + 1);
        assert_eq!(
            released,
            [(
                held_back("x", now + 3 * interval, &a, 3 * interval),
                now + interval
            )]
        );
    }

    /// A task let go for an order given back waits for the registrant's other budget only if
    /// that has no order left (e.g. one wasn't given back to it as well). That budget holds it
    /// back then, and lets it go for an order given back to it.
    #[test]
    fn test_tasks_let_go_wait_only_for_their_other_budget() {
        let limits = OrderLimits {
            domain: Rate {
                burst: 1,
                interval: 1200,
            },
            canister: Rate {
                burst: 1,
                interval: 90,
            },
            ..OrderLimits::default()
        };
        let now = 1_000_000;
        let a = registrant("x.a.com", Some(1));
        let held_back = |name: &str, until, registrant: &Registrant, reserved| HeldBack {
            name: name.into(),
            until,
            registrant: registrant.clone(),
            expires_at: None,
            reserved,
        };

        // An order given back to both budgets of the registrant, which hold the task back
        let mut budget = OrderBudget::new(limits);
        budget.take(OrderNeed::New, Some(&a), now);
        assert_eq!(budget.hold_back(&a, "y.a.com", |_| None, now), now + 1200);
        let released = budget.give_back(OrderNeed::New, Some(&a), now + 1);
        assert_eq!(
            released,
            [(held_back("y.a.com", now + 1200, &a, 1200), now + 1)]
        );

        // An order given back to the registrable domain only (by a task of another canister):
        // the task waits for its canister's next order, and the canister holds it back
        let mut budget = OrderBudget::new(limits);
        let of_other_canister = registrant("z.a.com", Some(2));
        let of_other_domain = registrant("w.b.com", Some(1));
        budget.take(OrderNeed::New, Some(&of_other_canister), now);
        budget.take(OrderNeed::New, Some(&of_other_domain), now);
        assert_eq!(budget.hold_back(&a, "y.a.com", |_| None, now), now + 1200);
        let released = budget.give_back(OrderNeed::New, Some(&of_other_canister), now + 1);
        assert_eq!(
            released,
            [(held_back("y.a.com", now + 1200, &a, 1200), now + 90)]
        );
        // ...and an order given back to the canister lets it go now
        let released = budget.give_back(OrderNeed::New, Some(&of_other_domain), now + 2);
        assert_eq!(
            released,
            [(held_back("y.a.com", now + 90, &a, 90), now + 2)]
        );
    }

    /// The tasks let go for orders given back give their times back: once they all went, the
    /// next task held back waits for the budget's next order, not behind them
    #[test]
    fn test_tasks_let_go_give_their_times_back() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let now = 1_000_000;
        let interval = limits.domain.interval;
        let a = registrant("x.a.com", Some(1));
        for _ in 0..limits.domain.burst {
            budget.take(OrderNeed::New, Some(&a), now);
        }
        for i in 1..=90 {
            budget.hold_back(&a, &format!("x{i}.a.com"), |_| None, now);
        }

        // Each order given back lets the next one go, which takes it (and creates none either)
        for i in 1..=90 {
            let released = budget.give_back(OrderNeed::New, Some(&a), now + 1);
            assert_eq!(released.len(), 1);
            assert_eq!(released[0].0.name, format!("x{i}.a.com"));
            assert_eq!(released[0].1, now + 1);
            budget.take(OrderNeed::New, Some(&a), now + 1);
        }
        assert_eq!(
            budget.hold_back(&a, "y.a.com", |_| None, now + 1),
            now + interval
        );
    }

    /// Tasks whose registrations expire before the times that their budget would hold them back
    /// until reserve none: a day later, the registrant's next task waits only for the tasks
    /// that live to use their times, not behind ones that are gone
    #[test]
    fn test_tasks_that_expire_first_reserve_nothing() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let now = 1_000_000;
        let day = 24 * 60 * 60;
        let a = registrant("x.a.com", Some(1));

        // A registrable domain whose orders keep failing: one order every 21 hours
        for _ in 0..limits.max_shrink {
            budget.record_failure(&a, now);
        }
        budget.take(OrderNeed::New, Some(&a), now);
        let interval = limits.domain.interval << limits.max_shrink;
        assert_eq!(budget.next_order_at(&a, now), now + interval);

        // 90 registrations that expire in a day are held back: only the first one lives to its
        // time, and the others don't reserve the times after it
        let expires = |_| Some(now + day);
        assert_eq!(
            budget.hold_back(&a, "x0.a.com", expires, now),
            now + interval
        );
        for i in 1..90 {
            let name = format!("x{i}.a.com");
            assert_eq!(
                budget.hold_back(&a, &name, expires, now),
                now + 2 * interval
            );
        }

        // The first one is dispatched at its time, and the others expire
        budget.take(OrderNeed::New, Some(&a), now + interval);
        let later = now + day;
        assert!(budget.next_order_at(&a, later) > later);
        assert_eq!(
            budget.hold_back(&a, "y.a.com", |_| None, later),
            budget.next_order_at(&a, later)
        );

        // Those that reserve nothing are still let go for orders given back
        let mut budget = OrderBudget::new(limits);
        for _ in 0..limits.domain.burst {
            budget.take(OrderNeed::New, Some(&a), now);
        }
        let interval = limits.domain.interval;
        budget.hold_back(&a, "x0.a.com", |_| None, now);
        budget.hold_back(&a, "x1.a.com", |_| Some(now + interval), now);
        let released = budget.give_back(OrderNeed::New, Some(&a), now + 1);
        assert_eq!(released[0].0.reserved, interval);
        budget.take(OrderNeed::New, Some(&a), now + 1);
        let released = budget.give_back(OrderNeed::New, Some(&a), now + 1);
        assert_eq!(released[0].0.name, "x1.a.com");
        assert_eq!(released[0].0.reserved, 0);
    }

    /// Tasks whose registrations expired while held back are gone: an order given back lets the
    /// next live task go instead, and they make room for tasks held back later
    #[test]
    fn test_tasks_that_expired_are_not_let_go() {
        let limits = OrderLimits::default();
        let now = 1_000_000;
        let interval = limits.domain.interval;
        let a = registrant("x.a.com", None);
        let exhausted = || {
            let mut budget = OrderBudget::new(limits);
            for _ in 0..limits.domain.burst {
                budget.take(OrderNeed::New, Some(&a), now);
            }
            budget
        };

        let mut budget = exhausted();
        let expires = |_| Some(now + 100);
        assert_eq!(
            budget.hold_back(&a, "x0.a.com", expires, now),
            now + interval
        );
        assert_eq!(
            budget.hold_back(&a, "x1.a.com", |_| None, now),
            now + interval
        );
        let released = budget.give_back(OrderNeed::New, Some(&a), now + 100);
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].0.name, "x1.a.com");
        assert_eq!(released[0].1, now + 100);

        // As many as it keeps
        let mut budget = exhausted();
        for i in 0..MAX_KEPT_HELD_BACK {
            budget.hold_back(&a, &format!("x{i}.a.com"), expires, now);
        }
        budget.hold_back(&a, "y.a.com", |_| None, now + 100);
        let released = budget.give_back(OrderNeed::New, Some(&a), now + 101);
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].0.name, "y.a.com");
    }

    /// A task let go gives back the time that it reserved, at the rate of its budget then: after
    /// the rate grew (as a successful order made up for a failed one), the next task held back
    /// doesn't wait behind a time that no task holds
    #[test]
    fn test_tasks_let_go_give_back_the_times_they_reserved() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let now = 1_000_000;
        let a = registrant("x.a.com", Some(1));

        // A failed order halves the burst and the rate of the registrable domain
        budget.record_failure(&a, now);
        for _ in 0..limits.domain.burst / 2 {
            budget.take(OrderNeed::New, Some(&a), now);
        }
        let slow = 2 * limits.domain.interval;
        assert_eq!(budget.hold_back(&a, "x1.a.com", |_| None, now), now + slow);
        assert_eq!(
            budget.hold_back(&a, "x2.a.com", |_| None, now),
            now + 2 * slow
        );

        // A successful one makes up for it, and both tasks are let go for orders given back
        budget.record_success(&a, now + 1);
        for name in ["x1.a.com", "x2.a.com"] {
            let released = budget.give_back(OrderNeed::New, Some(&a), now + 2);
            assert_eq!(released.len(), 1);
            assert_eq!(released[0].0.name, name);
            assert_eq!(released[0].0.reserved, slow);
            budget.take(OrderNeed::New, Some(&a), now + 2);
        }
        assert_eq!(
            budget.next_order_at(&a, now + 3),
            now + limits.domain.interval
        );
        assert_eq!(
            budget.hold_back(&a, "y.a.com", |_| None, now + 3),
            now + limits.domain.interval
        );
    }

    /// A task let go before others held back after it doesn't give its time back: the next task
    /// held back comes after theirs, rather than at the time of the last one, which would then
    /// have the budget's order for only one of the two. The last time is given back, to the
    /// time before it that a task held back still has.
    #[test]
    fn test_tasks_let_go_keep_the_times_of_those_after_them() {
        let limits = OrderLimits {
            domain: Rate {
                burst: 1,
                interval: 1200,
            },
            canister: Rate {
                burst: 1,
                interval: 5000,
            },
            ..OrderLimits::default()
        };
        let now = 1_000_000;
        let a = registrant("x.a.com", None);

        let mut budget = OrderBudget::new(limits);
        budget.take(OrderNeed::New, Some(&a), now);
        assert_eq!(budget.hold_back(&a, "x1.a.com", |_| None, now), now + 1200);
        assert_eq!(budget.hold_back(&a, "x2.a.com", |_| None, now), now + 2400);
        // The first one is let go for an order given back, and takes it
        let released = budget.give_back(OrderNeed::New, Some(&a), now + 1);
        assert_eq!(released[0].0.name, "x1.a.com");
        budget.take(OrderNeed::New, Some(&a), now + 1);
        // The next one held back comes after the second one, and each has an order at its time
        assert_eq!(
            budget.hold_back(&a, "x3.a.com", |_| None, now + 2),
            now + 3600
        );
        for at in [now + 2400, now + 3600] {
            assert_eq!(budget.next_order_at(&a, at), at);
            budget.take(OrderNeed::New, Some(&a), at);
        }

        // The last one is let go (the canister of the others has no order left), and the next
        // one held back gets its time
        let mut budget = OrderBudget::new(limits);
        let [of_1, of_2, of_3] = [1, 2, 3].map(|c| registrant("x.a.com", Some(c)));
        budget.take(OrderNeed::New, Some(&of_3), now);
        assert_eq!(
            budget.hold_back(&of_1, "x1.a.com", |_| None, now),
            now + 1200
        );
        assert_eq!(
            budget.hold_back(&of_1, "x2.a.com", |_| None, now),
            now + 2400
        );
        assert_eq!(
            budget.hold_back(&of_2, "x3.a.com", |_| None, now),
            now + 3600
        );
        budget.take(
            OrderNeed::New,
            Some(&registrant("y.b.com", Some(1))),
            now + 1,
        );
        let released = budget.give_back(OrderNeed::New, Some(&of_3), now + 2);
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].0.name, "x3.a.com");
        budget.take(OrderNeed::New, Some(&of_2), now + 2);
        assert_eq!(
            budget.hold_back(&a, "x4.a.com", |_| None, now + 3),
            now + 3600
        );
    }

    #[test]
    fn test_account_paces_new_orders_only() {
        let limits = OrderLimits::default();
        let mut budget = OrderBudget::new(limits);
        let now = 1_000_000;
        let new = OrderNeed::New as usize;

        for _ in 0..limits.account.burst {
            assert!(budget.allowed(now)[new]);
            budget.take(OrderNeed::New, None, now);
        }
        assert_eq!(budget.allowed(now), [true, true, false]);
        assert!(!budget.allowed(now + limits.account.interval - 1)[new]);
        assert!(budget.allowed(now + limits.account.interval)[new]);

        // Renewals take nothing
        for _ in 0..1000 {
            budget.take(OrderNeed::Renewal, None, now);
        }
        assert!(budget.allowed(now + limits.account.interval)[new]);

        // Never more than Let's Encrypt allows (300 at once, and one more every 36s), even if
        // it's used as fast as it allows, leaving most of them for other orders
        let mut budget = OrderBudget::new(limits);
        let ca = Rate {
            burst: 300,
            interval: 36,
        };
        let mut left_at_ca = Bucket::full(ca, now);
        let mut orders = 0;
        let mut at = now;
        while orders < 2000 {
            if budget.allowed(at)[new] {
                budget.take(OrderNeed::New, None, at);
                assert!(left_at_ca.available(ca, at) > 0, "{orders} orders at {at}");
                left_at_ca.take(ca, at);
                orders += 1;
            }
            at += 1;
        }
        assert!(left_at_ca.available(ca, at) >= 200);
    }

    #[test]
    fn test_account_rate_limit_pauses_orders() {
        let mut budget = OrderBudget::default();
        let now = 1_000_000;

        // New orders, until the time the CA said
        assert_eq!(
            budget.pause(OrderNeed::New, Some(now + 600), now),
            now + 600
        );
        assert_eq!(budget.allowed(now), [true, true, false]);
        assert_eq!(budget.allowed(now + 599), [true, true, false]);
        assert_eq!(budget.allowed(now + 600), [true, true, true]);
        assert_eq!(budget.paused_until(now), (Some(now + 600), None));
        // ...with one order available then, and the next ones at the account's rate
        budget.take(OrderNeed::New, None, now + 600);
        assert_eq!(budget.allowed(now + 600), [true, true, false]);
        // A token given back for an order not created stays taken during a pause
        budget.pause(OrderNeed::New, Some(now + 1200), now + 600);
        budget.give_back(OrderNeed::New, None, now + 600);
        assert_eq!(budget.allowed(now + 1199), [true, true, false]);

        // ...also during one of all orders, which a renewal got: one order of a new certificate
        // is available after it, and the next one an interval later
        let mut budget = OrderBudget::default();
        let until = budget.pause(OrderNeed::Renewal, Some(now + 600), now);
        for _ in 0..10 {
            budget.give_back(OrderNeed::New, None, now + 1);
        }
        assert_eq!(budget.allowed(until - 1), [true, false, false]);
        assert_eq!(budget.allowed(until), [true, true, true]);
        budget.take(OrderNeed::New, None, until);
        assert_eq!(budget.allowed(until), [true, true, false]);
        assert!(budget.allowed(until + OrderLimits::default().account.interval)[2]);

        // All orders, if a renewal was rate-limited, for at most `MAX_ACCOUNT_PAUSE`
        let mut budget = OrderBudget::default();
        let until = budget.pause(OrderNeed::Renewal, Some(u64::MAX), now);
        assert_eq!(until, now + MAX_ACCOUNT_PAUSE);
        assert_eq!(budget.allowed(until - 1), [true, false, false]);
        assert_eq!(budget.allowed(until), [true, true, true]);
        assert_eq!(budget.paused_until(now), (Some(until), Some(until)));

        // Without a retry time (or one in the past), for `DEFAULT_ACCOUNT_PAUSE`
        let mut budget = OrderBudget::default();
        let until = budget.pause(OrderNeed::New, Some(now - 1), now);
        assert_eq!(until, now + DEFAULT_ACCOUNT_PAUSE);
        let until = budget.pause(OrderNeed::New, None, now);
        assert_eq!(until, now + DEFAULT_ACCOUNT_PAUSE);
        // A shorter one doesn't end a longer one
        budget.pause(OrderNeed::New, Some(now + 1), now);
        assert!(!budget.allowed(now + DEFAULT_ACCOUNT_PAUSE - 1)[OrderNeed::New as usize]);
    }

    /// When a pause ends, the account has an order of a new certificate whatever its interval,
    /// also one longer than the time since the epoch, and the next one an interval later
    #[test]
    fn test_account_has_an_order_after_a_pause_whatever_its_interval() {
        let now = 1_000_000;
        let new = OrderNeed::New as usize;
        for interval in [48, 86_400, 10 * now, u64::MAX] {
            let limits = OrderLimits {
                account: Rate { burst: 3, interval },
                ..OrderLimits::default()
            };
            for need in [OrderNeed::New, OrderNeed::Renewal] {
                let mut budget = OrderBudget::new(limits);
                let until = budget.pause(need, Some(now + 600), now);
                assert_eq!(until, now + 600);
                assert!(!budget.allowed(until - 1)[new], "{interval} {need:?}");
                assert!(budget.allowed(until)[new], "{interval} {need:?}");

                budget.take(OrderNeed::New, None, until);
                let next = until.saturating_add(interval);
                assert!(!budget.allowed(next - 1)[new], "{interval} {need:?}");
                if interval < u64::MAX {
                    assert!(budget.allowed(next)[new], "{interval} {need:?}");
                }
            }
        }
    }
}

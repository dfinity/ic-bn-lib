//! Index of the tasks of the registry, kept on the heap, from which `fetch_next_task` picks the
//! next task to dispatch without reading the whole registry (see `TaskIndex`)

use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque, hash_set},
    hash::{DefaultHasher, Hash, Hasher},
    rc::Rc,
};

use ic_custom_domains_canister_api::MAX_DOMAIN_LEN;

use crate::state::{DispatchPeriod, TaskGroup, UtcTimestamp, instructions_used};

/// A domain name, shared by the structures of the index
pub type Name = Rc<str>;

/// Most entries that `TaskIndex::may_have_task` goes through (counting each time it meets one),
/// so that it stays well within the instruction limit of a query
const MAX_CHECKED_CHANGES: usize = 10_000;

/// Most bytes of names that `TaskIndex::may_have_task` goes through (counting each time it
/// meets one), as what it does with a name takes instructions in proportion to its length:
/// names registered before `MAX_DOMAIN_LEN` was enforced may be much longer. Names of at most
/// `MAX_DOMAIN_LEN` bytes never reach it before `MAX_CHECKED_CHANGES` is reached.
const MAX_CHECKED_NAME_BYTES: usize = MAX_CHECKED_CHANGES * MAX_DOMAIN_LEN;

/// When an entry wakes up (see `TaskIndex::wakeups`): the time, a hash of the name, and the name.
/// Entries waking up at the same time are ordered by the hash, which is cheaper to compare than
/// names (which may be long and share long prefixes).
type Wakeup = (UtcTimestamp, u64, Name);

fn wakeup(at: UtcTimestamp, name: Name) -> Wakeup {
    (at, name_hash(&name), name)
}

/// The hash of a name, which orders the sets of names of the index (see `Wakeup`)
fn name_hash(name: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    name.hash(&mut hasher);
    hasher.finish()
}

/// What dispatching a task takes from the orders that the CA allows (see `OrderBudget`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OrderNeed {
    /// It creates no order (`Update`, `Delete`)
    None = 0,
    /// It orders the renewal of a certificate: for the same names, which Let's Encrypt exempts
    /// from the new orders per account (see `state::order_need`)
    Renewal = 1,
    /// It orders a new certificate
    New = 2,
}

impl OrderNeed {
    pub const COUNT: usize = 3;
    pub const ALL: [Self; Self::COUNT] = [Self::None, Self::Renewal, Self::New];
}

/// Number of classes of waiting tasks (see `class`)
pub const CLASSES: usize = 2 * OrderNeed::COUNT;

/// The class of a waiting task, renewal-critical or not, with the order need `need`: the
/// dispatcher takes the classes it may dispatch from (see `OrderBudget::allowed`) without
/// reading the others
pub const fn class(critical: bool, need: OrderNeed) -> usize {
    critical as usize * OrderNeed::COUNT + need as usize
}

/// The classes of the tasks, renewal-critical or not, whose order needs are allowed
pub fn classes(critical: bool, allowed: &[bool; OrderNeed::COUNT]) -> impl Iterator<Item = usize> {
    OrderNeed::ALL
        .into_iter()
        .filter(|need| allowed[*need as usize])
        .map(move |need| class(critical, need))
}

/// How the dispatcher treats a registry entry over time (see `state::schedule_of`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Schedule {
    /// It has no task, and gets none by itself
    Idle,
    /// It has no task, until a renewal is created for it at the given time
    Renewal(UtcTimestamp),
    /// It has a task
    Task(TaskSchedule),
}

/// How the dispatcher treats a task over time. Each field (except `group`) changes it at most once,
/// at the given time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSchedule {
    /// Its group (see `state::task_group`)
    pub group: TaskGroup,
    /// What dispatching it takes from the orders that the CA allows
    pub order: OrderNeed,
    /// When it was queued, which orders it within its group (see `requeue_expired_lease`). One
    /// without it is never dispatched.
    pub queued_at: Option<UtcTimestamp>,
    /// When it may be dispatched (a lease expires, or a back-off ends), if ever
    pub ready_at: Option<UtcTimestamp>,
    /// When it becomes renewal-critical (see `state::renewal_critical`), if ever
    pub critical_at: Option<UtcTimestamp>,
    /// When a renewal replaces it, if ever
    pub renewal_at: Option<UtcTimestamp>,
    /// When its registration expires (see `state::registration_expired`), if ever. From then on,
    /// it's no longer dispatched, unless it is `starvable` and was starved.
    pub expires_at: Option<UtcTimestamp>,
    /// Whether it may be starved (see `state::registration_starved`)
    pub starvable: bool,
}

/// What the dispatcher does with a task at some time
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// It's replaced by a renewal, to be created
    Renewal,
    /// It waits for a dispatch, renewal-critical or not
    Waiting { critical: bool },
    /// It waits for a dispatch as it was starved
    Starved,
    /// It isn't dispatched now, but may be later
    Later,
    /// It is never dispatched again
    Abandoned,
}

impl TaskSchedule {
    /// What the dispatcher does with the task at `now`, during the period of dispatches
    /// `dispatching`, if any
    pub fn state_at(&self, now: UtcTimestamp, dispatching: Option<&DispatchPeriod>) -> TaskState {
        if self.renewal_at.is_some_and(|at| at <= now) {
            return TaskState::Renewal;
        }

        if let Some(expires_at) = self.expires_at
            && expires_at <= now
        {
            return if self.starvable
                && self.queued_at.is_some()
                && dispatching.is_some_and(|period| period.starved(expires_at, now))
            {
                TaskState::Starved
            } else {
                TaskState::Abandoned
            };
        }

        if self.queued_at.is_some() && self.ready_at.is_some_and(|at| at <= now) {
            TaskState::Waiting {
                critical: self.critical_at.is_some_and(|at| at <= now),
            }
        } else {
            TaskState::Later
        }
    }

    /// The times when what the dispatcher does with the task may change
    pub fn changes(&self) -> impl Iterator<Item = UtcTimestamp> {
        [
            self.ready_at,
            self.critical_at,
            self.renewal_at,
            self.expires_at,
        ]
        .into_iter()
        .flatten()
    }
}

/// The waiting tasks of a group, by class (see `class`), by (`queued_at`, name)
#[derive(Debug, Default)]
pub struct GroupTasks {
    pub by_class: [BTreeSet<(UtcTimestamp, Name)>; CLASSES],
}

impl GroupTasks {
    pub fn is_empty(&self) -> bool {
        self.by_class.iter().all(BTreeSet::is_empty)
    }
}

/// The tasks of the registry, and the times when they change, kept on the heap: the registry
/// (see `Registry`) indexes each entry it stores or removes. Which tasks wait for a dispatch
/// depends on the time, so `refresh` brings them up to date when a task is dispatched. It
/// evaluates only the entries changed since, and those whose schedule changed in the meantime,
/// rather than the whole registry. Names are only compared to order entries that change at the
/// same time.
#[derive(Debug, Default)]
pub struct TaskIndex {
    /// The schedule of each entry with a task
    tasks: HashMap<Name, TaskSchedule>,
    /// Entries with a task that changed since `refresh` last evaluated them, in the order they
    /// first did, each once however often it changed (an entry may no longer have a task)
    changed: VecDeque<Name>,
    /// The entries in `changed`
    changed_names: HashSet<Name>,
    /// When the schedule of an entry changes next, by time: for an entry with a task, after
    /// the time that `refresh` last evaluated it at. For an entry without one, when a renewal is
    /// created for it. Also when `defer` makes an entry wake up.
    wakeups: BTreeSet<Wakeup>,
    /// The times in `wakeups` that `defer` added, by name, which the schedule of the entry
    /// doesn't tell, for `remove` to cancel them along with the others
    extra_wakeups: HashMap<Name, BTreeSet<UtcTimestamp>>,
    /// Entries that `refresh` found due for a renewal, by the hash of the name and name, each
    /// once however often it found them: they wait for the caller to create their renewals (see
    /// `pop_renewal`), and are forgotten if they change before
    renewals: BTreeSet<(u64, Name)>,
    /// The waiting tasks of each group (only of groups with some)
    waiting: HashMap<TaskGroup, GroupTasks>,
    /// Number of waiting tasks of each class (see `class`)
    waiting_count: [usize; CLASSES],
    /// Waiting tasks kept only as they were starved, by the hash of the name and name: once the
    /// period of dispatches ends, `refresh` takes them one at a time and evaluates them again
    /// (which abandons them)
    starved: BTreeSet<(u64, Name)>,
    /// Groups whose waiting tasks changed since `pop_touched_group` took them
    touched: HashSet<TaskGroup>,
    /// The groups that `pop_touched_group` took from `touched` and didn't return yet, kept as
    /// they are for the next calls
    taken: Option<hash_set::IntoIter<TaskGroup>>,
    /// Number of times `defer` was called, which only a discrepancy between the index and the
    /// registry does
    #[cfg(test)]
    pub deferred: usize,
}

impl TaskIndex {
    /// Indexes `name`, stored with the given schedule
    pub fn add(&mut self, name: &str, schedule: Schedule) {
        match schedule {
            Schedule::Idle => {}
            Schedule::Renewal(at) => {
                self.wakeups.insert(wakeup(at, name.into()));
            }
            Schedule::Task(task) => {
                let name: Name = name.into();
                // One that changed again before it was evaluated is evaluated once, as it is
                // then
                if self.changed_names.insert(name.clone()) {
                    self.changed.push_back(name.clone());
                }
                self.tasks.insert(name, task);
            }
        }
    }

    /// Removes `name`, stored with the given schedule, from the index, with every wakeup of it
    pub fn remove(&mut self, name: &str, schedule: Schedule) {
        if let Some((name, task)) = self.tasks.remove_entry(name) {
            let hash = name_hash(&name);
            self.starved.remove(&(hash, name.clone()));
            self.set_waiting(&name, &task, None);
            for at in task.changes() {
                self.wakeups.remove(&(at, hash, name.clone()));
            }
        } else if let Schedule::Renewal(at) = schedule {
            self.wakeups.remove(&wakeup(at, name.into()));
        }

        // Those that `defer` added
        if !self.extra_wakeups.is_empty()
            && let Some((name, times)) = self.extra_wakeups.remove_entry(name)
        {
            let hash = name_hash(&name);
            for at in times {
                self.wakeups.remove(&(at, hash, name.clone()));
            }
        }

        // A renewal due that the caller didn't create yet
        if !self.renewals.is_empty() {
            let name: Name = name.into();
            self.renewals.remove(&(name_hash(&name), name));
        }
    }

    /// Brings the waiting tasks up to date at `now`, during the period of dispatches
    /// `dispatching`, if any: evaluates the starved tasks again if it ended (see
    /// `abandons_starved`), the entries that changed, in the order they did, and then those
    /// whose schedule changed by `now`, oldest changes first, until the instruction
    /// counter reaches `instruction_limit` (the next call continues). The entries for which a
    /// renewal is due are kept for the caller to create (see `pop_renewal`).
    pub fn refresh(
        &mut self,
        now: UtcTimestamp,
        dispatching: Option<&DispatchPeriod>,
        instruction_limit: u64,
    ) {
        // Starved tasks are kept only while the period of dispatches lasts. The next call
        // continues if this one runs out of instructions (see `abandons_starved`).
        while self.abandons_starved(now, dispatching) && instructions_used() < instruction_limit {
            let Some((_, name)) = self.starved.pop_first() else {
                break;
            };
            self.evaluate(name, now, dispatching);
        }

        while instructions_used() < instruction_limit {
            let Some(name) = self.changed.pop_front() else {
                break;
            };
            self.changed_names.remove(&name);
            self.evaluate(name, now, dispatching);
        }

        while instructions_used() < instruction_limit {
            let Some((at, _, _)) = self.wakeups.first() else {
                break;
            };
            if *at > now {
                break;
            }

            let (at, _, name) = self.wakeups.pop_first().unwrap();
            if !self.extra_wakeups.is_empty()
                && let Some(times) = self.extra_wakeups.get_mut(&name)
            {
                times.remove(&at);
                if times.is_empty() {
                    self.extra_wakeups.remove(&name);
                }
            }
            if self.tasks.contains_key(&name) {
                self.evaluate(name, now, dispatching);
            } else {
                self.renewals.insert((name_hash(&name), name));
            }
        }
    }

    /// Updates whether the task of `name` waits at `now`, and when it may change next
    fn evaluate(&mut self, name: Name, now: UtcTimestamp, dispatching: Option<&DispatchPeriod>) {
        let Some(task) = self.tasks.get(&name).cloned() else {
            return;
        };

        let state = task.state_at(now, dispatching);
        match state {
            TaskState::Renewal => {
                // Not waiting until the renewal is created, which changes the entry
                self.set_waiting(&name, &task, None);
                self.renewals.insert((name_hash(&name), name));
                return;
            }
            TaskState::Waiting { critical } => self.set_waiting(&name, &task, Some(critical)),
            TaskState::Starved => {
                self.set_waiting(&name, &task, Some(false));
                self.starved.insert((name_hash(&name), name));
                return;
            }
            TaskState::Later | TaskState::Abandoned => self.set_waiting(&name, &task, None),
        }

        if state != TaskState::Abandoned
            && let Some(next) = task.changes().filter(|at| *at > now).min()
        {
            self.wakeups.insert(wakeup(next, name));
        }
    }

    /// Makes the task of `name` wait as renewal-critical or not, or not wait (`None`)
    fn set_waiting(&mut self, name: &Name, task: &TaskSchedule, critical: Option<bool>) {
        let Some(queued_at) = task.queued_at else {
            return;
        };
        let key = (queued_at, name.clone());

        let tasks = self.waiting.entry(task.group.clone()).or_default();
        let was = [false, true]
            .into_iter()
            .map(|critical| class(critical, task.order))
            .find(|class| tasks.by_class[*class].remove(&key));
        let is = critical.map(|critical| class(critical, task.order));
        if let Some(class) = is {
            tasks.by_class[class].insert(key);
        }
        if tasks.is_empty() {
            self.waiting.remove(&task.group);
        }

        if let Some(class) = was {
            self.waiting_count[class] -= 1;
        }
        if let Some(class) = is {
            self.waiting_count[class] += 1;
        }
        if was != is {
            self.touched.insert(task.group.clone());
        }
    }

    /// Takes the task of `name` (if it has one) off the waiting tasks, and `name` off the
    /// renewals due, until `at`, when it's evaluated again (or a renewal is created for it, if
    /// it has no task)
    pub fn defer(&mut self, name: &str, at: UtcTimestamp) {
        #[cfg(test)]
        {
            self.deferred += 1;
        }

        let name: Name = name.into();
        let hash = name_hash(&name);
        self.renewals.remove(&(hash, name.clone()));
        if let Some(task) = self.tasks.get(&name).cloned() {
            self.starved.remove(&(hash, name.clone()));
            self.set_waiting(&name, &task, None);
        }
        self.wake_up(name, at);
    }

    /// Takes one of the entries that `refresh` found due for a renewal, if any: the caller
    /// creates their renewals one at a time (which changes them), as long as it has
    /// instructions left, and leaves the others for later
    pub fn pop_renewal(&mut self) -> Option<Name> {
        self.renewals.pop_first().map(|(_, name)| name)
    }

    /// Makes `name` wake up at `at`, besides when its schedule tells (see `extra_wakeups`)
    fn wake_up(&mut self, name: Name, at: UtcTimestamp) {
        self.extra_wakeups
            .entry(name.clone())
            .or_default()
            .insert(at);
        self.wakeups.insert(wakeup(at, name));
    }

    /// Whether `refresh` evaluated every change by `now`, `pop_touched_group` returned every
    /// group they touched, and `pop_renewal` every renewal found due
    pub fn is_settled(&self, now: UtcTimestamp) -> bool {
        self.changed.is_empty()
            && self.renewals.is_empty()
            && self.touched.is_empty()
            && self.taken.as_ref().is_none_or(|taken| taken.len() == 0)
            && self.wakeups.first().is_none_or(|(at, _, _)| *at > now)
    }

    /// Whether tasks starved during the period of dispatches `dispatching` (if any) still wait,
    /// though it no longer lasts at `now`: `refresh` evaluates them again first, and no task
    /// may be dispatched until it did. A dispatch would start a new period, during which they
    /// would be kept as starved, though they're abandoned (see `DispatchPeriod::starved`).
    pub fn abandons_starved(
        &self,
        now: UtcTimestamp,
        dispatching: Option<&DispatchPeriod>,
    ) -> bool {
        !self.starved.is_empty() && !dispatching.is_some_and(|period| period.ongoing(now))
    }

    /// The waiting tasks of `group`, if any
    pub fn waiting(&self, group: &TaskGroup) -> Option<&GroupTasks> {
        self.waiting.get(group)
    }

    /// Takes one of the groups whose waiting tasks changed since it was last taken, if any: the
    /// caller takes them one at a time, as long as it has instructions left, and leaves the
    /// others for later
    pub fn pop_touched_group(&mut self) -> Option<TaskGroup> {
        loop {
            if let Some(group) = self.taken.as_mut().and_then(Iterator::next) {
                return Some(group);
            }
            if self.touched.is_empty() {
                self.taken = None;
                return None;
            }
            self.taken = Some(std::mem::take(&mut self.touched).into_iter());
        }
    }

    /// Whether a task with one of the `allowed` order needs (see `OrderBudget::allowed`) waits
    /// for a dispatch at `now`, during the period of dispatches `dispatching`, if any: whether
    /// `fetch_next_task` would dispatch one, without changing the index. It evaluates the
    /// entries that `refresh` would, but goes through at most `MAX_CHECKED_CHANGES` of them,
    /// with at most `MAX_CHECKED_NAME_BYTES` bytes of names: if there are more, it returns true.
    pub fn may_have_task(
        &self,
        now: UtcTimestamp,
        dispatching: Option<&DispatchPeriod>,
        allowed: &[bool; OrderNeed::COUNT],
    ) -> bool {
        // A renewal is due, which `fetch_next_task` creates
        if !self.renewals.is_empty() {
            return true;
        }

        // The entries that may no longer be as `refresh` last evaluated them. Starved tasks
        // stay as they are while the period of dispatches lasts, so they're not gone through.
        let due = self
            .wakeups
            .iter()
            .take_while(|(at, _, _)| *at <= now)
            .map(|(_, _, name)| name);
        let starved = self
            .abandons_starved(now, dispatching)
            .then(|| self.starved.iter().map(|(_, name)| name))
            .into_iter()
            .flatten();

        let changed = self.changed.iter().map(|name| (name, false));
        let due = due.map(|name| (name, true));
        let starved = starved.map(|name| (name, false));

        // A name may appear more than once (each counts towards the limits): one that wakes up
        // first, as one without a task is then due for a renewal
        let mut checked = HashSet::new();
        let mut name_bytes = 0;
        for (i, (name, wakeup)) in due.chain(changed).chain(starved).enumerate() {
            name_bytes += name.len();
            if i >= MAX_CHECKED_CHANGES || name_bytes > MAX_CHECKED_NAME_BYTES {
                return true;
            }
            if !checked.insert(name) {
                continue;
            }

            match self.tasks.get(name) {
                Some(task) => match task.state_at(now, dispatching) {
                    // Creating the renewal changes the entry
                    TaskState::Renewal => return true,
                    TaskState::Waiting { .. } | TaskState::Starved
                        if allowed[task.order as usize] =>
                    {
                        return true;
                    }
                    TaskState::Waiting { .. }
                    | TaskState::Starved
                    | TaskState::Later
                    | TaskState::Abandoned => {}
                },
                // Without a task, an entry is due for a renewal when it wakes up (and one that
                // changed was removed since)
                None if wakeup => return true,
                None => {}
            }
        }

        // Whether another task of an allowed class waits (going through the names counted above
        // once more)
        let allowed_class = |class: usize| allowed[class % OrderNeed::COUNT];
        let checked_waiting = checked
            .into_iter()
            .filter(|name| self.waiting_class(name).is_some_and(allowed_class))
            .count();
        let waiting: usize = (0..CLASSES)
            .filter(|class| allowed_class(*class))
            .map(|class| self.waiting_count[class])
            .sum();
        waiting > checked_waiting
    }

    /// The class of the task of `name` if it waits for a dispatch, as `refresh` last evaluated it
    fn waiting_class(&self, name: &Name) -> Option<usize> {
        let task = self.tasks.get(name)?;
        let (queued_at, tasks) = (task.queued_at?, self.waiting.get(&task.group)?);
        let key = (queued_at, name.clone());
        [false, true]
            .into_iter()
            .map(|critical| class(critical, task.order))
            .find(|class| tasks.by_class[*class].contains(&key))
    }

    /// Number of starved tasks (see `starved`)
    #[cfg(test)]
    pub fn starved_len(&self) -> usize {
        self.starved.len()
    }

    /// Number of entries with a task, of waiting tasks, of pending wakeups, and of changes
    /// still to evaluate
    #[cfg(any(test, feature = "bench"))]
    pub fn sizes(&self) -> (usize, usize, usize, usize) {
        (
            self.tasks.len(),
            self.waiting_count.iter().sum(),
            self.wakeups.len(),
            self.changed.len(),
        )
    }
}

#[cfg(test)]
mod tests {
    use candid::Principal;
    use ic_custom_domains_canister_api::{TASK_TIMEOUT, TaskKind};
    use ic_stable_structures::{
        DefaultMemoryImpl,
        memory_manager::{MemoryId, MemoryManager},
    };

    use super::*;
    use crate::{registry::Registry, state::DomainEntry};

    /// Every order need allowed (see `OrderBudget::allowed`)
    const ALL: [bool; OrderNeed::COUNT] = [true; OrderNeed::COUNT];

    /// Entries in all kinds of states, as indexed by the registry, leave nothing behind when
    /// they're replaced or removed, however far the index evaluated them
    #[test]
    fn test_index_forgets_removed_entries() {
        let memory = MemoryManager::init(DefaultMemoryImpl::default());
        let mut registry = Registry::init(memory.get(MemoryId::new(0)));
        let now = 1_000_000;
        let dispatching = DispatchPeriod {
            since: now - 10,
            last: now,
        };

        let mut entries = Vec::new();
        for (i, task) in [
            None,
            Some(TaskKind::Issue),
            Some(TaskKind::Renew),
            Some(TaskKind::Update),
            Some(TaskKind::Delete),
        ]
        .into_iter()
        .enumerate()
        {
            for (j, created_at) in [now, now - 200_000].into_iter().enumerate() {
                let mut entry = DomainEntry::new(task, created_at);
                entry.task_created_at = task.map(|_| created_at);
                entry.validated_canister_id = Some(Principal::from_slice(&[i as u8]));
                if j == 0 {
                    entry.not_before = Some(now - 100_000);
                    entry.not_after = Some(now + 1_000 * i as u64);
                }
                entries.push((format!("{i}-{j}.com"), entry.clone()));
                let mut failed = entry.clone();
                failed.last_fail_time = Some(now - 40);
                failed.failures_count = 1;
                entries.push((format!("{i}-{j}-failed.com"), failed));
                let mut taken = entry;
                taken.taken_at = Some(now - TASK_TIMEOUT.as_secs() + 5);
                entries.push((format!("{i}-{j}-taken.com"), taken));
            }
        }

        for (name, entry) in &entries {
            registry.insert(name.clone(), entry.clone());
        }
        // Evaluated at several times, some changed in between
        let mut sizes = (0, 0, 0);
        for at in [now, now + 30, now + 10_000] {
            registry
                .tasks_mut()
                .refresh(at, Some(&dispatching), u64::MAX);
            let (tasks, waiting, wakeups, _) = registry.tasks().sizes();
            sizes = (
                sizes.0.max(tasks),
                sizes.1.max(waiting),
                sizes.2.max(wakeups),
            );
            registry.insert(entries[3].0.clone(), entries[4].1.clone());
        }
        assert!(sizes.0 > 0 && sizes.1 > 0 && sizes.2 > 0, "{sizes:?}");
        assert!(!registry.tasks().renewals.is_empty());

        for (name, _) in &entries {
            registry.remove(name);
        }
        assert_eq!(registry.tasks().sizes().0, 0);
        assert_eq!(registry.tasks().sizes().1, 0);
        assert_eq!(registry.tasks().sizes().2, 0);
        assert!(registry.tasks().renewals.is_empty());
        assert!(registry.tasks().starved.is_empty());
        assert!(registry.tasks().waiting.is_empty());
        assert!(!registry.tasks().may_have_task(now + 10_000, None, &ALL));
    }

    /// The wakeups that `defer` adds are cancelled when the entry is replaced or removed, along
    /// with those of its schedule
    #[test]
    fn test_index_forgets_wakeups_of_removed_entries() {
        let memory = MemoryManager::init(DefaultMemoryImpl::default());
        let mut registry = Registry::init(memory.get(MemoryId::new(0)));
        let now = 1_000_000;

        // A task backing off after a failure, and a certificate due for renewal later
        let mut failing = DomainEntry::new(Some(TaskKind::Issue), now);
        failing.task_created_at = Some(now);
        failing.last_fail_time = Some(now);
        failing.failures_count = 1;
        let mut issued = DomainEntry::new(None, now);
        issued.not_before = Some(now - 100);
        issued.not_after = Some(now + 1_000_000);
        let entries = [("a.com", failing), ("b.com", issued)];
        for (name, entry) in &entries {
            registry.insert(name.to_string(), entry.clone());
        }
        registry.tasks_mut().refresh(now, None, u64::MAX);
        let wakeups = registry.tasks().wakeups.clone();
        assert_eq!(wakeups.len(), 2);

        let extra = [now + 12_345, now + 23_456];
        let wake_up = |registry: &mut Registry| {
            for (name, _) in &entries {
                registry.tasks_mut().defer(name, extra[0]);
                registry.tasks_mut().defer(name, extra[1]);
            }
            assert_eq!(registry.tasks().wakeups.len(), 6);
        };

        // Replaced as they were: only the wakeups of their schedules are left
        wake_up(&mut registry);
        for (name, entry) in &entries {
            registry.insert(name.to_string(), entry.clone());
        }
        registry.tasks_mut().refresh(now, None, u64::MAX);
        assert_eq!(registry.tasks().wakeups, wakeups);
        assert!(registry.tasks().extra_wakeups.is_empty());

        // Those that were evaluated are forgotten too (the one of the entry without a task
        // finds it due for a renewal, which the caller checks)
        wake_up(&mut registry);
        registry.tasks_mut().refresh(extra[0], None, u64::MAX);
        assert_eq!(
            registry.tasks_mut().pop_renewal(),
            Some(Name::from("b.com"))
        );
        assert_eq!(registry.tasks().extra_wakeups.len(), 2);
        let times = BTreeSet::from([extra[1]]);
        assert!(registry.tasks().extra_wakeups.values().all(|t| *t == times));

        // Removed: none is left
        for (name, _) in &entries {
            registry.remove(&name.to_string());
        }
        assert!(registry.tasks().wakeups.is_empty());
        assert!(registry.tasks().extra_wakeups.is_empty());
        assert!(!registry.tasks().may_have_task(extra[1], None, &ALL));
    }

    /// An entry that changes again and again before `refresh` evaluates it (e.g. an `Update`
    /// that anyone may replace while no worker executes it) leaves one change to evaluate
    #[test]
    fn test_index_coalesces_repeated_changes() {
        let memory = MemoryManager::init(DefaultMemoryImpl::default());
        let mut registry = Registry::init(memory.get(MemoryId::new(0)));
        let now = 1_000_000;

        // Backing off after a failure, so not waiting: nothing makes a worker fetch a task
        let mut entry = DomainEntry::new(Some(TaskKind::Update), now);
        entry.task_created_at = Some(now);
        entry.last_fail_time = Some(now);
        entry.failures_count = 1;
        entry.not_before = Some(now - 100);
        entry.not_after = Some(now + 1_000_000);
        for i in 0..1_000u32 {
            entry.validated_canister_id = Some(Principal::from_slice(&[(i % 3) as u8]));
            registry.insert("a.com".into(), entry.clone());
        }
        registry.insert("b.com".into(), entry.clone());
        assert_eq!(registry.tasks().sizes().3, 2);
        assert!(!registry.tasks().may_have_task(now, None, &ALL));

        registry.tasks_mut().refresh(now, None, u64::MAX);
        assert_eq!(registry.tasks().sizes().3, 0);
        assert!(registry.tasks().renewals.is_empty());

        // Also once removed and stored again
        registry.remove(&"a.com".to_string());
        registry.insert("a.com".into(), entry.clone());
        registry.insert("a.com".into(), entry);
        assert_eq!(registry.tasks().sizes().3, 1);
        registry.tasks_mut().refresh(now, None, u64::MAX);
        assert_eq!(registry.tasks().sizes().3, 0);
        assert!(registry.tasks().renewals.is_empty());
        assert!(!registry.tasks().may_have_task(now, None, &ALL));
    }

    /// `may_have_task` goes through at most `MAX_CHECKED_CHANGES` entries, also when they're
    /// all of the same name, and `refresh` keeps a renewal due once, also when the entry woke up
    /// more than once
    #[test]
    fn test_index_counts_every_check_and_returns_renewals_once() {
        let memory = MemoryManager::init(DefaultMemoryImpl::default());
        let mut registry = Registry::init(memory.get(MemoryId::new(0)));
        let now = 1_000_000;

        // A task that doesn't wait, with more due wakeups than a query goes through
        let mut entry = DomainEntry::new(Some(TaskKind::Issue), now);
        entry.task_created_at = Some(now);
        entry.last_fail_time = Some(now);
        entry.failures_count = 1;
        registry.insert("a.com".into(), entry);
        registry.tasks_mut().refresh(now, None, u64::MAX);
        assert!(!registry.tasks().may_have_task(now, None, &ALL));
        for i in 0..=MAX_CHECKED_CHANGES as u64 {
            registry.tasks_mut().defer("a.com", now - i);
        }
        assert!(registry.tasks().may_have_task(now, None, &ALL));
        // Until they're evaluated
        registry.tasks_mut().refresh(now, None, u64::MAX);
        assert!(registry.tasks().renewals.is_empty());
        assert!(!registry.tasks().may_have_task(now, None, &ALL));

        // A certificate due for renewal, without a task, woken up once more
        let mut entry = DomainEntry::new(None, now);
        entry.not_before = Some(now - 100_000);
        entry.not_after = Some(now + 100);
        registry.insert("b.com".into(), entry);
        registry.tasks_mut().defer("b.com", now);
        registry.tasks_mut().refresh(now, None, u64::MAX);
        assert_eq!(
            registry.tasks_mut().pop_renewal(),
            Some(Name::from("b.com"))
        );
        assert_eq!(registry.tasks_mut().pop_renewal(), None);
    }

    /// Renewals due that the caller doesn't take stay in the index, each once, without being
    /// evaluated again, until it takes them or their entries change
    #[test]
    fn test_index_keeps_renewals_due_until_taken() {
        let memory = MemoryManager::init(DefaultMemoryImpl::default());
        let mut registry = Registry::init(memory.get(MemoryId::new(0)));
        let now = 1_000_000;

        // Certificates due for renewal, without a task or with a failed one (which the renewal
        // replaces), and one that isn't due, which replaces some of them later
        let mut due = DomainEntry::new(None, now - 200_000);
        due.not_before = Some(now - 100_000);
        due.not_after = Some(now + 100);
        let mut failed = due.clone();
        failed.task = Some(TaskKind::Update);
        failed.task_created_at = Some(now - 50);
        failed.last_fail_time = Some(now - 40);
        failed.failures_count = 1;
        let mut not_due = due.clone();
        not_due.not_after = Some(now + 1_000_000);
        let names: Vec<_> = (0..10).map(|i| format!("{i}.com")).collect();
        for (i, name) in names.iter().enumerate() {
            let entry = if i % 2 == 0 { &due } else { &failed };
            registry.insert(name.clone(), entry.clone());
        }
        registry.tasks_mut().refresh(now, None, u64::MAX);
        assert_eq!(registry.tasks().renewals.len(), names.len());
        assert!(registry.tasks().wakeups.is_empty());
        assert!(registry.tasks().may_have_task(now, None, &ALL));
        assert!(!registry.tasks().is_settled(now));

        // Some are taken, and the others are kept as they are: nothing evaluates them again
        for _ in 0..3 {
            registry.tasks_mut().pop_renewal().unwrap();
        }
        registry.tasks_mut().refresh(now + 10, None, u64::MAX);
        assert_eq!(registry.tasks().renewals.len(), names.len() - 3);
        assert!(registry.tasks().wakeups.is_empty());
        assert!(registry.tasks().changed.is_empty());

        // Those whose entries changed or were removed since are forgotten, and one deferred
        // is kept off until it wakes up
        let left: Vec<_> = registry
            .tasks()
            .renewals
            .iter()
            .map(|(_, name)| name.clone())
            .collect();
        let (failed, idle): (Vec<_>, Vec<_>) = left
            .iter()
            .cloned()
            .partition(|name| registry.tasks().tasks.contains_key(name));
        registry.insert(failed[0].to_string(), not_due.clone());
        registry.insert(idle[0].to_string(), not_due);
        registry.remove(&failed[1].to_string());
        registry.remove(&idle[1].to_string());
        let deferred = failed.get(2).or(idle.get(2)).unwrap();
        registry.tasks_mut().defer(deferred, now + 30);
        let gone = [&failed[0], &failed[1], &idle[0], &idle[1], deferred];
        let mut rest = Vec::new();
        while let Some(name) = registry.tasks_mut().pop_renewal() {
            rest.push(name);
        }
        let expected: Vec<_> = left
            .iter()
            .filter(|name| !gone.contains(name))
            .cloned()
            .collect();
        assert_eq!(rest, expected);
        assert!(!registry.tasks().may_have_task(now + 20, None, &ALL));

        registry.tasks_mut().refresh(now + 30, None, u64::MAX);
        assert_eq!(registry.tasks_mut().pop_renewal().as_ref(), Some(deferred));
        assert!(registry.tasks().is_settled(now + 30));
        assert!(!registry.tasks().may_have_task(now + 30, None, &ALL));
    }

    /// `may_have_task` goes through at most `MAX_CHECKED_NAME_BYTES` bytes of names, which
    /// names of at most `MAX_DOMAIN_LEN` bytes don't reach before `MAX_CHECKED_CHANGES`
    #[test]
    fn test_index_bounds_the_names_checked_by_bytes() {
        let now = 1_000_000;
        // A task that doesn't wait (backing off after a failure)
        let mut entry = DomainEntry::new(Some(TaskKind::Issue), now);
        entry.task_created_at = Some(now);
        entry.last_fail_time = Some(now);
        entry.failures_count = 1;
        let longest = format!("{}.com", "a".repeat(MAX_DOMAIN_LEN - 4));
        assert_eq!(longest.len(), MAX_DOMAIN_LEN);
        let oversized = format!("{}.com", "b".repeat(MAX_CHECKED_NAME_BYTES / 4));

        for (name, wakeups, may_have_task) in [
            (&longest, MAX_CHECKED_CHANGES, false),
            (&longest, MAX_CHECKED_CHANGES + 1, true),
            (&oversized, 3, false),
            (&oversized, 4, true),
        ] {
            let mut index = TaskIndex::default();
            index.add(name, crate::state::schedule_of(&entry));
            index.refresh(now, None, u64::MAX);
            for i in 0..wakeups as u64 {
                index.defer(name, now - i);
            }
            assert_eq!(
                index.may_have_task(now, None, &ALL),
                may_have_task,
                "{} bytes, {wakeups} wakeups",
                name.len()
            );
        }
    }
}

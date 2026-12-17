//! The registry of custom domains, along with indexes of it kept on the heap

use std::{
    collections::{HashMap, VecDeque},
    ops::Deref,
};

use candid::Principal;
use ic_stable_structures::{DefaultMemoryImpl, StableBTreeMap, memory_manager::VirtualMemory};

use crate::{
    state::{DomainEntry, UtcTimestamp, held_back_by_budget, schedule_of},
    task_index::TaskIndex,
};

type Entries = StableBTreeMap<String, DomainEntry, VirtualMemory<DefaultMemoryImpl>>;

/// The domain entries by name, kept in stable memory, along with indexes of them kept on the
/// heap, which `init` builds from the entries (e.g. after an upgrade). The entries can only be
/// changed through `insert` and `remove`, which keep the indexes up to date. Reading them
/// goes through the stable map.
pub struct Registry {
    entries: Entries,
    /// The registrations without a certificate, by registrant (see `Registrant`)
    unissued: UnissuedRegistrations,
    /// The tasks of the entries
    tasks: TaskIndex,
    /// The tasks that the order budget held back when the entries were indexed (e.g. before an
    /// upgrade), with the times they were held back until (see `held_back_by_budget`). The
    /// budget is kept on the heap only, so it starts anew: `fetch_next_task` lets them go (see
    /// `CanisterState::release_held_back_at_load`).
    pub held_back_at_load: VecDeque<(String, UtcTimestamp)>,
}

impl Deref for Registry {
    type Target = Entries;

    fn deref(&self) -> &Entries {
        &self.entries
    }
}

#[cfg(feature = "bench")]
thread_local! {
    /// Instructions that indexing the entries took when the registry was last loaded (in `init`
    /// or `post_upgrade`), for the benchmarks: for a full registry, it takes more instructions
    /// than an update call may use, so it can only be measured there
    pub static LAST_INDEX_INSTRUCTIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl Registry {
    /// Loads the registry kept in `memory`, and indexes its entries
    pub fn init(memory: VirtualMemory<DefaultMemoryImpl>) -> Self {
        let mut registry = Self {
            entries: StableBTreeMap::init(memory),
            unissued: UnissuedRegistrations::default(),
            tasks: TaskIndex::default(),
            held_back_at_load: VecDeque::new(),
        };
        #[cfg(feature = "bench")]
        let start = crate::state::instructions_used();
        registry.index();
        #[cfg(feature = "bench")]
        LAST_INDEX_INSTRUCTIONS.set(crate::state::instructions_used().saturating_sub(start));
        registry
    }

    /// Indexes all the entries anew
    pub fn index(&mut self) {
        self.unissued = UnissuedRegistrations::default();
        self.tasks = TaskIndex::default();
        self.held_back_at_load = VecDeque::new();
        for entry in self.entries.iter() {
            let value = entry.value();
            self.unissued.add(entry.key(), &value);
            self.tasks.add(entry.key(), schedule_of(&value));
            if let Some(until) = held_back_by_budget(&value) {
                self.held_back_at_load
                    .push_back((entry.key().clone(), until));
            }
        }
    }

    /// Inserts or replaces the entry of `name`, and returns the previous one
    pub fn insert(&mut self, name: String, entry: DomainEntry) -> Option<DomainEntry> {
        let schedule = schedule_of(&entry);
        self.unissued.add(&name, &entry);
        let previous = self.entries.insert(name.clone(), entry);
        if let Some(previous) = &previous {
            self.unissued.remove(&name, previous);
            self.tasks.remove(&name, schedule_of(previous));
        }
        self.tasks.add(&name, schedule);
        previous
    }

    /// Removes the entry of `name`, and returns it
    pub fn remove(&mut self, name: &String) -> Option<DomainEntry> {
        let previous = self.entries.remove(name);
        if let Some(previous) = &previous {
            self.unissued.remove(name, previous);
            self.tasks.remove(name, schedule_of(previous));
        }
        previous
    }

    /// The index of the tasks of the entries
    pub fn tasks(&self) -> &TaskIndex {
        &self.tasks
    }

    /// Like `tasks`, to bring it up to date (see `TaskIndex::refresh`)
    pub fn tasks_mut(&mut self) -> &mut TaskIndex {
        &mut self.tasks
    }

    /// Number of registrations without a certificate (see `Registrant::of_unissued`) of names
    /// under the registrable domain of `registrant`, and of those attributed to its canister
    pub fn unissued_registrations(&self, registrant: &Registrant) -> (u32, u32) {
        let by_domain = self
            .unissued
            .by_domain
            .get(&registrant.domain)
            .copied()
            .unwrap_or_default();
        let by_canister = registrant
            .canister
            .and_then(|canister| self.unissued.by_canister.get(&canister))
            .copied()
            .unwrap_or_default();
        (by_domain, by_canister)
    }
}

/// Whom a registration is attributed to, for bounds on what one registrant may hold or use: the
/// registrable domain of its name (see `registrable_domain`) and the canister it was validated
/// to point to (if known). One can't vary either of them cheaply, as one has to register a
/// domain or create a canister (and set it up to serve the names) for each, unlike the names
/// under a registrable domain or the client addresses of API calls.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Registrant {
    /// The registrable domain of the name
    pub domain: String,
    /// The canister, if known (entries from before `validated_canister_id` existed, or from
    /// clients that don't send it, are attributed to their domain only)
    pub canister: Option<Principal>,
}

impl Registrant {
    pub fn new(name: &str, canister: Option<Principal>) -> Self {
        Self {
            domain: registrable_domain(name),
            canister,
        }
    }

    /// The registrant of the task of `entry` of `name`, for its order budget (see `OrderBudget`):
    /// the canister it was validated against when it was submitted, or else the one confirmed
    /// or set with the bypass token
    pub fn of_task(name: &str, entry: &DomainEntry) -> Self {
        Self::new(name, entry.validated_canister_id.or(entry.canister_id))
    }

    /// The registrant of the registration `entry` of `name`, if it has no certificate (yet):
    /// the canister it was validated against when it was submitted, or else the one confirmed
    /// or set with the bypass token
    pub fn of_unissued(name: &str, entry: &DomainEntry) -> Option<Self> {
        Self::unissued_canister(entry).map(|canister| Self::new(name, canister))
    }

    /// Like `of_unissued`, without the registrable domain
    fn unissued_canister(entry: &DomainEntry) -> Option<Option<Principal>> {
        entry
            .not_after
            .is_none()
            .then_some(entry.validated_canister_id.or(entry.canister_id))
    }
}

/// The registrable domain of `name` ("eTLD+1"): its public suffix (as the public suffix list
/// tells, e.g. `com` or `co.uk`) and the label before it, or `name` itself if it has none (e.g. a
/// public suffix). The domain name of the registrant, which can't register names under another
/// registrable domain without controlling it. Case and a trailing dot don't matter.
pub fn registrable_domain(name: &str) -> String {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    psl::domain_str(&name).map_or_else(|| name.clone(), str::to_string)
}

/// Numbers of registrations without a certificate by registrant
#[derive(Debug, Default)]
struct UnissuedRegistrations {
    /// By registrable domain
    by_domain: HashMap<String, u32>,
    /// By canister
    by_canister: HashMap<Principal, u32>,
}

impl UnissuedRegistrations {
    fn add(&mut self, name: &str, entry: &DomainEntry) {
        if let Some(registrant) = Registrant::of_unissued(name, entry) {
            *self.by_domain.entry(registrant.domain).or_default() += 1;
            if let Some(canister) = registrant.canister {
                *self.by_canister.entry(canister).or_default() += 1;
            }
        }
    }

    fn remove(&mut self, name: &str, entry: &DomainEntry) {
        fn decrement<K: std::hash::Hash + Eq>(counts: &mut HashMap<K, u32>, key: K) {
            if let std::collections::hash_map::Entry::Occupied(mut count) = counts.entry(key) {
                *count.get_mut() -= 1;
                if *count.get() == 0 {
                    count.remove();
                }
            }
        }

        if let Some(registrant) = Registrant::of_unissued(name, entry) {
            decrement(&mut self.by_domain, registrant.domain);
            if let Some(canister) = registrant.canister {
                decrement(&mut self.by_canister, canister);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ic_stable_structures::memory_manager::{MemoryId, MemoryManager};

    use super::*;

    #[test]
    fn test_registrable_domain() {
        for (name, expected) in [
            ("example.com", "example.com"),
            ("a.b.example.com", "example.com"),
            ("A.Example.COM.", "example.com"),
            ("foo.example.co.uk", "example.co.uk"),
            ("example.co.uk", "example.co.uk"),
            // Public suffixes of private registries, e.g. hosting providers
            ("user.github.io", "user.github.io"),
            ("x.user.github.io", "user.github.io"),
            // Unknown suffixes are taken for top-level domains
            ("a.b.unknown-tld", "b.unknown-tld"),
            // Names without a registrable domain are their own
            ("co.uk", "co.uk"),
            ("com", "com"),
            ("", ""),
        ] {
            assert_eq!(registrable_domain(name), expected, "{name}");
        }
    }

    fn unissued(canister: Option<Principal>, validated: Option<Principal>) -> DomainEntry {
        DomainEntry {
            canister_id: canister,
            validated_canister_id: validated,
            ..DomainEntry::new(None, 0)
        }
    }

    #[test]
    fn test_registry_counts_unissued_registrations() {
        let memory = MemoryManager::init(DefaultMemoryImpl::default());
        let mut registry = Registry::init(memory.get(MemoryId::new(0)));
        let a = Principal::from_slice(b"a");
        let b = Principal::from_slice(b"b");
        let registrant = |name, canister| Registrant::new(name, Some(canister));

        registry.insert("x.a.com".into(), unissued(None, Some(a)));
        registry.insert("y.a.com".into(), unissued(Some(b), Some(a)));
        // The canister set with the bypass token, without a validated one
        registry.insert("z.a.com".into(), unissued(Some(b), None));
        // From a client that doesn't send the validated canister
        registry.insert("b.com".into(), unissued(None, None));
        assert_eq!(
            registry.unissued_registrations(&registrant("a.com", a)),
            (3, 2)
        );
        assert_eq!(
            registry.unissued_registrations(&registrant("b.com", b)),
            (1, 1)
        );
        assert_eq!(
            registry.unissued_registrations(&Registrant::new("b.com", None)),
            (1, 0)
        );

        // Replacing an entry counts it anew, and an issued one doesn't count
        registry.insert("y.a.com".into(), unissued(None, Some(b)));
        let mut issued = unissued(None, Some(a));
        issued.not_after = Some(1);
        registry.insert("x.a.com".into(), issued);
        assert_eq!(
            registry.unissued_registrations(&registrant("a.com", a)),
            (2, 0)
        );
        assert_eq!(
            registry.unissued_registrations(&registrant("a.com", b)),
            (2, 2)
        );

        // Removed entries don't count
        registry.remove(&"y.a.com".to_string());
        registry.remove(&"x.a.com".to_string());
        registry.remove(&"none.com".to_string());
        assert_eq!(
            registry.unissued_registrations(&registrant("a.com", b)),
            (1, 1)
        );

        // Loading the registry again (e.g. after an upgrade) counts the stored entries
        let reloaded = Registry::init(memory.get(MemoryId::new(0)));
        assert_eq!(reloaded.len(), 2);
        assert_eq!(
            reloaded.unissued_registrations(&registrant("a.com", b)),
            (1, 1)
        );
        assert_eq!(
            reloaded.unissued_registrations(&registrant("b.com", a)),
            (1, 0)
        );
        assert!(!reloaded.unissued.by_canister.contains_key(&a));
    }
}

use std::cell::RefCell;

use candid::Principal;
use ic_stable_structures::{
    DefaultMemoryImpl, StableCell,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
};

use crate::{order_budget::StoredOrderLimits, state::CanisterState};

/// Maximum number of domains stored in the canister
pub const MAX_STORED_DOMAINS: u64 = 1_000_000;

pub const DOMAINS_MEMORY_ID: MemoryId = MemoryId::new(0);
pub const LAST_CHANGE_MEMORY_ID: MemoryId = MemoryId::new(1);
pub const CERTIFICATES_MEMORY_ID: MemoryId = MemoryId::new(2);
/// Must not be reused: an earlier version kept a `StableCell<bool>` there
/// (`certificates_migrated`), which would decode as `Some(aaaaa-aa)`.
#[cfg(test)]
const RETIRED_MEMORY_ID: MemoryId = MemoryId::new(3);
const AUTHORIZED_PRINCIPAL_MEMORY_ID: MemoryId = MemoryId::new(4);
pub const LISTING_MEMORY_ID: MemoryId = MemoryId::new(5);
pub const LISTING_VERSION_MEMORY_ID: MemoryId = MemoryId::new(6);
pub const LISTING_WATERMARK_MEMORY_ID: MemoryId = MemoryId::new(7);
pub const PUBLISHED_LAST_CHANGE_MEMORY_ID: MemoryId = MemoryId::new(8);
const ORDER_LIMITS_MEMORY_ID: MemoryId = MemoryId::new(9);
pub const TOMBSTONES_MEMORY_ID: MemoryId = MemoryId::new(10);
pub const LOG_FLOOR_MEMORY_ID: MemoryId = MemoryId::new(11);
pub const CHANGES_WATERMARK_MEMORY_ID: MemoryId = MemoryId::new(12);

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    /// The only principal allowed to call the guarded methods. Kept in stable memory so that it
    /// survives upgrades. `None` means that no caller is authorized.
    pub static AUTHORIZED_PRINCIPAL: RefCell<StableCell<Option<Principal>, VirtualMemory<DefaultMemoryImpl>>> = RefCell::new(
        StableCell::init(MEMORY_MANAGER.with(|m| m.borrow().get(AUTHORIZED_PRINCIPAL_MEMORY_ID)), None)
    );

    /// The order limits set with the init argument, if any (see `InitArg::order_limits`). Kept
    /// in stable memory so that they survive upgrades.
    pub static ORDER_LIMITS: RefCell<StableCell<StoredOrderLimits, VirtualMemory<DefaultMemoryImpl>>> = RefCell::new(
        StableCell::init(MEMORY_MANAGER.with(|m| m.borrow().get(ORDER_LIMITS_MEMORY_ID)), StoredOrderLimits::default())
    );

    pub static STATE: RefCell<CanisterState> = RefCell::new(
        MEMORY_MANAGER.with(|m| CanisterState::new(&m.borrow()))
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authorized_principal_ignores_legacy_memory() {
        // State left by the certificates migration of an earlier version
        let mut migrated = StableCell::init(
            MEMORY_MANAGER.with(|m| m.borrow().get(RETIRED_MEMORY_ID)),
            false,
        );
        migrated.set(true);

        assert_eq!(AUTHORIZED_PRINCIPAL.with(|p| *p.borrow().get()), None);
    }

    #[test]
    fn test_memory_ids_are_distinct() {
        let ids = [
            DOMAINS_MEMORY_ID,
            LAST_CHANGE_MEMORY_ID,
            CERTIFICATES_MEMORY_ID,
            RETIRED_MEMORY_ID,
            AUTHORIZED_PRINCIPAL_MEMORY_ID,
            LISTING_MEMORY_ID,
            LISTING_VERSION_MEMORY_ID,
            LISTING_WATERMARK_MEMORY_ID,
            PUBLISHED_LAST_CHANGE_MEMORY_ID,
            ORDER_LIMITS_MEMORY_ID,
            TOMBSTONES_MEMORY_ID,
            LOG_FLOOR_MEMORY_ID,
            CHANGES_WATERMARK_MEMORY_ID,
        ];
        let unique = ids
            .iter()
            .map(|id| format!("{id:?}"))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), ids.len());
    }
}

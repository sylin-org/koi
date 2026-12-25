//! Explicit two-tier `std::sync::Mutex` lock-poisoning policy for Koi.
//!
//! 1. **Recoverable state (`MutexRecoverExt::lock_or_recover`)**: Read/snapshot
//!    caches, fact-table writer serialization, activity rings, query projections,
//!    DNS/mDNS caches, UDP registries, and HTTPS route tables hold self-contained
//!    value snapshots updated atomically at the end of a critical section. If a
//!    prior thread ever panicked while holding one of these locks, recovering the
//!    inner value via `PoisonError::into_inner` keeps diagnostics, queries, and
//!    graceful shutdown operational instead of triggering cascading aborts.
//! 2. **Fail-fast cryptographic authority (`lock_authority`)**: `CertmeshNode`
//!    journal and key-material mutations guard multi-step cryptographic invariants
//!    backed by an atomic on-disk journal. If an authority lock is ever poisoned,
//!    aborting immediately so the OS service supervisor restarts cleanly from the
//!    last durable commit is safer than signing with potentially half-mutated state.

use std::sync::{Mutex, MutexGuard};

/// Extension trait for `std::sync::Mutex` locks whose guarded state is safe to
/// recover across thread panics without cascading daemon failure.
pub trait MutexRecoverExt<T> {
    /// Acquires the mutex, recovering the guarded state if a previous holder panicked.
    fn lock_or_recover(&self) -> MutexGuard<'_, T>;
}

impl<T> MutexRecoverExt<T> for Mutex<T> {
    #[inline]
    fn lock_or_recover(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Acquires a cryptographic/authority `Mutex` under Koi's fail-fast invariant:
/// panics immediately if poisoned so the OS supervisor restarts from durable state.
#[inline]
pub fn lock_authority<'a, T>(mutex: &'a Mutex<T>, context: &'static str) -> MutexGuard<'a, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(_) => panic!("authority mutex poisoned ({context}); aborting for clean restart"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn lock_or_recover_survives_poisoned_mutex() {
        let shared = Arc::new(Mutex::new(vec![1u32, 2]));
        let writer = Arc::clone(&shared);
        let _ = std::thread::spawn(move || {
            let _guard = writer.lock().unwrap();
            panic!("simulated task panic");
        })
        .join();
        assert!(shared.is_poisoned());
        let mut recovered = shared.lock_or_recover();
        recovered.push(3);
        assert_eq!(&*recovered, &[1, 2, 3]);
    }

    #[test]
    #[should_panic(expected = "authority mutex poisoned (certmesh journal)")]
    fn lock_authority_fails_fast_when_poisoned() {
        let shared = Arc::new(Mutex::new(42u32));
        let writer = Arc::clone(&shared);
        let _ = std::thread::spawn(move || {
            let _guard = writer.lock().unwrap();
            panic!("simulated authority panic");
        })
        .join();
        drop(lock_authority(&shared, "certmesh journal"));
    }
}

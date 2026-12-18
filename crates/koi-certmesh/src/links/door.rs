//! The door (ADR-048 section 14): every connection that is not yet a link
//! waits here. It has one capacity for everything in it: handshakes,
//! openings and knocks. Each place lasts at most `DOOR_TIME`, and when the
//! door is full the oldest gives way. A share is kept for addresses the
//! links know, one address holds only a few places, and a stranger never
//! pushes out a place an address the links know holds, so strangers cannot
//! keep members apart.

use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::Notify;

/// Plan, named limits: door.
pub const DOOR_PLACES: usize = 32;
pub const DOOR_KEPT: usize = 8;
pub const DOOR_PER_ADDRESS: usize = 4;
pub const DOOR_TIME: Duration = Duration::from_secs(10);

#[derive(Default)]
pub struct Door {
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    next: u64,
    /// By arrival: the source, whether a link knows it, and what tells the
    /// connection it gave way.
    open: BTreeMap<u64, (IpAddr, bool, Arc<Notify>)>,
    per_address: BTreeMap<IpAddr, usize>,
}

/// A place in the door. Dropping it frees the place.
pub struct Place<'a> {
    door: &'a Door,
    id: u64,
    /// Notified when a newer connection took this place.
    pub gave_way: Arc<Notify>,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.door.table.lock().expect("door").remove(self.id);
    }
}

impl Table {
    fn remove(&mut self, id: u64) {
        if let Some((ip, _, gave_way)) = self.open.remove(&id) {
            gave_way.notify_one();
            if let Some(n) = self.per_address.get_mut(&ip) {
                *n -= 1;
                if *n == 0 {
                    self.per_address.remove(&ip);
                }
            }
        }
    }

    fn oldest(&self, known: bool) -> Option<u64> {
        self.open
            .iter()
            .find(|(_, (_, k, _))| *k == known)
            .map(|(id, _)| *id)
    }
}

impl Door {
    /// A place for a connection from `ip`; `known` when a link knows that
    /// address. `None` when the address already holds its share, or when a
    /// stranger finds only places that known addresses hold.
    pub fn enter(&self, ip: IpAddr, known: bool) -> Option<Place<'_>> {
        let mut t = self.table.lock().expect("door");
        if t.per_address.get(&ip).copied().unwrap_or(0) >= DOOR_PER_ADDRESS {
            return None;
        }
        let strangers = t.open.values().filter(|(_, k, _)| !k).count();
        let full = t.open.len() >= DOOR_PLACES;
        if known {
            if full {
                // A stranger's place first, another known address's only
                // when no stranger holds one.
                let oldest = t.oldest(false).or_else(|| t.oldest(true))?;
                t.remove(oldest);
            }
        } else if full || strangers >= DOOR_PLACES - DOOR_KEPT {
            let oldest = t.oldest(false)?;
            t.remove(oldest);
        }
        let id = t.next;
        t.next += 1;
        let gave_way = Arc::new(Notify::new());
        t.open.insert(id, (ip, known, gave_way.clone()));
        *t.per_address.entry(ip).or_default() += 1;
        Some(Place {
            door: self,
            id,
            gave_way,
        })
    }

    /// Places held now: by strangers, and by addresses the links know.
    pub fn count(&self) -> (usize, usize) {
        let t = self.table.lock().expect("door");
        let strangers = t.open.values().filter(|(_, k, _)| !k).count();
        (strangers, t.open.len() - strangers)
    }
}

/// Runs `work` unless a newer connection takes the place first.
pub async fn unless_gave_way<F: std::future::Future>(
    gave_way: &Notify,
    work: F,
) -> Option<F::Output> {
    tokio::select! {
        out = work => Some(out),
        () = gave_way.notified() => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([127, 0, 0, n])
    }

    #[test]
    fn one_address_holds_at_most_its_share() {
        let door = Door::default();
        let held: Vec<_> = (0..DOOR_PER_ADDRESS)
            .map(|_| door.enter(ip(1), false).expect("a place"))
            .collect();
        assert!(door.enter(ip(1), false).is_none());
        assert!(door.enter(ip(1), true).is_none());
        drop(held);
        assert!(door.enter(ip(1), false).is_some());
    }

    #[test]
    fn strangers_take_at_most_the_unkept_share_and_give_way_oldest_first() {
        let door = Door::default();
        let strangers: Vec<_> = (0..DOOR_PLACES)
            .map(|i| door.enter(ip(10 + (i / DOOR_PER_ADDRESS) as u8), false))
            .collect();
        // Every stranger got in, the oldest giving way past the share.
        assert!(strangers.iter().all(Option::is_some));
        assert_eq!(door.count(), (DOOR_PLACES - DOOR_KEPT, 0));
        let members: Vec<_> = (0..DOOR_KEPT)
            .map(|i| door.enter(ip(100 + i as u8), true).expect("a kept place"))
            .collect();
        assert_eq!(door.count(), (DOOR_PLACES - DOOR_KEPT, DOOR_KEPT));
        // Full: a stranger pushes out the oldest stranger, never a member.
        let late = door.enter(ip(200), false).expect("a place");
        assert_eq!(door.count(), (DOOR_PLACES - DOOR_KEPT, DOOR_KEPT));
        drop(late);
        drop(members);
    }

    #[test]
    fn a_known_address_pushes_out_a_stranger_before_another_known_address() {
        let door = Door::default();
        let first_member = door.enter(ip(100), true).expect("a place");
        let mut others = Vec::new();
        for i in 0..DOOR_PLACES - 1 {
            let known = i < DOOR_KEPT;
            others.push(door.enter(ip(10 + (i / 3) as u8), known));
        }
        assert_eq!(door.count().0 + door.count().1, DOOR_PLACES);
        // A ninth member: the oldest stranger gives way, not the first
        // member, which is older.
        let gave_way = first_member.gave_way.clone();
        let _ninth = door.enter(ip(101), true).expect("a place");
        assert_eq!(door.count().1, DOOR_KEPT + 2);
        // The first member's place is untouched.
        let woke = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let w = woke.clone();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async move {
            let notified = tokio::time::timeout(Duration::from_millis(20), gave_way.notified());
            w.store(notified.await.is_ok(), std::sync::atomic::Ordering::SeqCst);
        });
        assert!(!woke.load(std::sync::atomic::Ordering::SeqCst));
        // With only members inside, a member pushes out the oldest member.
        drop(others);
        let members: Vec<_> = (0..DOOR_PLACES - 2)
            .map(|i| door.enter(ip(120 + (i / 3) as u8), true).expect("a place"))
            .collect();
        assert_eq!(door.count(), (0, DOOR_PLACES));
        let late = door.enter(ip(250), true).expect("a place");
        assert_eq!(door.count(), (0, DOOR_PLACES));
        // A stranger finds no stranger to push out, and is refused.
        assert!(door.enter(ip(251), false).is_none());
        drop(late);
        drop(members);
    }
}

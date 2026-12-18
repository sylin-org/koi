//! One answer to "is this peer accepted?", shared by the TLS key check, the
//! list applications read and every open connection. ADR-048 section 2: a
//! peer is accepted when the handshake proves its machine key, the held
//! roster lists that key and it was never seen removed, and the roster is
//! fresh. When the answer for a key turns to no, connections already open
//! with that key end: removal does not wait for the next handshake.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

use tokio::sync::watch;

use crate::{
    Result,
    chain::{self, Freshness, Held, Outcome},
    document::{Envelope, Fault, Hash, KeyId, Stamp, roster_hash},
    messages::Summary,
};

/// What a member holds about its mesh at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub pin: Hash,
    pub roster: Hash,
    pub epoch: u64,
    pub number: u64,
    /// Keys the roster lists that were never seen removed.
    pub listed: BTreeSet<KeyId>,
    pub freshness: Freshness,
    /// The time the freshness answer was computed for.
    pub at_ms: u64,
}

impl View {
    pub fn accepts(&self, key: &KeyId) -> bool {
        self.freshness.accepts() && self.listed.contains(key)
    }

    /// When freshness must be asked again: the end of the window.
    pub fn deadline_ms(&self) -> Option<u64> {
        match self.freshness {
            Freshness::Fresh { until_ms } => Some(until_ms.saturating_add(1)),
            _ => None,
        }
    }
}

/// A roster's proof frames and its stamps, as received.
pub type Shown = (Vec<Arc<[u8]>>, Vec<Arc<[u8]>>);

struct State {
    held: Held,
    /// Verified stamps for the held roster only, with the bytes received.
    stamps: Vec<(Stamp, Arc<[u8]>)>,
}

/// Saves the state an offer leads to, before it is adopted (format 3.8,
/// step 5). An error leaves the held state as it was.
pub type Saver =
    Arc<dyn Fn(Held) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync>;

/// Rosters that verified and that this machine would not follow: the
/// newest this many are remembered, so none is asked for twice (plan,
/// named limits).
pub const NOT_FOLLOWED: usize = 16;

/// Called after the view changed, outside the state lock: the links follow
/// an adoption in the same step.
pub type OnChange = Arc<dyn Fn() + Send + Sync>;

pub struct Trust {
    state: Mutex<State>,
    view: watch::Sender<Arc<View>>,
    /// One offer at a time is judged, saved and adopted.
    adopting: tokio::sync::Mutex<()>,
    saver: Option<Saver>,
    /// When an offer was last refused with `retired-recovery` or
    /// `removal-limit`, for the attention list (review 11.5).
    refusals: Mutex<std::collections::BTreeMap<&'static str, u64>>,
    /// What this machine holds in a few numbers, changed on every adoption
    /// and every kept stamp.
    summary: watch::Sender<Summary>,
    not_followed: Mutex<std::collections::VecDeque<Hash>>,
    on_change: std::sync::OnceLock<OnChange>,
}

fn summary_of(state: &State) -> Summary {
    let current = state.held.current();
    // One pass over the stamps: at the limits there are 2,048 of them for
    // 1,024 keepers, and this runs after every stamp.
    let mut newest: std::collections::BTreeMap<KeyId, u64> = Default::default();
    for (s, _) in &state.stamps {
        let t = newest.entry(s.keeper.id()).or_default();
        *t = (*t).max(s.stamped_at_ms);
    }
    Summary {
        epoch: current.roster.head.epoch,
        number: current.roster.head.number,
        roster: current.hash,
        stamps: current
            .roster
            .keepers()
            .map(|k| newest.get(&k.key).copied().unwrap_or(0))
            .collect(),
    }
}

fn view_of(state: &State, now_ms: u64) -> View {
    let current = state.held.current();
    View {
        pin: state.held.pin,
        roster: current.hash,
        epoch: current.roster.head.epoch,
        number: current.roster.head.number,
        listed: current
            .roster
            .members
            .iter()
            .map(|m| m.key)
            .filter(|k| state.held.lists(k))
            .collect(),
        freshness: chain::freshness(&state.held, state.stamps.iter().map(|(s, _)| s), now_ms),
        at_ms: now_ms,
    }
}

impl Trust {
    /// Without a saver: for tests and tools that keep no state.
    pub fn new(held: Held, now_ms: u64) -> Self {
        Self::saving(held, now_ms, None)
    }

    pub fn saving(held: Held, now_ms: u64, saver: Option<Saver>) -> Self {
        let state = State {
            held,
            stamps: Vec::new(),
        };
        let (view, _) = watch::channel(Arc::new(view_of(&state, now_ms)));
        let (summary, _) = watch::channel(summary_of(&state));
        Self {
            state: Mutex::new(state),
            view,
            adopting: tokio::sync::Mutex::new(()),
            saver,
            refusals: Mutex::default(),
            summary,
            not_followed: Mutex::default(),
            on_change: std::sync::OnceLock::new(),
        }
    }

    pub fn view(&self) -> Arc<View> {
        self.view.borrow().clone()
    }

    /// The frames that prove the held roster, as received.
    pub fn proof(&self) -> Vec<Arc<[u8]>> {
        self.state.lock().expect("trust state").held.proof.frames()
    }

    /// The held roster's proof and stamps, only for a key that roster
    /// lists and that was never seen removed: a roster is shown only to
    /// the holder of a key it names.
    pub fn proof_for(&self, key: &KeyId) -> Option<Shown> {
        let state = self.state.lock().expect("trust state");
        let named = state.held.lists(key);
        named.then(|| {
            (
                state.held.proof.frames(),
                state.stamps.iter().map(|(_, b)| b.clone()).collect(),
            )
        })
    }

    /// What this machine holds, as an answer to an ask gives it: the
    /// summary, and the proof and stamps behind it, read together.
    pub fn shown(&self) -> (Summary, Shown) {
        let state = self.state.lock().expect("trust state");
        (
            summary_of(&state),
            (
                state.held.proof.frames(),
                state.stamps.iter().map(|(_, b)| b.clone()).collect(),
            ),
        )
    }

    /// What `shown` gives, only to a key the held roster lists: a Joined
    /// link whose key the held roster just stopped listing is told nothing
    /// more, not even in the moment before the link is closed.
    pub fn shown_to(&self, key: &KeyId) -> Option<(Summary, Shown)> {
        let state = self.state.lock().expect("trust state");
        state.held.lists(key).then(|| {
            (
                summary_of(&state),
                (
                    state.held.proof.frames(),
                    state.stamps.iter().map(|(_, b)| b.clone()).collect(),
                ),
            )
        })
    }

    /// The summary, only for a key the held roster lists.
    pub fn summary_for(&self, key: &KeyId) -> Option<Summary> {
        let state = self.state.lock().expect("trust state");
        state.held.lists(key).then(|| summary_of(&state))
    }

    /// The kept stamps for the held roster, as received.
    pub fn stamps(&self) -> Vec<Arc<[u8]>> {
        let state = self.state.lock().expect("trust state");
        state.stamps.iter().map(|(_, b)| b.clone()).collect()
    }

    pub fn held(&self) -> Held {
        self.state.lock().expect("trust state").held.clone()
    }

    /// Sets what runs after every change to the view. Once.
    pub fn on_change(&self, f: OnChange) {
        let _ = self.on_change.set(f);
    }

    fn changed(&self) {
        if let Some(f) = self.on_change.get() {
            f();
        }
    }

    /// What this machine holds, in a few numbers, and every change to it.
    pub fn summary(&self) -> Summary {
        self.summary.borrow().clone()
    }

    pub fn summaries(&self) -> watch::Receiver<Summary> {
        self.summary.subscribe()
    }

    /// Whether a roster verified and was not followed here.
    pub fn not_followed(&self, roster: &Hash) -> bool {
        self.not_followed
            .lock()
            .expect("not followed")
            .contains(roster)
    }

    fn remember_not_followed(&self, frames: &[&[u8]]) {
        let Some(last) = frames.last().and_then(|f| Envelope::split(f).ok()) else {
            return;
        };
        let hash = roster_hash(last.body);
        let mut kept = self.not_followed.lock().expect("not followed");
        if !kept.contains(&hash) {
            kept.push_back(hash);
            if kept.len() > NOT_FOLLOWED {
                kept.pop_front();
            }
        }
    }

    /// Publishes the view when anything but the time it was computed for
    /// changed: a recheck that changes no answer wakes nobody. Returns
    /// whether it changed.
    fn publish(&self, state: &State, now_ms: u64) -> bool {
        let summary = summary_of(state);
        self.summary.send_if_modified(|s| {
            let changed = *s != summary;
            *s = summary;
            changed
        });
        let next = view_of(state, now_ms);
        self.view.send_if_modified(|current| {
            let same = View {
                at_ms: next.at_ms,
                ..(**current).clone()
            } == next;
            if same {
                false
            } else {
                *current = Arc::new(next);
                true
            }
        })
    }

    /// Offers a proof (format 3.8). A roster that outranks the held one is
    /// judged, the state it leads to is saved, and only then adopted, with
    /// its stamps starting empty. Anything else, a failed save included,
    /// changes nothing.
    pub async fn offer(&self, frames: &[&[u8]], now_ms: u64) -> Result<Outcome> {
        let _turn = self.adopting.lock().await;
        let judged = self.state.lock().expect("trust state").held.judge(frames);
        let judged = match judged {
            Err(f @ Fault("retired-recovery" | "removal-limit")) => {
                // The proof verified: this machine will not follow it.
                self.refusals.lock().expect("refusals").insert(f.0, now_ms);
                self.remember_not_followed(frames);
                return Err(f.into());
            }
            other => other?,
        };
        if !matches!(judged.outcome, Outcome::Adopted { .. }) {
            return Ok(judged.outcome);
        }
        if let Some(save) = &self.saver {
            save(judged.next.clone()).await?;
        }
        self.refusals
            .lock()
            .expect("refusals")
            .remove("removal-limit");
        let changed = {
            let mut state = self.state.lock().expect("trust state");
            state.held = judged.next;
            state.stamps.clear();
            self.publish(&state, now_ms)
        };
        if changed {
            self.changed();
        }
        Ok(judged.outcome)
    }

    /// Adds a keeper's stamp for the held roster.
    pub fn stamp(&self, bytes: &[u8], now_ms: u64) -> Result<()> {
        let mut state = self.state.lock().expect("trust state");
        let stamp = chain::verify_stamp(&state.held, bytes)?;
        // Per keeper, keep the newest stamp that is not ahead of this
        // clock and the newest stamp overall. A stamp from the future can
        // then never push out the one that holds the window now.
        let keeper = stamp.keeper.id();
        let ahead = now_ms.saturating_add(chain::CLOCK_TOLERANCE_MS);
        let mut mine: Vec<(Stamp, Arc<[u8]>)> = state
            .stamps
            .iter()
            .filter(|(s, _)| s.keeper.id() == keeper)
            .cloned()
            .chain([(stamp, Arc::from(bytes))])
            .collect();
        mine.sort_by_key(|(s, _)| s.stamped_at_ms);
        mine.dedup_by(|a, b| a.0 == b.0);
        let present = mine
            .iter()
            .rev()
            .find(|(s, _)| s.stamped_at_ms <= ahead)
            .cloned();
        let newest = mine.last().cloned();
        state.stamps.retain(|(s, _)| s.keeper.id() != keeper);
        let present_stamp = present.as_ref().map(|(s, _)| s.clone());
        state.stamps.extend(present);
        state
            .stamps
            .extend(newest.filter(|(n, _)| Some(n) != present_stamp.as_ref()));
        let changed = self.publish(&state, now_ms);
        drop(state);
        if changed {
            self.changed();
        }
        Ok(())
    }

    /// Asks freshness again, for a timer at the window's end or a clock
    /// change.
    pub fn recheck(&self, now_ms: u64) {
        let changed = {
            let state = self.state.lock().expect("trust state");
            self.publish(&state, now_ms)
        };
        if changed {
            self.changed();
        }
    }

    /// When each kind of refused offer last happened.
    pub fn refusals(&self) -> std::collections::BTreeMap<&'static str, u64> {
        self.refusals.lock().expect("refusals").clone()
    }

    /// Every change to the view, for applications that follow the list.
    pub fn subscribe(&self) -> watch::Receiver<Arc<View>> {
        self.view.subscribe()
    }
}

#[cfg(test)]
mod tests;

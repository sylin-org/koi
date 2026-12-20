use futures_util::{Stream, stream};
use koi_wire::{ActivityEvent, StreamEvent};
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

/// Maximum retained recent operational transitions.
pub const MAX_ACTIVITY_RETAINED: usize = 128;
const BROADCAST_CAPACITY: usize = 256;

/// Bounded occurrence stream for operational transitions.
///
/// Emits ordered events with explicit `Gap { missed }` notifications on lag
/// and never advances `FactStore` revisions.
pub struct ActivityHub {
    seq: AtomicU64,
    recent: Mutex<VecDeque<ActivityEvent>>,
    tx: broadcast::Sender<ActivityEvent>,
}

impl Default for ActivityHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivityHub {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            seq: AtomicU64::new(0),
            recent: Mutex::new(VecDeque::with_capacity(MAX_ACTIVITY_RETAINED)),
            tx,
        }
    }

    pub fn record(
        &self,
        timestamp_ms: u64,
        kind: impl Into<String>,
        subject: impl Into<String>,
        summary: impl Into<String>,
    ) -> ActivityEvent {
        let event = ActivityEvent {
            seq: self.seq.fetch_add(1, Ordering::SeqCst) + 1,
            timestamp_ms,
            kind: kind.into(),
            subject: subject.into(),
            summary: summary.into(),
        };
        {
            let mut ring = self.recent.lock().expect("activity lock poisoned");
            if ring.len() == MAX_ACTIVITY_RETAINED {
                ring.pop_front();
            }
            ring.push_back(event.clone());
        }
        let _ = self.tx.send(event.clone());
        event
    }

    pub fn recent(&self) -> Vec<ActivityEvent> {
        self.recent
            .lock()
            .expect("activity lock poisoned")
            .iter()
            .cloned()
            .collect()
    }

    pub fn subscribe(&self) -> Pin<Box<dyn Stream<Item = StreamEvent<ActivityEvent>> + Send>> {
        let rx = self.tx.subscribe();
        Box::pin(stream::unfold(rx, |mut rx| async move {
            match rx.recv().await {
                Ok(ev) => Some((StreamEvent::Item(ev), rx)),
                Err(RecvError::Lagged(missed)) => Some((StreamEvent::Gap { missed }, rx)),
                Err(RecvError::Closed) => None,
            }
        }))
    }
}

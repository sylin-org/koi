use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Monotonic/wall millisecond clock injected into the kernel and sans-I/O cores.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
    /// Simulations notify sleepers on explicit jumps. Real-time clocks use timers.
    fn changes(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        None
    }
}

/// Real OS wall clock.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Deterministic clock for simulation and quiet-state tests.
#[derive(Debug)]
pub struct ManualClock(AtomicU64, tokio::sync::watch::Sender<()>);

impl ManualClock {
    pub fn new(initial_ms: u64) -> Arc<Self> {
        Arc::new(Self(
            AtomicU64::new(initial_ms),
            tokio::sync::watch::channel(()).0,
        ))
    }

    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        let now = self.0.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms;
        self.1.send_replace(());
        now
    }

    pub fn set_ms(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::SeqCst);
        self.1.send_replace(());
    }
}

impl Clock for ManualClock {
    fn changes(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        Some(self.1.subscribe())
    }
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

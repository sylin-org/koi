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

/// One process-wide wall epoch sampled on first use. Later wall-clock
/// adjustments cannot shorten or extend in-process leases.
#[derive(Debug, Default)]
pub struct SystemClock;

struct Anchor {
    epoch_ms: u64,
    start: std::time::Instant,
}

impl Anchor {
    fn at(&self, now: std::time::Instant) -> u64 {
        self.epoch_ms
            .saturating_add(now.saturating_duration_since(self.start).as_millis() as u64)
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        static ANCHOR: std::sync::OnceLock<Anchor> = std::sync::OnceLock::new();
        ANCHOR
            .get_or_init(|| Anchor {
                epoch_ms: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64,
                start: std::time::Instant::now(),
            })
            .at(std::time::Instant::now())
    }
}

#[test]
fn elapsed_time_depends_only_on_the_initial_epoch_and_monotonic_delta() {
    use std::time::{Duration, Instant};
    let start = Instant::now();
    let anchor = Anchor {
        epoch_ms: 1000,
        start,
    };
    assert_eq!(anchor.at(start + Duration::from_secs(60)), 61000);
    assert_eq!(anchor.at(start - Duration::from_millis(1)), 1000);
    assert_eq!(
        Anchor {
            epoch_ms: u64::MAX - 5,
            start
        }
        .at(start + Duration::from_secs(1)),
        u64::MAX
    );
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

/// Subscribe before computing deadlines. Real clocks need timers only.
pub(crate) struct ClockChanges(pub(super) Option<tokio::sync::watch::Receiver<()>>);

impl ClockChanges {
    pub(crate) async fn next(&mut self) {
        if let Some(rx) = &mut self.0
            && rx.changed().await.is_ok()
        {
            return;
        }
        std::future::pending().await
    }
}

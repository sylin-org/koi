use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

/// Unix timestamps are for signed data, observations and external APIs.
/// Elapsed time is a separate, suspend-inclusive domain for local durations.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
    fn elapsed_ms(&self) -> u64 {
        self.now_ms()
    }
    fn changes(&self) -> Option<watch::Receiver<()>> {
        None
    }
    fn resumes(&self) -> Option<watch::Receiver<()>> {
        None
    }
}

#[derive(Debug, Default)]
pub struct SystemClock;

#[derive(Debug)]
struct Timeline {
    wall: u64,
    monotonic: u64,
    elapsed: u64,
}

impl Timeline {
    fn new(wall: u64) -> Self {
        Self {
            wall,
            monotonic: 0,
            elapsed: wall,
        }
    }
    fn sample(&mut self, wall: u64, monotonic: u64) -> (bool, bool) {
        let delta = monotonic.saturating_sub(self.monotonic);
        let predicted = self.wall.saturating_add(delta);
        // Compare adjacent samples. Ordinary NTP slews and sub-second
        // corrections cannot accumulate into a false suspend or freeze TTLs.
        let jump = wall.abs_diff(predicted) >= 1000;
        let forward = jump && wall > predicted;
        let advance = if forward {
            wall.saturating_sub(self.wall)
        } else {
            delta
        };
        self.elapsed = self.elapsed.saturating_add(advance);
        self.wall = wall;
        self.monotonic = monotonic;
        (jump, forward)
    }
}

#[derive(Debug)]
struct Signals {
    changes: watch::Sender<()>,
    resumes: watch::Sender<()>,
}
impl Signals {
    fn new() -> Self {
        Self {
            changes: watch::channel(()).0,
            resumes: watch::channel(()).0,
        }
    }
    fn publish(&self, changed: bool, resume: bool) {
        if changed {
            self.changes.send_replace(());
        }
        if resume {
            self.resumes.send_replace(());
        }
    }
}

struct Live {
    start: Instant,
    timeline: Mutex<Timeline>,
    signals: Signals,
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn live() -> &'static Live {
    static LIVE: OnceLock<Live> = OnceLock::new();
    LIVE.get_or_init(|| Live {
        start: Instant::now(),
        timeline: Mutex::new(Timeline::new(wall_ms())),
        signals: Signals::new(),
    })
}
impl SystemClock {
    fn sample(&self) -> (u64, u64) {
        let live = live();
        let mut t = live.timeline.lock().unwrap_or_else(|e| e.into_inner());
        let monotonic = live.start.elapsed().as_millis() as u64;
        let timer_gap = monotonic.saturating_sub(t.monotonic) > 10_000;
        let (changed, resume) = t.sample(wall_ms(), monotonic);
        let result = (t.wall, t.elapsed);
        drop(t);
        // Some platforms advance Instant in sleep too. A gap in the
        // daemon's bounded timer also invalidates half-open sockets.
        live.signals
            .publish(changed || timer_gap, resume || timer_gap);
        result
    }
}
impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        self.sample().0
    }
    fn elapsed_ms(&self) -> u64 {
        self.sample().1
    }
    fn changes(&self) -> Option<watch::Receiver<()>> {
        Some(live().signals.changes.subscribe())
    }
    fn resumes(&self) -> Option<watch::Receiver<()>> {
        Some(live().signals.resumes.subscribe())
    }
}

/// Inject wall and elapsed time independently without host clock changes.
#[derive(Debug)]
pub struct ManualClock(Mutex<Timeline>, Signals);
impl ManualClock {
    pub fn new(initial_ms: u64) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Timeline::new(initial_ms)), Signals::new()))
    }
    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        let mut t = self.0.lock().expect("manual clock poisoned");
        t.wall = t.wall.saturating_add(delta_ms);
        t.elapsed = t.elapsed.saturating_add(delta_ms);
        t.monotonic = t.monotonic.saturating_add(delta_ms);
        let now = t.wall;
        drop(t);
        self.1.publish(true, false);
        now
    }
    /// Move simulation time to an absolute timestamp. Even sub-second
    /// forward moves must reach the corresponding pending deadline.
    pub fn set_ms(&self, now_ms: u64) {
        let mut t = self.0.lock().expect("manual clock poisoned");
        let delta = now_ms.saturating_sub(t.wall);
        t.elapsed = t.elapsed.saturating_add(delta);
        t.monotonic = t.monotonic.saturating_add(delta);
        t.wall = now_ms;
        drop(t);
        self.1.publish(true, false);
    }
    /// Step wall time with no corresponding Instant progress.
    pub fn step_wall_ms(&self, now_ms: u64) {
        let mut t = self.0.lock().expect("manual clock poisoned");
        let monotonic = t.monotonic;
        let (_, resume) = t.sample(now_ms, monotonic);
        drop(t);
        self.1.publish(true, resume);
    }
}
impl Clock for ManualClock {
    fn changes(&self) -> Option<watch::Receiver<()>> {
        Some(self.1.changes.subscribe())
    }
    fn resumes(&self) -> Option<watch::Receiver<()>> {
        Some(self.1.resumes.subscribe())
    }
    fn now_ms(&self) -> u64 {
        self.0.lock().expect("manual clock poisoned").wall
    }
    fn elapsed_ms(&self) -> u64 {
        self.0.lock().expect("manual clock poisoned").elapsed
    }
}

#[test]
fn suspend_counts_once_and_ntp_never_rewinds_elapsed_time() {
    let mut t = Timeline::new(100_000);
    assert_eq!(t.sample(4_600_001, 1), (true, true));
    assert_eq!(t.elapsed, 4_600_001);
    assert_eq!(t.sample(4_599_502, 2), (false, false));
    assert_eq!(t.elapsed, 4_600_002);
    assert_eq!(t.sample(10, 3), (true, false));
    assert_eq!(t.sample(11, 4), (false, false));
    assert_eq!(t.elapsed, 4_600_004);
    assert_eq!(t.sample(u64::MAX, 5), (true, true));
    assert_eq!(t.elapsed, u64::MAX);
}

/// Subscribe before computing deadlines to avoid losing clock corrections.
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

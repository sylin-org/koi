//! One OS observation per daemon. Hints carry no data and never write membership.
use super::Kernel;
use std::{sync::Arc, time::Duration};
use tokio::sync::{mpsc, watch};

#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Fact {
    Hostname,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub hostname: String,
}

pub(crate) struct Model {
    current: watch::Receiver<Snapshot>,
    hostname: mpsc::Sender<()>,
}

impl Kernel {
    pub(crate) fn machine_model(&self, init: impl FnOnce() -> Model) -> &Model {
        self.machine.get_or_init(init)
    }
}

impl Model {
    pub(crate) fn subscribe(&self) -> watch::Receiver<Snapshot> {
        self.current.clone()
    }

    pub(crate) fn invalidate(&self, fact: Fact) -> bool {
        let queue = match fact {
            Fact::Hostname => &self.hostname,
        };
        // A full slot already guarantees another observation. No caller waits for OS I/O.
        !matches!(
            queue.try_send(()),
            Err(mpsc::error::TrySendError::Closed(_))
        )
    }

    pub(crate) fn start<G: Send + 'static>(
        read: impl Fn() -> String + Send + Sync + 'static,
        listen: impl FnOnce(Arc<tokio::sync::Notify>) -> G,
    ) -> Self {
        let read = Arc::new(read);
        let native = Arc::<tokio::sync::Notify>::default();
        let guard = listen(native.clone());
        let (publish, current) = watch::channel(Snapshot { hostname: read() });
        let (hostname, mut hints) = mpsc::channel(1);
        tokio::spawn(async move {
            let _guard = guard;
            loop {
                let source = tokio::select! {
                    hint = hints.recv() => if hint.is_none() { break } else { "operator" },
                    _ = native.notified() => "native",
                    _ = tokio::time::sleep(Duration::from_secs(10)) => "audit",
                };
                // Bound repeated reads and combine a burst. A hint arriving during
                // the read must remain pending until the next iteration.
                tokio::time::sleep(Duration::from_millis(100)).await;
                if hints.is_closed() {
                    break;
                }
                let operator_hint = hints.try_recv().is_ok() || source == "operator";
                let detect = read.clone();
                match tokio::task::spawn_blocking(move || detect()).await {
                    Ok(next) if !next.trim().is_empty() => {
                        let changed = publish.send_if_modified(|current| {
                            if current.hostname == next {
                                return false;
                            }
                            current.hostname = next;
                            true
                        });
                        if changed || operator_hint {
                            tracing::info!(
                                source,
                                operator_hint,
                                changed,
                                "machine hostname observed"
                            );
                        }
                    }
                    _ => tracing::warn!("could not refresh local hostname"),
                }
            }
        });
        Self { current, hostname }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    };

    #[tokio::test]
    async fn hints_coalesce_and_notify_all_consumers_only_on_change() {
        let reads = Arc::new(AtomicUsize::new(0));
        let reader = reads.clone();
        let model = Model::start(
            move || match reader.fetch_add(1, SeqCst) {
                0 => "before".into(),
                _ => "after".into(),
            },
            |_| (),
        );
        let mut one = model.current.clone();
        let mut two = model.current.clone();
        for _ in 0..1000 {
            assert!(model.invalidate(Fact::Hostname));
        }
        tokio::time::timeout(Duration::from_secs(3), one.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one.borrow().hostname, "after");
        assert!(two.has_changed().unwrap());
        assert_eq!(two.borrow_and_update().hostname, "after");
        assert_eq!(reads.load(SeqCst), 2);
        assert!(model.invalidate(Fact::Hostname));
        tokio::time::timeout(Duration::from_secs(3), async {
            while reads.load(SeqCst) < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        drop(model);
        assert!(one.changed().await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn missed_events_recover_on_timer() {
        let reads = AtomicUsize::new(0);
        let model = Model::start(
            move || format!("host-{}", reads.fetch_add(1, SeqCst)),
            |_| (),
        );
        let mut names = model.current.clone();
        assert_eq!(names.borrow().hostname, "host-0");
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(11)).await;
        names.changed().await.unwrap();
        assert_eq!(names.borrow().hostname, "host-1");
    }
}

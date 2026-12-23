//! One reconciler owns reservations across all viewer manifests. Per-viewer
//! workers own their listeners and session sets, including cancellation.
use super::*;
use std::collections::HashSet;
use tokio::sync::Semaphore;

const MAX_VIEWERS: usize = 16;
pub(super) const SESSION_LIMIT: usize = 8;
const POLL: Duration = Duration::from_millis(300);

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ViewerStatus {
    pub viewer_id: String,
    pub target_id: Option<String>,
    pub route: Status,
}

pub(crate) fn validate_entries(entries: &[(String, PathBuf)]) -> io::Result<()> {
    let invalid = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
    if !(1..=MAX_VIEWERS).contains(&entries.len()) {
        return Err(invalid("configure between 1 and 16 protected viewers"));
    }
    let mut ids = HashSet::new();
    let mut paths = HashSet::new();
    for (id, path) in entries {
        if !(1..=63).contains(&id.len())
            || id.starts_with('-')
            || id.ends_with('-')
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !ids.insert(id)
        {
            return Err(invalid("expected a unique lowercase viewer DNS label"));
        }
        if !path.is_absolute()
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(invalid(
                "expected an absolute viewer manifest path without ..",
            ));
        }
        #[cfg(windows)]
        let path = PathBuf::from(path.to_string_lossy().to_lowercase());
        if !paths.insert(path) {
            return Err(invalid("duplicate viewer manifest path"));
        }
    }
    Ok(())
}

pub(crate) struct ViewerRegistry {
    status: watch::Receiver<Vec<ViewerStatus>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ViewerRegistry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ViewerRegistry {
    pub(crate) fn start(
        mut entries: Vec<(String, PathBuf)>,
        node: Arc<CertmeshNode>,
    ) -> io::Result<Self> {
        validate_entries(&entries)?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let initial = entries
            .iter()
            .map(|(id, _)| ViewerStatus {
                viewer_id: id.clone(),
                target_id: None,
                route: Status::unavailable("starting"),
            })
            .collect();
        let (tx, status) = watch::channel(initial);
        let slots = entries
            .into_iter()
            .map(|(_, path)| Slot {
                path,
                read: Arc::new(Semaphore::new(1)),
                accepted: None,
                worker: JoinSet::new(),
            })
            .collect();
        let task = tokio::spawn(supervise(slots, node, tx));
        Ok(Self { status, task })
    }

    pub(crate) fn status(&self) -> Vec<ViewerStatus> {
        let mut rows = self.status.borrow().clone();
        if self.task.is_finished() {
            for row in &mut rows {
                row.route = Status::unavailable("supervisor_stopped");
            }
        }
        rows
    }
    pub(crate) fn subscribe(&self) -> watch::Receiver<Vec<ViewerStatus>> {
        self.status.clone()
    }
}

struct Slot {
    path: PathBuf,
    read: Arc<Semaphore>,
    accepted: Option<Config>,
    worker: JoinSet<()>,
}

impl Slot {
    async fn load(&self) -> Option<Config> {
        // Timeouts do not cancel blocking I/O. Keep at most one outstanding
        // read per file and discard late results.
        let permit = self.read.clone().try_acquire_owned().ok()?;
        let path = self.path.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Config::read(&path)
        });
        timeout(POLL, result)
            .await
            .ok()?
            .ok()?
            .filter(|c| matches!(c.endpoint, Endpoint::Viewer { .. }))
    }
}

fn conflicts(a: &Config, b: &Config) -> bool {
    match (&a.endpoint, &b.endpoint) {
        (
            Endpoint::Viewer {
                target: at,
                target_id: ai,
                access_sha256: ak,
                ..
            },
            Endpoint::Viewer {
                target: bt,
                target_id: bi,
                access_sha256: bk,
                ..
            },
        ) => a.listen == b.listen || ai == bi || ak == bk || (a.prefix == b.prefix && at == bt),
        #[cfg(target_os = "linux")]
        _ => false,
    }
}

// Resolve every collision from the same snapshot. Only an unchanged
// reservation takes precedence. A rejected entry cannot win by being first.
fn blocked(next: &[Option<Config>], retained: &[bool]) -> Vec<bool> {
    next.iter()
        .enumerate()
        .map(|(i, candidate)| {
            !retained[i]
                && candidate.as_ref().is_some_and(|a| {
                    next.iter()
                        .enumerate()
                        .any(|(j, other)| i != j && other.as_ref().is_some_and(|b| conflicts(a, b)))
                })
        })
        .collect()
}

async fn supervise(
    mut slots: Vec<Slot>,
    node: Arc<CertmeshNode>,
    tx: watch::Sender<Vec<ViewerStatus>>,
) {
    loop {
        let next = futures_util::future::join_all(slots.iter().map(Slot::load)).await;
        let retained: Vec<_> = slots
            .iter()
            .zip(&next)
            .map(|(s, c)| s.accepted.is_some() && s.accepted == *c)
            .collect();
        let rejected = blocked(&next, &retained);
        // Retire all changed listeners before reusing any port or credential.
        for (i, slot) in slots.iter_mut().enumerate() {
            if !retained[i] {
                slot.worker.abort_all();
            }
        }
        for (i, slot) in slots.iter_mut().enumerate() {
            if !retained[i] {
                slot.worker.shutdown().await;
                slot.accepted = if rejected[i] { None } else { next[i].clone() };
            }
        }
        tx.send_if_modified(|rows| {
            let mut changed = false;
            for (i, row) in rows.iter_mut().enumerate() {
                if retained[i] {
                    continue;
                }
                let id = match next[i].as_ref().map(|c| &c.endpoint) {
                    Some(Endpoint::Viewer { target_id, .. }) => Some(target_id.clone()),
                    _ => None,
                };
                let reason = if rejected[i] {
                    "conflict"
                } else if id.is_none() {
                    "configuration_unavailable"
                } else {
                    "starting"
                };
                let route = Status::unavailable(reason);
                if row.target_id != id || row.route != route {
                    row.target_id = id;
                    row.route = route;
                    changed = true;
                }
            }
            changed
        });
        for (i, slot) in slots.iter_mut().enumerate() {
            if let Some(Err(_)) = slot.worker.try_join_next() {
                tx.send_modify(|rows| rows[i].route = Status::unavailable("supervisor_stopped"));
            }
            if !slot.worker.is_empty() {
                continue;
            }
            let Some(config) = slot.accepted.clone() else {
                continue;
            };
            let node = node.clone();
            let tx = tx.clone();
            slot.worker.spawn(async move {
                let update = |status: Status| {
                    tx.send_if_modified(|rows| {
                        if rows[i].route == status {
                            return false;
                        }
                        rows[i].route = status;
                        true
                    });
                };
                let reason = run(None, config, node, &update).await;
                update(Status::unavailable(reason));
            });
        }
        tokio::time::sleep(POLL).await;
    }
}

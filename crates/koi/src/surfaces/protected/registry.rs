//! One reconciler owns reservations across all viewer manifests. Per-viewer
//! workers own their sessions. Each loopback port has one SNI dispatcher.
use super::*;
use futures_util::{StreamExt, stream};
use std::collections::{HashMap, HashSet};
mod listener;
use tokio::sync::Semaphore;

const READ_LIMIT: usize = 16;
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
    if entries.is_empty() {
        return Err(invalid("configure at least one protected viewer"));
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
    pub(crate) fn lookup(&self, id: &str) -> Option<ViewerStatus> {
        let rows = self.status.borrow();
        let index = rows
            .binary_search_by(|v| v.viewer_id.as_str().cmp(id))
            .ok()?;
        let mut row = rows[index].clone();
        if self.task.is_finished() {
            row.route = Status::unavailable("supervisor_stopped");
        }
        Some(row)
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

// Count reservations in one pass. Unchanged bindings survive conflicting
// edits, but no new binding can win a collision through ordering.
fn blocked(next: &[Option<Config>], retained: &[bool]) -> Vec<bool> {
    let mut rejected = vec![false; next.len()];
    let mut pins = HashMap::new();
    let mut capabilities = HashMap::new();
    let mut names = HashMap::new();
    for (i, candidate) in next.iter().enumerate() {
        let Some(config) = candidate else { continue };
        match &config.endpoint {
            Endpoint::Viewer {
                target,
                target_id,
                access_sha256,
                ..
            } => {
                for j in [
                    pins.insert(target_id, i),
                    capabilities.insert(access_sha256, i),
                    names.insert((&config.prefix, target), i),
                ]
                .into_iter()
                .flatten()
                {
                    rejected[i] = !retained[i];
                    rejected[j] = !retained[j];
                }
            }
            #[cfg(target_os = "linux")]
            Endpoint::Target { .. } => rejected[i] = true,
        }
    }
    rejected
}

async fn supervise(
    mut slots: Vec<Slot>,
    node: Arc<CertmeshNode>,
    tx: watch::Sender<Vec<ViewerStatus>>,
) {
    let ports = Arc::new(listener::Ports::new());
    loop {
        let next: Vec<_> = stream::iter(slots.iter().map(Slot::load))
            .buffered(READ_LIMIT)
            .collect()
            .await;
        let retained: Vec<_> = slots
            .iter()
            .zip(&next)
            .map(|(s, c)| s.accepted.is_some() && s.accepted == *c)
            .collect();
        let rejected = blocked(&next, &retained);
        // Retire all changed generations before reusing any port or credential.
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
        ports.prune().await;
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
            let ports = ports.clone();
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
                let reason = listener::run(ports, config, node, &update).await;
                update(Status::unavailable(reason));
            });
        }
        tokio::time::sleep(POLL).await;
    }
}

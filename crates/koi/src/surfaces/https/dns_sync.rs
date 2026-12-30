//! Reconcile OS DNS independently of whether the network is still changing.
use crate::platform::{DnsMethod, SystemTrustError, common::hosts_match};
#[cfg(not(target_os = "freebsd"))]
use futures_util::StreamExt;
use std::net::IpAddr;
use std::path::PathBuf;
use tokio::time::{Duration, Instant, sleep_until};

const RETRY: Duration = Duration::from_secs(15);
const AUDIT: Duration = Duration::from_secs(60);

type Records = Vec<(String, IpAddr)>;

#[cfg(not(target_os = "freebsd"))]
use linqr_fs::PathSignals as HostsSignals;

// kqueue reports a directory write without the changed child's name and
// does not report an in-place edit through a nonrecursive parent watch.
// Subscribe to both vnodes, coalesce to one pending check and reopen the
// current name before each rescan in case the old inode was unlinked.
#[cfg(target_os = "freebsd")]
struct HostsSignals {
    _watcher: notify::RecommendedWatcher,
    rx: tokio::sync::mpsc::Receiver<()>,
}

#[cfg(target_os = "freebsd")]
impl HostsSignals {
    fn open(path: &std::path::Path) -> notify::Result<Self> {
        use notify::{RecursiveMode::NonRecursive, Watcher};
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let mut watcher =
            notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                if !matches!(event, Ok(e) if e.kind.is_access()) {
                    let _ = tx.try_send(());
                }
            })?;
        if let Some(parent) = path.parent() {
            watcher.watch(parent, NonRecursive)?;
        }
        watcher.watch(path, NonRecursive)?;
        Ok(Self {
            _watcher: watcher,
            rx,
        })
    }

    async fn next(&mut self) -> Option<()> {
        self.rx.recv().await
    }
}

/// Observe the name in its parent directory so replacing the hosts inode
/// during system activation does not detach the subscription. Only the
/// serialized trust worker reads or writes the actual records.
#[derive(Default)]
pub(super) struct HostsWatch {
    signals: Option<HostsSignals>,
    deadline: Option<Instant>,
}

impl HostsWatch {
    pub(super) fn arm(&mut self, path: &std::path::Path) {
        if self.signals.is_some() || self.deadline.is_some() {
            return;
        }
        #[cfg(not(target_os = "freebsd"))]
        let signals = linqr_fs::fs.file_signals(path);
        #[cfg(target_os = "freebsd")]
        let signals = HostsSignals::open(path);
        match signals {
            Ok(stream) => self.signals = Some(stream),
            Err(error) => {
                tracing::warn!(%error, "hosts watch unavailable, retrying with DNS check");
                self.deadline = Some(Instant::now() + RETRY);
            }
        }
    }

    pub(super) async fn changed(&mut self) {
        // Keep the deadline across cancelled select branches. A fixed window
        // batches replace/chmod bursts without letting continuous edits starve us.
        if let Some(stream) = self.signals.as_mut()
            && self.deadline.is_none()
        {
            if stream.next().await.is_none() {
                self.signals = None;
                self.deadline = Some(Instant::now() + RETRY);
            } else {
                self.deadline = Some(Instant::now() + Duration::from_millis(200));
            }
        }
        if let Some(deadline) = self.deadline {
            sleep_until(deadline).await;
            self.deadline = None;
            #[cfg(target_os = "freebsd")]
            {
                self.signals = None;
            }
        }
    }
}

#[derive(Default)]
pub(super) struct DnsSync {
    applied: Option<(String, Records)>,
    failed: Option<(String, Records)>,
    method: Option<DnsMethod>,
    force: bool,
    repaired_hosts: bool,
    wake_at: Option<Instant>,
}

impl DnsSync {
    pub(super) fn repaired_hosts(&self) -> bool {
        self.repaired_hosts
    }

    pub(super) async fn wake(&self) {
        match self.wake_at {
            Some(deadline) => sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    }

    pub(super) fn hosts_changed(&mut self) {
        // A failed write can itself generate notifications. Keep its backoff.
        if self.applied.is_some() {
            self.wake_at = Some(Instant::now());
        }
    }

    pub(super) fn audit_now(&mut self, native: bool) {
        // Native rules can disappear while the fenced hosts block remains
        // intact. The OS upsert checks the rule before changing it.
        self.force |= native;
        self.wake_at = None;
    }

    pub(super) fn uses_hosts(&self) -> bool {
        self.method.is_some_and(DnsMethod::uses_hosts)
    }

    pub(super) async fn reconcile(
        &mut self,
        suffix: String,
        records: Records,
        hosts: PathBuf,
        select: impl FnOnce(&str) -> Result<DnsMethod, SystemTrustError> + Send + 'static,
        write: impl FnOnce(&str, &[(String, IpAddr)]) -> Result<(), SystemTrustError> + Send + 'static,
    ) -> Option<Result<String, String>> {
        let key = (suffix, records);
        let audit = self.applied.as_ref() == Some(&key);
        let previous = self.method;
        let force = std::mem::take(&mut self.force);
        let same_zone = self
            .applied
            .as_ref()
            .is_some_and(|(zone, _)| zone == &key.0);
        let stable_native = previous.is_some_and(|m| !m.uses_hosts()) && same_zone;
        if !force
            && (stable_native || audit || self.failed.as_ref() == Some(&key))
            && self.wake_at.is_some_and(|at| at > Instant::now())
        {
            return None;
        }
        let (zone, desired) = key.clone();
        // Keep static configuration out of the dynamic route and watch path.
        let cached = previous.filter(|m| m.uses_hosts() && !force && same_zone);
        let selected = if let Some(method) = cached {
            Ok(method)
        } else {
            let suffix = zone.clone();
            tokio::task::spawn_blocking(move || select(&suffix))
                .await
                .map_err(std::io::Error::other)
                .map_err(SystemTrustError::from)
                .and_then(|r| r)
        };
        // Remember ownership before readback. A write can complete and still
        // report failure. A failed native installation owns no legacy fence.
        if let Ok(method) = &selected
            && method.uses_hosts()
        {
            self.method = Some(*method);
        }
        let was_hosts = previous.is_some_and(DnsMethod::uses_hosts)
            && self
                .applied
                .as_ref()
                .or(self.failed.as_ref())
                .is_some_and(|(s, _)| s == &zone);
        let result = tokio::task::spawn_blocking(move || -> Result<_, SystemTrustError> {
            let method = match selected {
                Ok(method) => method,
                Err(error) => {
                    if was_hosts {
                        // Withdraw revoked records even when the static rule failed.
                        write(&zone, &desired)?;
                    }
                    return Err(error);
                }
            };
            if method == DnsMethod::Off {
                return Ok(Some((method, false)));
            }
            if !method.uses_hosts() && stable_native {
                return Ok(Some((method, false)));
            }
            // Native installation has completed. Only now remove a legacy fence.
            let entries = if method.uses_hosts() {
                desired.as_slice()
            } else {
                &[]
            };
            let matched = hosts_match(&hosts, &zone, entries)?;
            if matched && audit && cached.is_some() {
                return Ok(None);
            }
            if !matched {
                write(&zone, entries)?;
                if !hosts_match(&hosts, &zone, entries)? {
                    return Err(SystemTrustError::Unsupported(
                        "hosts fence did not persist".into(),
                    ));
                }
            }
            Ok(Some((method, !matched)))
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
        match result {
            Ok(update) => {
                self.repaired_hosts = update.is_some_and(|(m, changed)| m.uses_hosts() && changed);
                if let Some((method, _)) = update {
                    self.method = Some(method);
                }
                self.failed = None;
                self.applied = Some(key);
                self.wake_at = match self.method {
                    Some(DnsMethod::Off) => None,
                    Some(method) if method.uses_hosts() => Some(Instant::now() + AUDIT),
                    _ => Some(Instant::now() + super::worker::DRIFT_INTERVAL),
                };
                update.map(|(method, _)| Ok(method.label().to_owned()))
            }
            Err(error) => {
                self.failed = Some(key);
                self.applied = None;
                self.wake_at = Some(Instant::now() + RETRY);
                Some(Err(error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::common::sync_hosts_at;
    use std::fs;
    use std::path::Path;

    fn records(last: u8) -> Records {
        ["demo.peer.internal", "demo-api.peer.internal"]
            .map(|s| (s.to_owned(), IpAddr::from([192, 0, 2, last])))
            .to_vec()
    }

    async fn update(state: &mut DnsSync, path: &Path, last: u8) -> Option<Result<String, String>> {
        let output = path.to_owned();
        state
            .reconcile(
                "internal".into(),
                records(last),
                path.to_owned(),
                |_| Ok(DnsMethod::Nrpt),
                move |suffix, desired| {
                    sync_hosts_at(&output, suffix, desired)?;
                    Ok(())
                },
            )
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn doctor_fix_repairs_a_missing_fence_once_and_rechecks_native_rules() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("hosts");
        let mut state = DnsSync::default();
        assert!(matches!(update(&mut state, &path, 1).await, Some(Ok(_))));
        let expected = fs::read(&path).expect("read");
        state.audit_now(false);
        assert_eq!(update(&mut state, &path, 1).await, None);
        fs::write(&path, []).expect("simulate drift");
        state.audit_now(false);
        assert!(matches!(update(&mut state, &path, 1).await, Some(Ok(_))));
        assert!(state.repaired_hosts());
        assert_eq!(fs::read(&path).expect("repaired"), expected);
        state.audit_now(false);
        assert_eq!(update(&mut state, &path, 1).await, None);
        state.audit_now(true);
        assert!(matches!(update(&mut state, &path, 1).await, Some(Ok(_))));
        assert!(!state.repaired_hosts());
        assert_eq!(fs::read(&path).expect("native audit"), expected);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_hosts_drift_repairs_without_another_route_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        let mut state = DnsSync::default();
        assert_eq!(
            update(&mut state, &path, 1).await,
            Some(Ok("nrpt+hosts".into()))
        );
        let stale = fs::read(&path).unwrap();
        assert_eq!(
            update(&mut state, &path, 2).await,
            Some(Ok("nrpt+hosts".into()))
        );
        let desired = fs::read(&path).unwrap();
        assert_ne!(stale, desired);
        fs::write(&path, stale).unwrap();
        assert_eq!(update(&mut state, &path, 2).await, None);
        let start = Instant::now();
        state.wake().await;
        assert_eq!(Instant::now() - start, AUDIT);
        assert_eq!(
            update(&mut state, &path, 2).await,
            Some(Ok("nrpt+hosts".into()))
        );
        assert_eq!(fs::read(&path).unwrap(), desired);
        state.wake().await;
        assert_eq!(
            state
                .reconcile(
                    "internal".into(),
                    records(2),
                    path,
                    |_| panic!("unchanged hosts should not reapply OS rules"),
                    |_, _| panic!()
                )
                .await,
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn matching_hosts_do_not_hide_a_pending_resolved_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        let mut state = DnsSync::default();
        let output = path.clone();
        state
            .reconcile(
                "internal".into(),
                records(2),
                path.clone(),
                |_| Ok(DnsMethod::Resolved),
                move |suffix, desired| {
                    sync_hosts_at(&output, suffix, desired)?;
                    Ok(())
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert!(!path.exists());
        state.wake().await;
        let result = state
            .reconcile(
                "internal".into(),
                records(2),
                path,
                |_| Err(SystemTrustError::Unsupported("reload pending".into())),
                |_, _| panic!(),
            )
            .await;
        assert!(result.unwrap().unwrap_err().contains("reload pending"));
        assert!(state.applied.is_none());
        let at = Instant::now();
        state.wake().await;
        assert_eq!(Instant::now() - at, RETRY);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_change_forgets_previous_success_and_retries_latest_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        let mut state = DnsSync::default();
        update(&mut state, &path, 1).await.unwrap().unwrap();
        fs::write(&path, [255]).unwrap();
        assert!(update(&mut state, &path, 2).await.unwrap().is_err());
        assert!(state.applied.is_none());
        assert_eq!(fs::read(&path).unwrap(), [255]);
        fs::write(&path, b"127.0.0.1 localhost\r\n").unwrap();
        assert_eq!(update(&mut state, &path, 2).await, None);
        // Changed membership must bypass the previous write's retry delay.
        update(&mut state, &path, 1).await.unwrap().unwrap();
        assert!(hosts_match(&path, "internal", &records(1)).unwrap());
        assert!(!hosts_match(&path, "internal", &records(2)).unwrap());
    }

    #[tokio::test]
    async fn native_verification_precedes_migration_and_no_route_edit_touches_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        let original = "127.0.0.1 localhost\n# custom\n";
        fs::write(&hosts, original).unwrap();
        sync_hosts_at(&hosts, "internal", &records(1)).unwrap();
        let mut state = DnsSync::default();
        let failed = state
            .reconcile(
                "internal".into(),
                records(2),
                hosts.clone(),
                |_| Err(SystemTrustError::Unsupported("reload failed".into())),
                |_, _| panic!("premature strip"),
            )
            .await;
        assert!(failed.unwrap().is_err());
        assert!(hosts_match(&hosts, "internal", &records(1)).unwrap());
        state.audit_now(true);
        let before = hosts.clone();
        let after = hosts.clone();
        let result = state
            .reconcile(
                "internal".into(),
                records(2),
                hosts.clone(),
                move |zone| {
                    assert!(hosts_match(&before, zone, &records(1))?);
                    Ok(DnsMethod::Resolved)
                },
                move |zone, desired| {
                    assert!(desired.is_empty());
                    sync_hosts_at(&after, zone, desired)?;
                    Ok(())
                },
            )
            .await;
        assert_eq!(result, Some(Ok("systemd-resolved".into())));
        assert!(!state.uses_hosts());
        assert_eq!(fs::read_to_string(&hosts).unwrap(), original);
        let inaccessible = dir.path().to_owned();
        assert_eq!(
            state
                .reconcile(
                    "internal".into(),
                    records(3),
                    inaccessible.clone(),
                    |_| panic!("static rule"),
                    |_, _| panic!("no hosts")
                )
                .await,
            None
        );
        state.audit_now(true);
        assert!(
            state
                .reconcile(
                    "internal".into(),
                    records(3),
                    inaccessible,
                    |_| Ok(DnsMethod::Resolved),
                    |_, _| panic!("no hosts")
                )
                .await
                .unwrap()
                .is_ok()
        );
    }

    #[tokio::test]
    async fn off_has_no_hosts_io_watch_or_audit_and_nrpt_requires_its_fence() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = DnsSync::default();
        // Using a directory as a hosts file makes any accidental read fail.
        let out = state
            .reconcile(
                "internal".into(),
                records(1),
                dir.path().into(),
                |_| Ok(DnsMethod::Off),
                |_, _| panic!(),
            )
            .await;
        assert_eq!(out, Some(Ok("off".into())));
        assert!(!state.uses_hosts());
        assert!(state.wake_at.is_none());
        let path = dir.path().join("hosts");
        let mut state = DnsSync::default();
        let err = state
            .reconcile(
                "internal".into(),
                records(1),
                path,
                |_| Ok(DnsMethod::Nrpt),
                |_, _| Ok(()),
            )
            .await;
        assert!(err.unwrap().unwrap_err().contains("did not persist"));
    }

    #[tokio::test]
    async fn failed_rule_refresh_does_not_pin_a_revoked_peer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        let mut state = DnsSync::default();
        update(&mut state, &path, 1).await.unwrap().unwrap();
        state.audit_now(true);
        let output = path.clone();
        let result = state
            .reconcile(
                "internal".into(),
                vec![],
                path.clone(),
                |_| Err(SystemTrustError::Unsupported("failed".into())),
                move |zone, desired| {
                    sync_hosts_at(&output, zone, desired)?;
                    Ok(())
                },
            )
            .await;
        assert!(result.unwrap().is_err());
        assert!(hosts_match(&path, "internal", &[]).unwrap());
    }
}

//! Reconcile OS DNS independently of whether the network is still changing.
use crate::platform::{SystemTrustError, common::hosts_match};
#[cfg(not(target_os = "freebsd"))]
use futures_util::StreamExt;
use std::net::IpAddr;
use std::path::PathBuf;
use tokio::time::{Duration, Instant, sleep_until};

const RETRY: Duration = Duration::from_secs(15);
const AUDIT: Duration = super::worker::DRIFT_INTERVAL;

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
    audit_native_reload: bool,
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
            self.wake_at = None;
        }
    }

    pub(super) fn audit_now(&mut self, native: bool) {
        // Native rules can disappear while the fenced hosts block remains
        // intact. The OS upsert checks the rule before changing it.
        if native {
            self.applied = None;
        }
        self.wake_at = None;
    }

    // A quiet LAN still needs a retry after an error and a cheap file check
    // after success. Never launch OS commands just to inspect an unchanged file.
    pub(super) async fn reconcile(
        &mut self,
        suffix: String,
        records: Records,
        hosts: PathBuf,
        apply: impl FnOnce(
            &str,
            &[(String, IpAddr)],
        ) -> Result<crate::platform::DnsMethod, SystemTrustError>
        + Send
        + 'static,
    ) -> Option<Result<String, String>> {
        let key = (suffix, records);
        let audit = self.applied.as_ref() == Some(&key);
        if (audit || self.applied.is_none()) && self.wake_at.is_some_and(|t| t > Instant::now()) {
            return None;
        }
        let (zone, desired) = key.clone();
        let audit_native_reload = self.audit_native_reload;
        let result = tokio::task::spawn_blocking(move || -> Result<_, SystemTrustError> {
            // The Linux reconciler checks its drop-in and pending reload marker
            // before doing any OS work, even when hosts already matches.
            let matched = hosts_match(&hosts, &zone, &desired)?;
            if audit && !audit_native_reload && matched {
                return Ok(None);
            }
            let method = apply(&zone, &desired)?;
            if !hosts_match(&hosts, &zone, &desired)? {
                return Err(SystemTrustError::Unsupported(
                    "hosts fence did not persist".into(),
                ));
            }
            Ok(Some((method, !matched)))
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
        match result {
            Ok(method) => {
                self.repaired_hosts = method.as_ref().is_some_and(|(_, changed)| *changed);
                if let Some((method, _)) = &method {
                    self.audit_native_reload = method.needs_reload_audit();
                }
                self.applied = Some(key);
                self.wake_at = Some(Instant::now() + AUDIT);
                method.map(|(method, _)| Ok(method.label().to_owned()))
            }
            Err(error) => {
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
                move |suffix, desired| {
                    sync_hosts_at(&output, suffix, desired)?;
                    Ok(crate::platform::DnsMethod::Nrpt)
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
        assert_eq!(update(&mut state, &path, 1).await, Some(Ok("nrpt".into())));
        let stale = fs::read(&path).unwrap();
        assert_eq!(update(&mut state, &path, 2).await, Some(Ok("nrpt".into())));
        let desired = fs::read(&path).unwrap();
        assert_ne!(stale, desired);
        fs::write(&path, stale).unwrap();
        assert_eq!(update(&mut state, &path, 2).await, None);
        let start = Instant::now();
        state.wake().await;
        assert_eq!(Instant::now() - start, AUDIT);
        assert_eq!(update(&mut state, &path, 2).await, Some(Ok("nrpt".into())));
        assert_eq!(fs::read(&path).unwrap(), desired);
        state.wake().await;
        assert_eq!(
            state
                .reconcile("internal".into(), records(2), path, |_, _| panic!(
                    "unchanged hosts should not reapply OS rules"
                ))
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
                move |suffix, desired| {
                    sync_hosts_at(&output, suffix, desired)?;
                    Ok(crate::platform::DnsMethod::Resolved)
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert!(hosts_match(&path, "internal", &records(2)).unwrap());
        state.wake().await;
        let result = state
            .reconcile("internal".into(), records(2), path, |_, _| {
                Err(SystemTrustError::Unsupported("reload pending".into()))
            })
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
        assert_eq!(update(&mut state, &path, 1).await, None);
        let start = Instant::now();
        state.wake().await;
        assert_eq!(Instant::now() - start, RETRY);
        update(&mut state, &path, 1).await.unwrap().unwrap();
        assert!(hosts_match(&path, "internal", &records(1)).unwrap());
        assert!(!hosts_match(&path, "internal", &records(2)).unwrap());
    }
}

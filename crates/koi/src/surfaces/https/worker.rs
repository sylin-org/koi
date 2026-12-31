//! One serialized OS writer per handle. A watch retains only the latest
//! desired snapshot while a command is blocked or an older worker drains.
use super::*;
use crate::platform::{DnsMethod, DnsSuffix, OsDns};
use std::collections::BTreeSet;
use tokio::time::{Duration, Instant};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Desired {
    pub link: Option<crate::kernel::lan::Link>,
    pub summary: Option<SpaceSummary>,
    pub hosts_records: Vec<(String, IpAddr)>,
    pub trusted: Vec<String>,
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Observed {
    pub applied: Option<Desired>,
    // Name-only changes must wake the coordinator even on an unchanged LAN.
    pub local_name: String,
    pub link: Option<crate::kernel::lan::Link>,
    pub posture: NetworkPosture,
    pub trust: SystemTrustStatus,
}

pub(super) type Repair = tokio::sync::oneshot::Sender<SystemTrustStatus>;
pub(super) const DRIFT_INTERVAL: Duration = Duration::from_secs(6 * 3600);

pub(super) struct Worker {
    task: tokio::task::JoinHandle<()>,
    pub jobs: watch::Sender<Option<Desired>>,
    pub result: watch::Receiver<Observed>,
}
impl Worker {
    pub(super) fn start(
        certmesh_node: Arc<CertmeshNode>,
        kernel: Arc<Kernel>,
        trust_cfg: SystemTrustConfig,
        gate: Arc<tokio::sync::Mutex<()>>,
        repairs: tokio::sync::mpsc::Receiver<Repair>,
    ) -> Self {
        let initial = Observed {
            applied: None,
            local_name: certmesh_node.local_name(),
            link: None,
            posture: NetworkPosture::unknown(),
            trust: SystemTrustStatus {
                auto_trust_enabled: trust_cfg.auto_system_trust,
                ..Default::default()
            },
        };
        Self::spawn(
            initial,
            gate,
            move |rx, tx| async move {
                let mut managed = BTreeSet::new();
                run(
                    certmesh_node,
                    kernel,
                    trust_cfg,
                    rx,
                    tx,
                    repairs,
                    &mut managed,
                )
                .await;
                managed
            },
            |zone| current_adapter().sync_hosts(zone, &[]),
        )
    }

    fn spawn<F>(
        initial: Observed,
        gate: Arc<tokio::sync::Mutex<()>>,
        serve: impl FnOnce(watch::Receiver<Option<Desired>>, watch::Sender<Observed>) -> F
        + Send
        + 'static,
        strip: impl FnMut(&DnsSuffix) -> Result<(), platform::SystemTrustError> + Send + 'static,
    ) -> Self
    where
        F: std::future::Future<Output = BTreeSet<String>> + Send + 'static,
    {
        let (jobs, rx) = watch::channel(None);
        let (tx, result) = watch::channel(initial);
        let task = tokio::spawn(async move {
            // Re-arming cancels the coordinator but cannot interrupt a subprocess.
            // Retain the writer lock through shutdown cleanup.
            let _exclusive = gate.lock().await;
            let managed = serve(rx, tx).await;
            if !managed.is_empty() {
                let cleanup = tokio::task::spawn_blocking(move || strip_owned(managed, strip));
                if let Err(err) = cleanup.await {
                    tracing::warn!(%err,"hosts shutdown job failed");
                }
            }
        });
        Self { jobs, result, task }
    }

    pub(super) async fn shutdown(self) {
        drop(self.jobs);
        // Keep the serialization lock in the draining task if OS I/O stalls.
        if tokio::time::timeout(Duration::from_secs(3), self.task)
            .await
            .is_err()
        {
            tracing::warn!("OS writer still draining at shutdown");
        }
    }
}

fn strip_owned(
    names: BTreeSet<String>,
    mut strip: impl FnMut(&DnsSuffix) -> Result<(), platform::SystemTrustError>,
) {
    for name in names {
        if let Err(error) = DnsSuffix::new(&name).and_then(|suffix| strip(&suffix)) {
            tracing::warn!(%error,%name,"failed to retire ephemeral hosts entries");
        }
    }
}

async fn recover_hosts(config: &SystemTrustConfig, node: &CertmeshNode) {
    let mode = config.os_dns;
    let port = config.dns_bind_port;
    let dir = config.cert_dir.clone();
    let active = node.space_summary().map(|s| s.suffix);
    let recovery = tokio::task::spawn_blocking(move || {
        let adapter = current_adapter();
        platform::departure::recover(&dir, |zone| {
            let migrating =
                mode == OsDns::Native || (mode == OsDns::Auto && !cfg!(windows) && port.is_some());
            if active.as_deref() == Some(zone) && migrating {
                // A prior process may have used hosts. Verify native migration
                // before removing that fence. A failed migration is retried.
                platform::select_dns(adapter, zone, port, mode)?;
            }
            adapter.sync_hosts(zone, &[])
        })
    })
    .await;
    match recovery {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error,"startup resolver cleanup pending"),
        Err(error) => tracing::warn!(%error,"startup cleanup task failed"),
    }
}
async fn run(
    certmesh_node: Arc<CertmeshNode>,
    kernel: Arc<Kernel>,
    trust_cfg: SystemTrustConfig,
    mut jobs: watch::Receiver<Option<Desired>>,
    result: watch::Sender<Observed>,
    mut repairs: tokio::sync::mpsc::Receiver<Repair>,
    managed: &mut BTreeSet<String>,
) {
    let is_elevated = tokio::task::spawn_blocking(is_process_elevated)
        .await
        .unwrap_or_default();
    if trust_cfg.auto_system_trust && is_elevated && trust_cfg.os_dns != OsDns::Off {
        recover_hosts(&trust_cfg, &certmesh_node).await;
    }
    let mode = trust_cfg.os_dns;
    // A manual repair also owns its live records until departure or shutdown.
    let mut repaired_space: Option<String> = None;
    let mut model = trust_cfg
        .watch_hostname
        .then(|| platform::machine(&kernel).subscribe());
    let mut hostname_at = Instant::now();
    let mut installed_root_key = None;
    let mut reconciled_space: Option<Option<String>> = None;
    let mut retry_cleanup = None;
    let mut audit_at = Instant::now() + DRIFT_INTERVAL;
    let mut repair: Option<Repair> = None;
    let mut dns_sync = dns_sync::DnsSync::default();
    let mut hosts_watch: Option<dns_sync::HostsWatch> = None;
    let mut checked_link = None;
    let mut current_posture = NetworkPosture::unknown();
    let mut posture_at = Instant::now();
    let mut last_trusted = Vec::new();
    let mut trust_status = SystemTrustStatus {
        is_elevated,
        auto_trust_enabled: trust_cfg.auto_system_trust,
        web_root_installed: false,
        web_root_scope: "none".to_owned(),
        web_root_sha256: None,
        split_dns_configured: false,
        split_dns_method: "none".to_owned(),
        detail: default_trust_detail(is_elevated, trust_cfg.auto_system_trust),
    };

    if jobs.changed().await.is_err() {
        return;
    }
    loop {
        if jobs.has_changed().is_err() {
            return;
        }
        let applied = jobs.borrow_and_update().clone();
        let Some(Desired {
            link: selected,
            summary,
            hosts_records,
            trusted,
        }) = applied.clone()
        else {
            return;
        };
        let link_changed = checked_link != selected;
        if link_changed {
            audit_at = Instant::now();
            posture_at = Instant::now();
            checked_link = selected.clone();
        }
        if trust_cfg.enable_door_advertisement
            && (Instant::now() >= posture_at || last_trusted != trusted)
        {
            last_trusted = trusted;
            let trusted = last_trusted.clone();
            current_posture = tokio::task::spawn_blocking(move || {
                selected
                    .map(|link| current_adapter().detect_network_posture(&link, &trusted))
                    .unwrap_or_else(NetworkPosture::unknown)
            })
            .await
            .unwrap_or_else(|_| NetworkPosture::unknown());
            if jobs.has_changed().is_err() {
                return;
            }
            if jobs
                .borrow()
                .as_ref()
                .is_none_or(|j| j.link != checked_link)
            {
                continue;
            }
            posture_at = Instant::now() + Duration::from_secs(30);
            // Remember the current gateway fingerprint once a space is active on a safe LAN.
            if summary.is_some()
                && current_posture.is_home_safe
                && let Some(fp) = current_posture.fingerprint.clone()
            {
                let node = certmesh_node.clone();
                match tokio::task::spawn_blocking(move || node.trust_network_fingerprint(fp)).await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::warn!(%error,"failed to remember network"),
                    Err(error) => tracing::warn!(%error,"network persistence job failed"),
                }
            }
        }
        if let Some(machine) = &mut model
            && (link_changed
                || Instant::now() >= hostname_at
                || machine.has_changed().unwrap_or(false))
        {
            // Retry unchanged OS observations too. A keeper can be unavailable
            // when a new hostname is first observed.
            hostname_at = Instant::now() + Duration::from_secs(30);
            let hostname = machine.borrow_and_update().hostname.clone();
            if let Err(error) = certmesh_node.reconcile_os_hostname(&hostname).await {
                tracing::warn!(%error, "could not reconcile host name");
            }
        }

        if jobs.has_changed().is_err() {
            return;
        }
        if jobs.has_changed().unwrap_or(false) {
            continue;
        }
        let active = summary.as_ref().map(|s| s.suffix.clone());
        if repair.is_some() && is_elevated {
            repaired_space.clone_from(&active);
        }
        let owning = is_elevated && (trust_cfg.auto_system_trust || repaired_space.is_some());
        let automatic =
            owning && active.is_some() && (trust_cfg.auto_system_trust || repaired_space == active);
        if !automatic {
            hosts_watch = None;
        }
        if owning
            && reconciled_space.as_ref() != Some(&active)
            && (retry_cleanup.is_none_or(|at| Instant::now() >= at) || repair.is_some())
        {
            let dir = trust_cfg.cert_dir.clone();
            let desired = if automatic { active.clone() } else { None };
            let unrecorded = managed.clone();
            let retired = tokio::task::spawn_blocking(move || {
                // Embedded or foreground operation can have no state directory.
                // Its in-process ownership still ends on leave or suffix change.
                if dir.as_os_str().is_empty() && mode != OsDns::Off {
                    for name in unrecorded {
                        if desired.as_ref() != Some(&name) {
                            let suffix = DnsSuffix::new(&name).map_err(std::io::Error::other)?;
                            current_adapter()
                                .sync_hosts(&suffix, &[])
                                .map_err(std::io::Error::other)?;
                        }
                    }
                }
                platform::departure::reconcile_with(
                    current_adapter(),
                    &dir,
                    desired.as_deref(),
                    mode != OsDns::Off,
                )?;
                if mode == OsDns::Off
                    && let Some(name) = desired
                {
                    let suffix = DnsSuffix::new(&name).map_err(std::io::Error::other)?;
                    current_adapter()
                        .remove_native_dns(&suffix)
                        .map_err(std::io::Error::other)?;
                }
                Ok(())
            })
            .await
            .map_err(std::io::Error::other)
            .and_then(|r| r);
            match retired {
                Ok(()) => {
                    if !automatic {
                        repaired_space = None;
                    }
                    managed.retain(|name| active.as_ref() == Some(name));
                    reconciled_space = Some(active.clone());
                    retry_cleanup = None;
                    trust_status.detail =
                        default_trust_detail(is_elevated, trust_cfg.auto_system_trust);
                }
                Err(err) => {
                    tracing::warn!(%err,"machine trust cleanup pending");
                    trust_status.detail = format!("Machine trust cleanup pending: {err}");
                    retry_cleanup = Some(Instant::now() + Duration::from_secs(30));
                    reconciled_space = None;
                }
            }
            if jobs.has_changed().unwrap_or(false) {
                continue;
            }
        }
        let audit = repair.is_some() || (automatic && Instant::now() >= audit_at);
        let mut repaired_root = false;
        let mut repaired_hosts = false;
        if let Some(space) = &summary
            && (automatic || repair.is_some())
            && is_elevated
        {
            if audit {
                audit_at = Instant::now() + DRIFT_INTERVAL;
                dns_sync.audit_now(true);
            }
            if space.has_web_root
                && let Some(pem) = certmesh_node.web_root_pem()
            {
                let digest = sha256_hex(pem.as_bytes());
                let key = (space.suffix.clone(), digest.clone());
                if audit && installed_root_key.as_ref() == Some(&key) {
                    let check = pem.clone();
                    if !tokio::task::spawn_blocking(move || platform::ca_bundle::installed(&check))
                        .await
                        .unwrap_or(false)
                    {
                        installed_root_key = None;
                    }
                }
                if installed_root_key.as_ref() != Some(&key) {
                    trust_status.web_root_installed = false;
                    trust_status.web_root_sha256 = None;
                    let suffix_owned = space.suffix.clone();
                    let cert_dir = trust_cfg.cert_dir.clone();
                    let pem_owned = pem.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let private;
                        let cert_dir = if cert_dir.as_os_str().is_empty() {
                            private = tempfile::tempdir()?;
                            private.path()
                        } else {
                            cert_dir.as_path()
                        };
                        let sha = platform::install_web_root_ca(
                            current_adapter(),
                            TrustScope::Machine,
                            &suffix_owned,
                            &pem_owned,
                            cert_dir,
                        )?;
                        if !platform::ca_bundle::installed(&pem_owned) {
                            return Err(platform::SystemTrustError::Unsupported(
                                "Web Root missing after OS import".into(),
                            ));
                        }
                        Ok(sha)
                    })
                    .await;
                    match res {
                        Ok(Ok(sha)) => {
                            repaired_root = true;
                            installed_root_key = Some(key);
                            trust_status.web_root_installed = true;
                            trust_status.web_root_scope = TrustScope::Machine.as_str().to_owned();
                            trust_status.web_root_sha256 = Some(sha);
                            trust_status.detail =
                                format!("Machine-wide Web Root CA trusted for *.{}", space.suffix);
                            println!(
                                "  Web Root CA installed machine-wide for *.{}",
                                space.suffix
                            );
                            kernel.record_activity(
                                "certmesh.web_root_installed",
                                space.suffix.clone(),
                                format!(
                                    "Installed name-constrained Web Root CA machine-wide for *.{}",
                                    space.suffix
                                ),
                            );
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(error = %err, "automatic machine-wide Web Root CA install failed");
                            trust_status.detail = format!("Web Root install failed: {err}");
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Web Root CA install task panicked");
                        }
                    }
                }
            } else {
                installed_root_key = None;
                trust_status.web_root_installed = false;
                trust_status.web_root_sha256 = None;
            }

            if jobs.has_changed().unwrap_or(true) {
                continue;
            }
            if mode != OsDns::Off && retry_cleanup.is_some() {
                // Never create a file-backed lease without its recovery receipt.
                trust_status.split_dns_configured = false;
                trust_status.split_dns_method = "retrying".into();
            } else if mode != OsDns::Off {
                let port = trust_cfg.dns_bind_port;
                let adapter = current_adapter();
                let hosts = adapter.managed_hosts_path();
                let previously_hosts = dns_sync.uses_hosts();
                let outcome = dns_sync
                    .reconcile(
                        space.suffix.clone(),
                        hosts_records,
                        hosts.clone(),
                        move |suffix| {
                            platform::select_dns(adapter, &DnsSuffix::new(suffix)?, port, mode)
                        },
                        move |suffix, records| {
                            adapter.sync_hosts(&DnsSuffix::new(suffix)?, records)
                        },
                    )
                    .await;
                if dns_sync.uses_hosts() {
                    managed.insert(space.suffix.clone());
                    if automatic {
                        hosts_watch.get_or_insert_default().arm(&hosts);
                        if !previously_hosts {
                            dns_sync.hosts_changed();
                        }
                    }
                } else {
                    hosts_watch = None;
                    if matches!(outcome, Some(Ok(_))) {
                        managed.remove(&space.suffix);
                    }
                }
                match outcome {
                    Some(Ok(method)) => {
                        if !trust_status.split_dns_configured {
                            println!(
                                "  OS split-DNS active for *.{} (via {method})",
                                space.suffix
                            );
                            kernel.record_activity(
                                "certmesh.split_dns_ready",
                                space.suffix.clone(),
                                format!(
                                    "Configured OS name resolution for *.{} via {method}",
                                    space.suffix
                                ),
                            );
                        }
                        repaired_hosts = dns_sync.repaired_hosts();
                        if repaired_hosts
                            && automatic
                            && !audit
                            && trust_status.split_dns_configured
                        {
                            tracing::info!(%method, "reconciled managed hosts entries");
                        }
                        trust_status.split_dns_configured = true;
                        if method == DnsMethod::CompetingDns.label() {
                            trust_status.detail="Competing global DNS= servers in resolved configuration. Keeping ephemeral hosts for this suffix.".into();
                        } else if method == DnsMethod::NrptUnavailable.label() {
                            trust_status.detail =
                                "NRPT unavailable. Keeping ephemeral hosts for this suffix.".into();
                        } else if trust_status.detail.starts_with("Competing global DNS=")
                            || trust_status.detail.starts_with("NRPT unavailable")
                            || trust_status.detail.starts_with("OS DNS update failed")
                        {
                            trust_status.detail = format!("OS name resolution via {method}");
                        }
                        trust_status.split_dns_method = method;
                    }
                    Some(Err(err)) => {
                        if trust_status.split_dns_method != "retrying" {
                            kernel.record_activity(
                                "certmesh.split_dns_retry",
                                space.suffix.clone(),
                                "OS name resolution update failed. Retrying in 15 seconds."
                                    .to_owned(),
                            );
                        }
                        trust_status.split_dns_configured = false;
                        trust_status.split_dns_method = "retrying".to_owned();
                        trust_status.detail = format!("OS DNS update failed: {err}");
                        tracing::warn!(error = %err, "automatic OS split-DNS sync failed");
                    }
                    None => {}
                }
            }
            if audit && trust_status.web_root_installed && trust_status.split_dns_configured {
                tracing::info!(suffix=%space.suffix, method=%trust_status.split_dns_method, repaired_root, repaired_hosts, "checked system trust and DNS");
            }
        } else if !automatic {
            installed_root_key = None;
            trust_status.web_root_installed = false;
            trust_status.web_root_scope = "none".into();
            trust_status.web_root_sha256 = None;
            dns_sync = dns_sync::DnsSync::default();
            trust_status.split_dns_configured = false;
            trust_status.split_dns_method = "none".to_owned();
        }

        if mode == OsDns::Off {
            trust_status.split_dns_configured = false;
            trust_status.split_dns_method = "off".into();
            if !trust_status.detail.contains("disabled by policy") {
                trust_status.detail.push_str(" OS DNS disabled by policy.");
            }
        }
        // A blocking OS operation may finish after the desired state changed.
        // Carry a pending repair forward until we have checked the latest job.
        if jobs.has_changed().unwrap_or(true) {
            continue;
        }
        if let Some(reply) = repair.take() {
            let mut report = trust_status.clone();
            if report.web_root_installed && report.split_dns_configured && !dns_sync.uses_hosts() {
                report.detail = format!(
                    "Web Root and native DNS verified ({})",
                    report.split_dns_method
                );
            } else if report.web_root_installed && report.split_dns_configured {
                report.detail = format!(
                    "Web Root {}, split DNS verified ({}), hosts fence {}",
                    if repaired_root {
                        "repaired"
                    } else {
                        "verified"
                    },
                    report.split_dns_method,
                    if repaired_hosts {
                        "repaired"
                    } else {
                        "verified"
                    }
                );
            } else if !report.split_dns_configured && mode != OsDns::Off {
                report.detail.push_str(" Split DNS could not be verified.");
            }
            let _ = reply.send(report);
        }
        let observed = Observed {
            applied,
            local_name: certmesh_node.local_name(),
            link: checked_link.clone(),
            posture: current_posture.clone(),
            trust: trust_status.clone(),
        };
        result.send_if_modified(|old| {
            if *old == observed {
                return false;
            }
            *old = observed;
            true
        });
        tokio::select! {
         changed=jobs.changed()=>if changed.is_err(){return},
         request=repairs.recv()=>match request {Some(reply)=>repair=Some(reply),None=>return},
         _=tokio::time::sleep_until(audit_at),if automatic=>{},
         _=tokio::time::sleep_until(retry_cleanup.unwrap_or(audit_at)), if retry_cleanup.is_some()=>{},
         _=async { if let Some(watcher) = &mut hosts_watch {watcher.changed().await} else {std::future::pending().await} }=>dns_sync.hosts_changed(),
         _=dns_sync.wake(),if automatic=>{},
         changed=async {
             match &mut model {
                 Some(machine) => machine.changed().await,
                 None => std::future::pending().await,
             }
         }=>if changed.is_ok() { hostname_at = Instant::now() } else { model = None },
         _=tokio::time::sleep_until(hostname_at),if model.is_some()=>{},
         _=tokio::time::sleep_until(posture_at), if trust_cfg.enable_door_advertisement=>{},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hostname_reconciles_without_door_advertisement() {
        let kernel = Kernel::new();
        let node = CertmeshNode::start(
            "127.0.0.1:0".parse().expect("loopback"),
            "pre-rename-test",
            kernel.clone(),
            None,
        )
        .expect("node");
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        let mut worker = Worker::start(
            node.clone(),
            kernel,
            SystemTrustConfig {
                watch_hostname: true,
                enable_door_advertisement: false,
                os_dns: OsDns::Off,
                ..Default::default()
            },
            Default::default(),
            rx,
        );
        worker.jobs.send_replace(Some(Desired {
            summary: None,
            link: None,
            hosts_records: vec![],
            trusted: vec![],
        }));
        let expected = platform::detect_local_hostname();
        tokio::time::timeout(
            Duration::from_secs(5),
            worker
                .result
                .wait_for(|r| r.local_name == expected && r.trust.split_dns_method == "off"),
        )
        .await
        .expect("rename")
        .expect("worker");
        worker.shutdown().await;
        node.shutdown().await;
    }

    #[tokio::test]
    async fn native_and_operator_hints_reconcile_the_same_observation_without_a_link() {
        use crate::kernel::machine::{Fact, Model};
        use std::sync::atomic::{AtomicBool, Ordering};

        let kernel = Kernel::new();
        let renamed = Arc::new(AtomicBool::new(false));
        let os = renamed.clone();
        let mut native = None;
        let model = kernel.machine_model(|| {
            Model::start(
                move || {
                    if os.load(Ordering::SeqCst) {
                        "renamed"
                    } else {
                        "original"
                    }
                    .into()
                },
                |wake| native = Some(wake),
            )
        });
        let node = CertmeshNode::start(
            "127.0.0.1:0".parse().unwrap(),
            "original",
            kernel.clone(),
            None,
        )
        .unwrap();
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        let mut worker = Worker::start(
            node.clone(),
            kernel.clone(),
            SystemTrustConfig {
                watch_hostname: true,
                enable_door_advertisement: false,
                os_dns: OsDns::Off,
                ..Default::default()
            },
            Default::default(),
            rx,
        );
        worker.jobs.send_replace(Some(Desired {
            summary: None,
            link: None,
            hosts_records: vec![],
            trusted: vec![],
        }));
        let wake = native.unwrap();
        for (step, name) in ["original", "renamed", "original"].into_iter().enumerate() {
            tokio::time::timeout(
                Duration::from_secs(4),
                worker
                    .result
                    .wait_for(|r| r.applied.is_some() && r.local_name == name),
            )
            .await
            .expect("reconcile before fallback")
            .expect("worker");
            assert_eq!(model.subscribe().borrow().hostname, name);
            if step == 1 {
                renamed.store(false, Ordering::SeqCst);
                assert!(model.invalidate(Fact::Hostname));
            } else if step == 0 {
                renamed.store(true, Ordering::SeqCst);
                wake.notify_one();
            }
        }
        worker.shutdown().await;
        node.shutdown().await;
    }

    #[tokio::test]
    async fn boot_and_shutdown_remove_only_receipted_fences() -> std::io::Result<()> {
        use crate::platform::common::sync_hosts_at;
        use std::fs;
        let dir = tempfile::tempdir()?;
        let hosts = dir.path().join("hosts");
        let original = "127.0.0.1 localhost\r\n# keep this\r\n";
        fs::write(&hosts, original)?;
        fs::write(dir.path().join("managed-dns"), "internal")?;
        let anchor = dir.path().join("koi-web-root-internal.crt");
        fs::write(&anchor, "untouched")?;
        let output = hosts.clone();
        let mut strip = move |zone: &DnsSuffix| {
            sync_hosts_at(&output, zone, &[])?;
            Ok(())
        };
        let publish = |n| {
            sync_hosts_at(
                &hosts,
                "internal",
                &[("peer.internal".into(), IpAddr::from([192, 0, 2, n]))],
            )
        };
        assert!(publish(1)?);
        platform::departure::recover(dir.path(), &mut strip)?;
        assert_eq!(fs::read_to_string(&hosts)?, original);
        assert!(publish(2)?);
        let worker = Worker::spawn(
            Observed {
                applied: None,
                local_name: "test".into(),
                link: None,
                posture: NetworkPosture::unknown(),
                trust: Default::default(),
            },
            Default::default(),
            |mut jobs, _| async move {
                assert!(jobs.changed().await.is_err());
                BTreeSet::from(["internal".into()])
            },
            strip,
        );
        worker.shutdown().await;
        assert_eq!(fs::read_to_string(hosts)?, original);
        assert_eq!(fs::read_to_string(anchor)?, "untouched");
        assert!(dir.path().join("managed-dns").exists());
        Ok(())
    }
}

//! One serialized OS writer per handle. A watch retains only the latest
//! desired snapshot while a command is blocked or an older worker drains.
use super::*;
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
    // Name-only changes must wake the coordinator even on an unchanged LAN.
    pub local_name: String,
    pub link: Option<crate::kernel::lan::Link>,
    pub posture: NetworkPosture,
    pub trust: SystemTrustStatus,
}

pub(super) type Repair = tokio::sync::oneshot::Sender<SystemTrustStatus>;
pub(super) const DRIFT_INTERVAL: Duration = Duration::from_secs(6 * 3600);

pub(super) struct Worker {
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
        let (jobs, rx) = watch::channel(None);
        let (tx, result) = watch::channel(Observed {
            local_name: certmesh_node.local_name(),
            link: None,
            posture: NetworkPosture::unknown(),
            trust: SystemTrustStatus {
                auto_trust_enabled: trust_cfg.auto_system_trust,
                ..Default::default()
            },
        });
        tokio::spawn(async move {
            // Re-arming cancels the coordinator but cannot interrupt a subprocess.
            // Wait here, never on the SNI path, for its last write to complete.
            let _exclusive = gate.lock().await;
            run(certmesh_node, kernel, trust_cfg, rx, tx, repairs).await;
        });
        Self { jobs, result }
    }
}
async fn run(
    certmesh_node: Arc<CertmeshNode>,
    kernel: Arc<Kernel>,
    trust_cfg: SystemTrustConfig,
    mut jobs: watch::Receiver<Option<Desired>>,
    result: watch::Sender<Observed>,
    mut repairs: tokio::sync::mpsc::Receiver<Repair>,
) {
    let is_elevated = tokio::task::spawn_blocking(is_process_elevated)
        .await
        .unwrap_or_default();
    let mut installed_root_key = None;
    let mut reconciled_space: Option<Option<String>> = None;
    let mut retry_cleanup = None;
    let mut audit_at = Instant::now() + DRIFT_INTERVAL;
    let mut repair: Option<Repair> = None;
    let mut dns_sync = dns_sync::DnsSync::default();
    let mut hosts_watch = dns_sync::HostsWatch::default();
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
        let Some(Desired {
            link: selected,
            summary,
            hosts_records,
            trusted,
        }) = jobs.borrow_and_update().clone()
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
            // Detect live OS hostname changes (e.g. `hostnamectl set-hostname`) and
            // reconcile with the active Certmesh roster & name-constrained cert authority.
            if let Ok(live_host) =
                tokio::task::spawn_blocking(platform::detect_local_hostname).await
                && let Err(error) = certmesh_node.reconcile_os_hostname(&live_host).await
            {
                tracing::warn!(%error, "could not reconcile host name");
            }
        }

        if jobs.has_changed().is_err() {
            return;
        }
        if jobs.has_changed().unwrap_or(false) {
            continue;
        }
        let automatic = trust_cfg.auto_system_trust && is_elevated && summary.is_some();
        if !automatic {
            hosts_watch = dns_sync::HostsWatch::default();
        }
        let active = summary.as_ref().map(|s| s.suffix.clone());
        if trust_cfg.auto_system_trust
            && is_elevated
            && reconciled_space.as_ref() != Some(&active)
            && (retry_cleanup.is_none_or(|at| Instant::now() >= at) || repair.is_some())
        {
            let dir = trust_cfg.cert_dir.clone();
            let desired = active.clone();
            let retired = tokio::task::spawn_blocking(move || {
                platform::departure::reconcile(&dir, desired.as_deref())
            })
            .await
            .map_err(std::io::Error::other)
            .and_then(|r| r);
            match retired {
                Ok(()) => {
                    reconciled_space = Some(active);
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
                dns_sync.audit_now(trust_cfg.dns_bind_port == Some(53));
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

            let port = trust_cfg.dns_bind_port;
            let adapter = current_adapter();
            let hosts = adapter.managed_hosts_path();
            if automatic {
                // Subscribe before reading so a concurrent activation queues a recheck.
                hosts_watch.arm(&hosts);
            }
            match dns_sync
                .reconcile(
                    space.suffix.clone(),
                    hosts_records,
                    hosts,
                    move |suffix, records| platform::sync_split_dns(adapter, suffix, port, records),
                )
                .await
            {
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
                    if repaired_hosts && automatic && !audit && trust_status.split_dns_configured {
                        tracing::info!(%method, "reconciled managed hosts entries");
                    }
                    trust_status.split_dns_configured = true;
                    trust_status.split_dns_method = method;
                }
                Some(Err(err)) => {
                    if trust_status.split_dns_method != "retrying" {
                        kernel.record_activity(
                            "certmesh.split_dns_retry",
                            space.suffix.clone(),
                            "OS name resolution update failed. Retrying in 15 seconds.".to_owned(),
                        );
                    }
                    trust_status.split_dns_configured = false;
                    trust_status.split_dns_method = "retrying".to_owned();
                    tracing::warn!(error = %err, "automatic OS split-DNS sync failed");
                }
                None => {}
            }
            if audit && trust_status.web_root_installed && trust_status.split_dns_configured {
                tracing::info!(suffix=%space.suffix, method=%trust_status.split_dns_method, repaired_root, repaired_hosts, "checked system trust and DNS");
            }
        } else if summary.is_none() || !is_elevated {
            installed_root_key = None;
            trust_status.web_root_installed = false;
            trust_status.web_root_scope = "none".into();
            trust_status.web_root_sha256 = None;
            dns_sync = dns_sync::DnsSync::default();
            trust_status.split_dns_configured = false;
            trust_status.split_dns_method = "none".to_owned();
        }

        if let Some(reply) = repair.take() {
            let mut report = trust_status.clone();
            if report.web_root_installed && report.split_dns_configured {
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
            } else if !report.split_dns_configured {
                report.detail.push_str(" Split DNS could not be verified.");
            }
            let _ = reply.send(report);
        }
        let observed = Observed {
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
         _=hosts_watch.changed(),if automatic=>dns_sync.hosts_changed(),
         _=dns_sync.wake(),if automatic=>{},
         _=tokio::time::sleep_until(posture_at), if trust_cfg.enable_door_advertisement=>{},
        }
    }
}

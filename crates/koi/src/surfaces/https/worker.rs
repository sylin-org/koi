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
    pub link: Option<crate::kernel::lan::Link>,
    pub posture: NetworkPosture,
    pub trust: SystemTrustStatus,
}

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
    ) -> Self {
        let (jobs, rx) = watch::channel(None);
        let (tx, result) = watch::channel(Observed {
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
            run(certmesh_node, kernel, trust_cfg, rx, tx).await;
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
) {
    let is_elevated = tokio::task::spawn_blocking(is_process_elevated)
        .await
        .unwrap_or_default();
    let mut installed_root_key = None;
    let mut dns_sync = dns_sync::DnsSync::default();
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
        if checked_link != selected {
            dns_sync.link_changed();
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
            {
                let _ = certmesh_node.reconcile_os_hostname(&live_host).await;
            }
        }

        if jobs.has_changed().is_err() {
            return;
        }
        if jobs.has_changed().unwrap_or(false) {
            continue;
        }
        // Automatic machine-wide Web Root CA & OS split-DNS integration when running
        // elevated (Administrator/SYSTEM/root) with auto_system_trust enabled.
        if let Some(space) = &summary
            && trust_cfg.auto_system_trust
            && is_elevated
        {
            if space.has_web_root
                && let Some(pem) = certmesh_node.web_root_pem()
            {
                let digest = sha256_hex(pem.as_bytes());
                let key = (space.suffix.clone(), digest.clone());
                if installed_root_key.as_ref() != Some(&key) {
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
                        platform::install_web_root_ca(
                            current_adapter(),
                            TrustScope::Machine,
                            &suffix_owned,
                            &pem_owned,
                            cert_dir,
                        )
                    })
                    .await;
                    match res {
                        Ok(Ok(sha)) => {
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
            }

            let port = trust_cfg.dns_bind_port;
            let adapter = current_adapter();
            match dns_sync
                .reconcile(
                    space.suffix.clone(),
                    hosts_records,
                    adapter.managed_hosts_path(),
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
        } else {
            dns_sync = dns_sync::DnsSync::default();
            trust_status.split_dns_configured = false;
            trust_status.split_dns_method = "none".to_owned();
        }

        let observed = Observed {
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
         _=dns_sync.wake()=>{},
         _=tokio::time::sleep_until(posture_at), if trust_cfg.enable_door_advertisement=>{},
        }
    }
}

//! runit Linux platform adapter (Void Linux, Artix runit, Chimera/runit setups).
//!
//! Wraps [`LinuxDefaultAdapter`] and overrides ONLY the service lifecycle
//! (`plan_install`, `apply_install_impl`, `apply_uninstall_impl`) to generate
//! and manage an idiomatic `/etc/sv/koi/run` service directory enabled via
//! `/var/service/koi -> /etc/sv/koi` and `sv(8)`.
//!
//! CA trust (`update-ca-certificates`), hosts/split-DNS, firewall, network
//! posture (`/proc/net/*`), and container bridge discovery are inherited
//! directly from [`LinuxDefaultAdapter`] with zero duplication.

use crate::platform::PlatformAdapter;
use crate::platform::common::system_command;
use crate::platform::common::{
    HostProbe, InstallApplyReport, SystemTrustError, TrustScope, same_path,
    set_executable_permissions,
};
use crate::platform::install::{
    InstallPlan, InstallScope, TargetOs, machine_scope_notes, user_scope_notes,
};
use crate::platform::linux::LinuxDefaultAdapter;
use crate::platform::network_posture::NetworkPosture;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

const RUNIT_SERVICE_DIR: &str = "/etc/sv/koi";
const RUNIT_ENABLED_LINK: &str = "/var/service/koi";

/// Archetype override for non-systemd Linux hosts running `runit`.
#[derive(Clone, Debug)]
pub struct RunitLinuxAdapter {
    base: LinuxDefaultAdapter,
}

impl RunitLinuxAdapter {
    pub fn new(probe: HostProbe) -> Self {
        Self {
            base: LinuxDefaultAdapter::new(probe),
        }
    }
}

/// Pure helper rendering an executable runit `/etc/sv/koi/run` supervision script.
pub fn render_runit_run_script(
    binary_path: &str,
    data_dir: &str,
    relaxed_onboarding: bool,
) -> String {
    let onboarding_flag = if relaxed_onboarding {
        " --onboarding relaxed"
    } else {
        ""
    };
    format!(
        "#!/bin/sh\n\
         # Managed by Koi (ADR-049)\n\
         exec 2>&1\n\
         exec {binary_path} serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:53 --data-dir {data_dir} --auto-system-trust{onboarding_flag}\n"
    )
}

impl PlatformAdapter for RunitLinuxAdapter {
    fn id(&self) -> &'static str {
        "linux-runit"
    }

    fn summary(&self) -> String {
        format!(
            "{} (runit · ca:{} · fw:{} · dns:hosts)",
            self.base.probe.pretty_name,
            self.base.probe.ca_store.as_str(),
            self.base.probe.firewall.as_str(),
        )
    }

    fn target_os(&self) -> TargetOs {
        TargetOs::Linux
    }

    fn machine_binary_path(&self) -> PathBuf {
        self.base.machine_binary_path()
    }

    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan {
        match scope {
            InstallScope::Machine => {
                let bin = self.machine_binary_path().display().to_string();
                let data = self.base.machine_data_dir().display().to_string();
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    service_name: "koi (runit)".into(),
                    binary_path: bin.clone(),
                    data_dir: data.clone(),
                    certmesh_enabled: true,
                    requires_elevation: true,
                    unit_or_task_preview: render_runit_run_script(&bin, &data, relaxed_onboarding),
                    notes: machine_scope_notes(),
                }
            }
            InstallScope::User => {
                let bin = "~/.local/bin/koi".to_owned();
                let data = "~/.local/share/koi".to_owned();
                let mut notes = user_scope_notes();
                notes.push(
                    "runit has no per-user system supervisor; run `koi serve --data-dir ~/.local/share/koi --no-certmesh` in your session or install whole-machine with `sudo koi install --machine --apply`."
                        .into(),
                );
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    service_name: "koi (user session)".into(),
                    binary_path: bin.clone(),
                    data_dir: data.clone(),
                    certmesh_enabled: false,
                    requires_elevation: false,
                    unit_or_task_preview: format!(
                        "{bin} serve --bind 127.0.0.1:5641 --data-dir {data} --no-certmesh"
                    ),
                    notes,
                }
            }
        }
    }

    fn detect_network_posture(
        &self,
        link: &crate::kernel::LanLink,
        trusted_fingerprints: &[String],
    ) -> NetworkPosture {
        self.base.detect_network_posture(link, trusted_fingerprints)
    }

    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        self.base.install_web_root_cert(scope, suffix, cert_path)
    }

    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        self.base.remove_web_root_cert(scope, suffix)
    }

    fn sync_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<String, SystemTrustError> {
        self.base
            .sync_split_dns_impl(suffix, dns_bind_port, host_records)
    }

    fn remove_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        self.base.remove_split_dns_impl(suffix)
    }

    fn apply_install_impl(
        &self,
        scope: InstallScope,
        source_binary: &Path,
        relaxed_onboarding: bool,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        let mut steps = Vec::new();
        match scope {
            InstallScope::Machine => {
                let dest_bin = self.machine_binary_path();
                let data_dir = self.base.machine_data_dir();
                if let Some(parent) = dest_bin.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::create_dir_all(&data_dir)?;

                // Stop any existing runit-managed instance cleanly before replacing the binary.
                if Path::new(RUNIT_ENABLED_LINK).try_exists()? {
                    crate::platform::common::run_checked(
                        system_command("sv").args(["down", "koi"]),
                        "sv",
                    )?;
                }
                if !same_path(source_binary, &dest_bin) {
                    fs::copy(source_binary, &dest_bin)?;
                    set_executable_permissions(&dest_bin)?;
                    steps.push(format!("Installed binary to {}", dest_bin.display()));
                }

                let sv_dir = Path::new(RUNIT_SERVICE_DIR);
                fs::create_dir_all(sv_dir)?;
                let run_path = sv_dir.join("run");
                let script = render_runit_run_script(
                    &dest_bin.display().to_string(),
                    &data_dir.display().to_string(),
                    relaxed_onboarding,
                );
                fs::write(&run_path, script.as_bytes())?;
                set_executable_permissions(&run_path)?;
                steps.push(format!("Wrote runit script {}", run_path.display()));

                let enabled_link = Path::new(RUNIT_ENABLED_LINK);
                if !enabled_link.exists() && enabled_link.symlink_metadata().is_err() {
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(sv_dir, enabled_link)?;
                    steps.push(format!(
                        "Enabled runit service {} -> {}",
                        enabled_link.display(),
                        sv_dir.display()
                    ));
                }

                // Wait briefly for runsvdir to discover the new symlink, then ensure service is up.
                for _ in 0..12 {
                    if sv_dir.join("supervise").is_dir() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                crate::platform::common::run_checked(
                    system_command("sv").args(["up", "koi"]),
                    "sv",
                )?;
                steps.push("Started runit service `koi`".to_owned());

                let fw = self.base.configure_firewall()?;
                steps.push(format!("Firewall: {fw}"));
                Ok(InstallApplyReport {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    installed_binary: dest_bin.display().to_string(),
                    data_dir: data_dir.display().to_string(),
                    service_name: "koi (runit)".into(),
                    steps,
                })
            }
            InstallScope::User => {
                let home = crate::platform::common::user_directory("HOME")?;
                let dest_bin = home.join(".local/bin/koi");
                let data_dir = home.join(".local/share/koi");
                if let Some(parent) = dest_bin.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::create_dir_all(&data_dir)?;
                if !same_path(source_binary, &dest_bin) {
                    fs::copy(source_binary, &dest_bin)?;
                    set_executable_permissions(&dest_bin)?;
                    steps.push(format!("Installed user binary to {}", dest_bin.display()));
                }
                steps.push(
                    "Start manually with `koi serve --bind 127.0.0.1:5641 --data-dir ~/.local/share/koi --no-certmesh`."
                        .into(),
                );
                Ok(InstallApplyReport {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    installed_binary: dest_bin.display().to_string(),
                    data_dir: data_dir.display().to_string(),
                    service_name: "koi (user session)".into(),
                    steps,
                })
            }
        }
    }

    fn apply_uninstall_impl(&self, scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
        let mut steps = Vec::new();
        match scope {
            InstallScope::Machine => {
                if Path::new(RUNIT_ENABLED_LINK).try_exists()? {
                    crate::platform::common::run_checked(
                        system_command("sv").args(["down", "koi"]),
                        "sv",
                    )?;
                }
                let enabled_link = Path::new(RUNIT_ENABLED_LINK);
                if enabled_link.is_symlink() {
                    crate::platform::common::remove_if_present(enabled_link)?;
                    steps.push(format!(
                        "Removed runit service link {}",
                        enabled_link.display()
                    ));
                }
                let sv_dir = Path::new(RUNIT_SERVICE_DIR);
                if sv_dir.exists() {
                    fs::remove_dir_all(sv_dir)?;
                    steps.push(format!("Removed runit service dir {}", sv_dir.display()));
                }
                self.base.remove_firewall(&mut steps);
                let dest_bin = self.machine_binary_path();
                if dest_bin.try_exists()? {
                    crate::platform::common::remove_if_present(&dest_bin)?;
                    steps.push(format!("Removed binary {}", dest_bin.display()));
                }
            }
            InstallScope::User => {
                let home = crate::platform::common::user_directory("HOME")?;
                let dest_bin = home.join(".local/bin/koi");
                if dest_bin.try_exists()? {
                    crate::platform::common::remove_if_present(&dest_bin)?;
                    steps.push(format!("Removed user binary {}", dest_bin.display()));
                }
            }
        }
        Ok(steps)
    }

    fn discover_container_bridges(&self) -> Vec<(String, Ipv4Addr)> {
        self.base.discover_container_bridges()
    }

    fn ensure_container_bridge_firewall_rule(
        &self,
        iface: &str,
        port: u16,
    ) -> Result<(), SystemTrustError> {
        self.base.ensure_container_bridge_firewall_rule(iface, port)
    }
}

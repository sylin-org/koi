//! OpenRC Linux platform adapter (Alpine Linux, Gentoo, Artix, Devuan).
//!
//! Wraps [`LinuxDefaultAdapter`] and overrides ONLY the service lifecycle
//! (`plan_install`, `apply_install_impl`, `apply_uninstall_impl`) to generate
//! and manage an idiomatic `/etc/init.d/koi` `supervise-daemon` script via
//! `rc-update` and `rc-service`.
//!
//! CA trust (`update-ca-certificates`), hosts/split-DNS, firewall, network
//! posture (`/proc/net/*`), and container bridge discovery are inherited
//! directly from [`LinuxDefaultAdapter`] with zero duplication.

use crate::platform::PlatformAdapter;
use crate::platform::common::system_command;
use crate::platform::common::{
    HostProbe, InstallApplyReport, SystemTrustError, TrustScope, run_checked, same_path,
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

/// Archetype override for non-systemd Linux hosts running OpenRC.
#[derive(Clone, Debug)]
pub struct OpenRcLinuxAdapter {
    base: LinuxDefaultAdapter,
}

impl OpenRcLinuxAdapter {
    pub fn new(probe: HostProbe) -> Self {
        Self {
            base: LinuxDefaultAdapter::new(probe),
        }
    }
}

/// Pure helper rendering an OpenRC `supervise-daemon` init script for `/etc/init.d/koi`.
pub fn render_openrc_service_script(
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
        "#!/sbin/openrc-run\n\
         # Managed by Koi (ADR-049)\n\n\
         name=\"koi\"\n\
         description=\"Koi whole-machine local-network daemon (ADR-049)\"\n\
         supervisor=\"supervise-daemon\"\n\
         command=\"{binary_path}\"\n\
         command_args=\"serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:53 --data-dir {data_dir} --auto-system-trust{onboarding_flag}\"\n\
         output_log=\"/var/log/koi.log\"\n\
         error_log=\"/var/log/koi.log\"\n\
         respawn_delay=3\n\n\
         depend() {{\n\
             need net\n\
             after firewall\n\
         }}\n"
    )
}

impl PlatformAdapter for OpenRcLinuxAdapter {
    fn id(&self) -> &'static str {
        "linux-openrc"
    }

    fn summary(&self) -> String {
        format!(
            "{} (openrc · ca:{} · fw:{} · dns:hosts)",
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
                    service_name: "koi (OpenRC)".into(),
                    binary_path: bin.clone(),
                    data_dir: data.clone(),
                    certmesh_enabled: true,
                    requires_elevation: true,
                    unit_or_task_preview: render_openrc_service_script(
                        &bin,
                        &data,
                        relaxed_onboarding,
                    ),
                    notes: machine_scope_notes(),
                }
            }
            InstallScope::User => {
                let bin = "~/.local/bin/koi".to_owned();
                let data = "~/.local/share/koi".to_owned();
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    service_name: "koi (user process)".into(),
                    binary_path: bin.clone(),
                    data_dir: data.clone(),
                    certmesh_enabled: false,
                    requires_elevation: false,
                    unit_or_task_preview: format!(
                        "{bin} serve --bind 127.0.0.1:5641 --data-dir {data} --no-certmesh"
                    ),
                    notes: user_scope_notes(),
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
                // Stop any running OpenRC `koi` service before replacing the binary.
                if Path::new("/etc/init.d/koi").try_exists()? {
                    crate::platform::common::run_checked(
                        system_command("rc-service").args(["koi", "stop"]),
                        "rc-service",
                    )?;
                }
                if !same_path(source_binary, &dest_bin) {
                    fs::copy(source_binary, &dest_bin)?;
                    set_executable_permissions(&dest_bin)?;
                    steps.push(format!("Installed binary to {}", dest_bin.display()));
                }
                let init_path = Path::new("/etc/init.d/koi");
                let script = render_openrc_service_script(
                    &dest_bin.display().to_string(),
                    &data_dir.display().to_string(),
                    relaxed_onboarding,
                );
                fs::write(init_path, script)?;
                set_executable_permissions(init_path)?;
                steps.push("Wrote /etc/init.d/koi (OpenRC supervise-daemon)".into());
                steps.push(self.base.configure_firewall()?);
                run_checked(
                    system_command("rc-update").args(["add", "koi", "default"]),
                    "rc-update add koi default",
                )?;
                run_checked(
                    system_command("rc-service").args(["koi", "start"]),
                    "rc-service koi start",
                )?;
                steps.push("Enabled and started OpenRC service `koi` (default runlevel)".into());
                Ok(InstallApplyReport {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    installed_binary: dest_bin.display().to_string(),
                    data_dir: data_dir.display().to_string(),
                    service_name: "koi".into(),
                    steps,
                })
            }
            InstallScope::User => {
                let home = crate::platform::common::user_directory("HOME")?;
                let bin_dir = home.join(".local/bin");
                let dest_bin = bin_dir.join("koi");
                let data_dir = home.join(".local/share/koi");
                fs::create_dir_all(&bin_dir)?;
                fs::create_dir_all(&data_dir)?;
                if !same_path(source_binary, &dest_bin) {
                    fs::copy(source_binary, &dest_bin)?;
                    set_executable_permissions(&dest_bin)?;
                    steps.push(format!("Installed binary to {}", dest_bin.display()));
                }
                steps.push(format!(
                    "OpenRC has no user supervisor; launch with: {} serve --data-dir {}",
                    dest_bin.display(),
                    data_dir.display()
                ));
                Ok(InstallApplyReport {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    installed_binary: dest_bin.display().to_string(),
                    data_dir: data_dir.display().to_string(),
                    service_name: "koi".into(),
                    steps,
                })
            }
        }
    }

    fn apply_uninstall_impl(&self, scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
        let mut steps = Vec::new();
        if scope == InstallScope::Machine {
            if Path::new("/etc/init.d/koi").try_exists()? {
                crate::platform::common::run_checked(
                    system_command("rc-service").args(["koi", "stop"]),
                    "rc-service",
                )?;
            }
            crate::platform::common::run_checked(
                system_command("rc-update").args(["del", "koi", "default"]),
                "rc-update",
            )?;
            crate::platform::common::remove_if_present("/etc/init.d/koi")?;
            steps.push("Stopped and removed OpenRC service `/etc/init.d/koi`".into());
            self.base.remove_firewall(&mut steps);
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

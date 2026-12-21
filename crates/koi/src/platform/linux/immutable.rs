//! Immutable / Atomic Linux platform adapter (Bluefin, Bazzite, Aurora, Fedora
//! Silverblue/Kinoite, openSUSE MicroOS/Aeon, SteamOS).
//!
//! Wraps [`LinuxDefaultAdapter`] and overrides ONLY the three things that genuinely
//! differ on immutable/atomic Linux hosts:
//! 1. **Writable binary path selection**: uses `/usr/local/bin/koi` when writable
//!    (e.g. Bluefin's `/usr/local -> ../var/usrlocal`), otherwise falls back cleanly
//!    to `/opt/koi/bin/koi` or `/var/lib/koi/bin/koi` without touching read-only `/usr`.
//! 2. **SELinux context restoration**: runs `restorecon -F <path>` on installed
//!    binaries, systemd units, CA anchors, and `resolved.conf.d` drop-ins whenever
//!    SELinux is `Enforcing` (preventing `systemd 203/EXEC` denials).
//! 3. **Rootless Podman socket discovery**: discovers `/run/user/*/podman/podman.sock`
//!    so the whole-machine daemon also sees rootless desktop Podman containers.

use crate::platform::PlatformAdapter;
use crate::platform::common::{
    HostProbe, InstallApplyReport, SystemTrustError, TrustScope,
};
use crate::platform::install::{InstallPlan, InstallScope, TargetOs};
use crate::platform::linux::LinuxDefaultAdapter;
use crate::platform::network_posture::NetworkPosture;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Archetype override for immutable / atomic Linux systems.
#[derive(Clone, Debug)]
pub struct ImmutableLinuxAdapter {
    base: LinuxDefaultAdapter,
}

impl ImmutableLinuxAdapter {
    pub fn new(probe: HostProbe) -> Self {
        Self {
            base: LinuxDefaultAdapter::new(probe),
        }
    }

    /// Pure writable-path selector for immutable Linux hosts.
    pub fn select_machine_binary_path(probe: &HostProbe) -> PathBuf {
        if probe.usr_local_writable {
            PathBuf::from("/usr/local/bin/koi")
        } else if probe.opt_writable {
            PathBuf::from("/opt/koi/bin/koi")
        } else {
            PathBuf::from("/var/lib/koi/bin/koi")
        }
    }

    fn finalize_path(&self, path: &Path) {
        if self.base.probe.selinux_enforcing {
            let _ = Command::new("restorecon").args(["-F"]).arg(path).output();
        }
    }
}

impl PlatformAdapter for ImmutableLinuxAdapter {
    fn id(&self) -> &'static str {
        "linux-immutable"
    }

    fn summary(&self) -> String {
        let mut traits = Vec::new();
        if self.base.probe.is_ostree_booted {
            traits.push("ostree");
        } else {
            traits.push("immutable");
        }
        if self.base.probe.selinux_enforcing {
            traits.push("SELinux enforcing");
        }
        format!(
            "{} [{} · ca:{} · fw:{} · dns:{}]",
            self.base.probe.pretty_name,
            traits.join(" · "),
            self.base.probe.ca_store.as_str(),
            self.base.probe.firewall.as_str(),
            if self.base.probe.has_systemd_resolved {
                "systemd-resolved"
            } else {
                "hosts"
            }
        )
    }

    fn target_os(&self) -> TargetOs {
        TargetOs::Linux
    }

    fn machine_binary_path(&self) -> PathBuf {
        Self::select_machine_binary_path(&self.base.probe)
    }

    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan {
        let mut plan = self.base.plan_install_for(
            self.id(),
            scope,
            &self.machine_binary_path(),
            relaxed_onboarding,
        );
        if scope == InstallScope::Machine && self.base.probe.selinux_enforcing {
            plan.notes
                .push("Restores SELinux file contexts (`restorecon -F`) automatically.".into());
        }
        plan
    }

    fn detect_network_posture(&self, trusted_fingerprints: &[String]) -> NetworkPosture {
        self.base.detect_network_posture(trusted_fingerprints)
    }

    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &str,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        self.base
            .install_web_root_with_hook(scope, suffix, cert_path, |p| self.finalize_path(p))
    }

    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &str,
    ) -> Result<(), SystemTrustError> {
        self.base.remove_web_root_cert(scope, suffix)
    }

    fn sync_split_dns_impl(
        &self,
        suffix: &str,
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<String, SystemTrustError> {
        self.base
            .sync_split_dns_with_hook(suffix, dns_bind_port, host_records, |p| {
                self.finalize_path(p)
            })
    }

    fn remove_split_dns_impl(&self, suffix: &str) -> Result<(), SystemTrustError> {
        self.base.remove_split_dns_impl(suffix)
    }

    fn apply_install_impl(
        &self,
        scope: InstallScope,
        source_binary: &Path,
        relaxed_onboarding: bool,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        let dest_bin = self.machine_binary_path();
        let data_dir = self.base.machine_data_dir();
        let mut report = self.base.apply_install_with_hooks(
            self.id(),
            scope,
            source_binary,
            dest_bin,
            data_dir,
            relaxed_onboarding,
            |p| self.finalize_path(p),
        )?;
        if self.base.probe.selinux_enforcing {
            report
                .steps
                .push("Restored SELinux file contexts (`restorecon -F`)".into());
        }
        Ok(report)
    }

    fn apply_uninstall_impl(&self, scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
        self.base.apply_uninstall_impl(scope)
    }

    fn discover_container_bridges(&self) -> Vec<(String, Ipv4Addr)> {
        self.base.discover_container_bridges()
    }

    fn ensure_container_bridge_firewall_rule(&self, iface: &str, port: u16) {
        self.base.ensure_container_bridge_firewall_rule(iface, port);
    }

    fn extra_oci_unix_sockets(&self) -> Vec<(String, PathBuf)> {
        let mut found = Vec::new();
        let Ok(entries) = fs::read_dir("/run/user") else {
            return found;
        };
        for entry in entries.flatten() {
            let sock = entry.path().join("podman/podman.sock");
            if sock.exists() {
                found.push(("podman".to_owned(), sock));
            }
        }
        found
    }
}

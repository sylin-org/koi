//! Immutable / Atomic Linux platform adapter (Bluefin, Bazzite, Aurora, Fedora
//! Silverblue/Kinoite, openSUSE MicroOS/Aeon, SteamOS).
//!
//! Wraps [`LinuxDefaultAdapter`] and overrides only the two things that genuinely
//! differ on immutable/atomic Linux hosts:
//! 1. **Writable binary path selection**: uses `/usr/local/bin/koi` when writable
//!    (e.g. Bluefin's `/usr/local -> ../var/usrlocal`), otherwise falls back cleanly
//!    to `/opt/koi/bin/koi` or `/var/lib/koi/bin/koi` without touching read-only `/usr`.
//! 2. **SELinux context restoration**: runs `restorecon -F <path>` on installed
//!    binaries, systemd units, CA anchors, and `resolved.conf.d` drop-ins whenever
//!    SELinux is `Enforcing` (preventing `systemd 203/EXEC` denials).

use crate::platform::PlatformAdapter;
use crate::platform::common::system_command;
use crate::platform::common::{HostProbe, InstallApplyReport, SystemTrustError, TrustScope};
use crate::platform::install::{InstallPlan, InstallScope, TargetOs};
use crate::platform::linux::LinuxDefaultAdapter;
use crate::platform::network_posture::NetworkPosture;

use std::path::{Path, PathBuf};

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
        // The SteamOS image may report rw via findmnt despite btrfs
        // subvolume protection. Only the /opt offload is persistent here.
        if probe.distro_id.eq_ignore_ascii_case("steamos") {
            return PathBuf::from("/opt/koi/bin/koi");
        }
        if probe.usr_local_writable {
            PathBuf::from("/usr/local/bin/koi")
        } else if probe.opt_writable {
            PathBuf::from("/opt/koi/bin/koi")
        } else {
            PathBuf::from("/var/lib/koi/bin/koi")
        }
    }

    fn finalize_path(&self, path: &Path) -> Result<(), SystemTrustError> {
        if self.base.probe.selinux_enforcing {
            crate::platform::common::run_checked(
                system_command("restorecon").arg("-F").arg(path),
                "restorecon",
            )?;
        }
        Ok(())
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
        let selected = Self::select_machine_binary_path(&self.base.probe);
        deployment_path(selected, |path| std::fs::read_link(path).ok())
    }

    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan {
        let mut plan = self.base.plan_install_for(
            self.id(),
            scope,
            &self.machine_binary_path(),
            relaxed_onboarding,
        );
        if scope == InstallScope::Machine
            && self.base.probe.distro_id.eq_ignore_ascii_case("steamos")
        {
            plan.notes.push(
                "SteamOS uses persistent /opt, a login PATH and an atomic update keep list.".into(),
            );
        }
        if scope == InstallScope::Machine && self.base.probe.selinux_enforcing {
            plan.notes
                .push("Restores SELinux file contexts (`restorecon -F`) automatically.".into());
        }
        plan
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
        self.base
            .install_web_root_with_hook(scope, suffix, cert_path, |p| self.finalize_path(p))
    }

    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        self.base.remove_web_root_cert(scope, suffix)
    }

    fn retire_anchor(
        &self,
        suffix: &crate::platform::DnsSuffix,
        expected: &std::path::Path,
    ) -> Result<(), SystemTrustError> {
        self.base.retire_anchor(suffix, expected)
    }
    fn native_dns(
        &self,
        suffix: &crate::platform::DnsSuffix,
        port: u16,
    ) -> Result<crate::platform::DnsMethod, SystemTrustError> {
        self.base
            .sync_split_dns_with_hook(suffix, port, |p| self.finalize_path(p))
    }

    fn remove_native_dns(
        &self,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        self.base.remove_native_dns(suffix)
    }

    fn installer(&self) -> crate::platform::lifecycle::Installer {
        use crate::platform::lifecycle::Installer;
        Installer::Immutable
    }
    fn apply_install_impl(
        &self,
        resolved: &crate::platform::lifecycle::Resolved,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        #[cfg(target_os = "linux")]
        if resolved.plan.scope == InstallScope::Machine
            && self.base.probe.distro_id.eq_ignore_ascii_case("steamos")
        {
            if resolved.plan.binary_path != super::steamos::BIN {
                return Err(std::io::Error::other(
                    "SteamOS requires the standalone /opt installation",
                )
                .into());
            }
            super::steamos::preflight()?;
            super::steamos::configure(false)?;
        }
        let mut report = self
            .base
            .apply_install_with_hooks(self.id(), resolved, |p| self.finalize_path(p))?;
        if self.base.probe.selinux_enforcing {
            report
                .steps
                .push("Restored SELinux file contexts (`restorecon -F`)".into());
        }
        Ok(report)
    }

    fn apply_uninstall_impl(
        &self,
        scope: InstallScope,
    ) -> Result<crate::platform::lifecycle::Cleanup, SystemTrustError> {
        let result = self.base.apply_uninstall_impl(scope)?;
        #[cfg(target_os = "linux")]
        if scope == InstallScope::Machine
            && self.base.probe.distro_id.eq_ignore_ascii_case("steamos")
        {
            super::steamos::configure(true)?;
        }
        Ok(result)
    }

    fn discover_container_bridges(&self) -> std::io::Result<crate::platform::BridgeScan> {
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

/// OSTree ships fixed aliases into the writable deployment. Plan against the
/// actual destination so the normal redirect checks still cover every ancestor.
/// Unknown symlinks stay visible to preflight and cannot redirect a write.
fn deployment_path(selected: PathBuf, read_link: impl Fn(&Path) -> Option<PathBuf>) -> PathBuf {
    let (prefix, absolute, relative) = match selected.to_str() {
        Some("/usr/local/bin/koi") => ("/usr/local", "/var/usrlocal", "../var/usrlocal"),
        Some("/opt/koi/bin/koi") => ("/opt", "/var/opt", "var/opt"),
        _ => return selected,
    };
    if let Some(target) = read_link(Path::new(prefix))
        && (target == Path::new(absolute) || target == Path::new(relative))
        && let Ok(rest) = selected.strip_prefix(prefix)
    {
        return Path::new(absolute).join(rest);
    }
    selected
}

#[test]
fn only_known_ostree_aliases_select_the_writable_destination() {
    for (logical, link, target, expected) in [
        (
            "/usr/local/bin/koi",
            "/usr/local",
            "../var/usrlocal",
            "/var/usrlocal/bin/koi",
        ),
        (
            "/usr/local/bin/koi",
            "/usr/local",
            "/var/usrlocal",
            "/var/usrlocal/bin/koi",
        ),
        (
            "/opt/koi/bin/koi",
            "/opt",
            "/var/opt",
            "/var/opt/koi/bin/koi",
        ),
        (
            "/opt/koi/bin/koi",
            "/opt",
            "var/opt",
            "/var/opt/koi/bin/koi",
        ),
    ] {
        let resolved = deployment_path(logical.into(), |path| {
            assert_eq!(path, Path::new(link));
            Some(target.into())
        });
        assert_eq!(resolved, Path::new(expected));
        for unknown in [None, Some("/tmp/local"), Some("../var/usrlocal-other")] {
            assert_eq!(
                deployment_path(logical.into(), |_| unknown.map(PathBuf::from)),
                Path::new(logical)
            );
        }
    }
}

//! macOS platform adapter (launchd, System/login Keychain, `/etc/resolver/<suffix>`).

use crate::platform::PlatformAdapter;
mod launchd;
mod trust;
use crate::platform::DnsSuffix;
use crate::platform::common::system_command;
use crate::platform::common::{
    InstallApplyReport, SystemTrustError, TrustScope, strip_managed_hosts_file,
    sync_managed_hosts_file,
};
use crate::platform::common::{read_regular_file as owned_file, stage_public_file as stage};
use crate::platform::common::{remove_if_present, user_directory};
use crate::platform::install::{
    InstallPlan, InstallScope, TargetOs, machine_scope_notes, user_scope_notes,
};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// macOS platform adapter.
#[derive(Debug, Default)]
pub struct MacOsAdapter;

impl MacOsAdapter {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformAdapter for MacOsAdapter {
    fn id(&self) -> &'static str {
        "macos"
    }

    fn summary(&self) -> String {
        "macOS (launchd · System Keychain · /etc/resolver)".to_owned()
    }

    fn target_os(&self) -> TargetOs {
        TargetOs::MacOs
    }

    fn machine_binary_path(&self) -> PathBuf {
        self.plan_install(InstallScope::Machine, false)
            .binary_path
            .into()
    }

    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan {
        let library = if scope == InstallScope::Machine {
            PathBuf::from("/Library")
        } else {
            PathBuf::from("~/Library")
        };
        let job = launchd::Job::new(scope, &library);
        job.plan(relaxed_onboarding)
    }

    fn detect_network_posture(
        &self,
        link: &crate::kernel::LanLink,
        trusted: &[String],
    ) -> crate::platform::network_posture::NetworkPosture {
        let output = |mut cmd: Command| {
            cmd.output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default()
        };
        let mut route = system_command("route");
        route.args(["-n", "get", "-ifscope", &link.name, "default"]);
        let mut arp = system_command("arp");
        arp.args(["-an", "-i", &link.name]);
        use super::common::signal;
        let portable = signal("sysctl", &["-n", "hw.model"]).and_then(|model| {
            if model.starts_with("MacBook") {
                Some(true)
            } else if ["Macmini", "MacPro", "iMac", "MacStudio"]
                .iter()
                .any(|p| model.starts_with(p))
            {
                Some(false)
            } else {
                None
            }
        });
        let wifi = signal("networksetup", &["-listallhardwareports"]).and_then(|s| {
            s.split("\n\n")
                .find(|entry| {
                    entry
                        .lines()
                        .any(|l| l.strip_prefix("Device: ") == Some(link.name.as_str()))
                })
                .map(|entry| entry.contains("Wi-Fi") || entry.contains("AirPort"))
        });
        let media = signal("ifconfig", &[&link.name])
            .as_deref()
            .and_then(super::network_posture::ethernet_media);
        let wireless = if wifi == Some(true) { wifi } else { media };
        crate::platform::network_posture::macos_on(
            &link.name,
            &output(route),
            &output(arp),
            trusted,
        )
        .with_unix_signals(None, wireless, portable, trusted)
    }

    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &DnsSuffix,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        trust::Keychain::open(scope)?.install(suffix, cert_path)
    }
    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        trust::Keychain::open(scope)?.remove(suffix)
    }
    fn sync_split_dns_impl(
        &self,
        suffix: &DnsSuffix,
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<crate::platform::DnsMethod, SystemTrustError> {
        let enable = dns_bind_port == Some(53);
        resolver(Path::new("/etc/resolver"), suffix, enable)?;
        sync_managed_hosts_file(suffix, host_records)?;
        Ok(if enable {
            super::DnsMethod::MacResolver
        } else {
            super::DnsMethod::Hosts
        })
    }
    fn remove_split_dns_impl(&self, suffix: &DnsSuffix) -> Result<(), SystemTrustError> {
        let result = resolver(Path::new("/etc/resolver"), suffix, false);
        strip_managed_hosts_file(suffix)?;
        result
    }
    fn installer(&self) -> crate::platform::lifecycle::Installer {
        use crate::platform::lifecycle::Installer;
        Installer::Launchd
    }
    fn apply_install_impl(
        &self,
        resolved: &crate::platform::lifecycle::Resolved,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        let scope = resolved.plan.scope;
        launchd::Job::new(scope, &library(scope == InstallScope::Machine)?).install(resolved)
    }
    fn apply_uninstall_impl(
        &self,
        scope: InstallScope,
    ) -> Result<crate::platform::lifecycle::Cleanup, SystemTrustError> {
        launchd::Job::new(scope, &library(scope == InstallScope::Machine)?)
            .remove()
            .map(Into::into)
    }
}
pub(super) fn resolved_plan(
    scope: InstallScope,
    relaxed: bool,
) -> Result<InstallPlan, SystemTrustError> {
    let job = launchd::Job::new(scope, &library(scope == InstallScope::Machine)?);
    let mut plan = job.plan(relaxed);
    plan.unit_or_task_preview = job.render(relaxed)?;
    Ok(plan)
}
fn library(machine: bool) -> Result<PathBuf, SystemTrustError> {
    if machine {
        return Ok("/Library".into());
    }
    Ok(user_directory("HOME")?.join("Library"))
}

// A service executable and trust receipts must never be reached via
// a replaced directory or a directory writable by another account.
fn verify_directory(path: &Path) -> Result<(), SystemTrustError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    #[cfg(unix)]
    let owned = {
        use std::os::unix::fs::MetadataExt;
        meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o022 == 0
    };
    #[cfg(not(unix))]
    let owned = true;
    if !meta.is_dir() || !owned {
        return Err(SystemTrustError::Unsupported(format!(
            "Refusing untrusted installation directory {}",
            path.display()
        )));
    }
    Ok(())
}

fn resolver(dir: &Path, suffix: &DnsSuffix, enable: bool) -> Result<(), SystemTrustError> {
    let path = dir.join(suffix);
    let desired = format!("# Managed by Koi for .{suffix}\nnameserver 127.0.0.1\n");
    match owned_file(&path)? {
        Some(old) if old != desired.as_bytes() => Err(SystemTrustError::Unsupported(format!(
            "Preserved unmanaged resolver {}",
            path.display()
        ))),
        Some(_) if !enable => remove_if_present(path),
        None if enable => stage(&path, desired.as_bytes()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_only_replaces_its_own_exact_contents() {
        let tmp = tempfile::tempdir().unwrap();
        let suffix = DnsSuffix::new("internal").unwrap();
        let path = tmp.path().join("internal");
        for flag in [true, true, false, false] {
            resolver(tmp.path(), &suffix, flag).unwrap();
            assert_eq!(path.exists(), flag);
        }
        fs::write(&path, b"nameserver 192.0.2.7").unwrap();
        for flag in [true, false] {
            assert!(resolver(tmp.path(), &suffix, flag).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"nameserver 192.0.2.7");
        }
    }

    #[cfg(unix)]
    #[test]
    fn service_state_rejects_symlink_or_foreign_writable_directory() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("link");
        symlink(tmp.path(), &path).unwrap();
        assert!(verify_directory(&path).is_err());
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o770)).unwrap();
        assert!(verify_directory(tmp.path()).is_err());
    }
}

//! macOS platform adapter (launchd, System/login Keychain, `/etc/resolver/<suffix>`).

use crate::platform::PlatformAdapter;
use crate::platform::common::{
    InstallApplyReport, SystemTrustError, TrustScope, run_checked, strip_managed_hosts_file,
    sync_managed_hosts_file,
};
use crate::platform::install::{InstallScope, TargetOs};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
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

    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        _suffix: &str,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        let mut cmd = Command::new("security");
        cmd.args(["add-trusted-cert", "-d", "-r", "trustRoot", "-k"]);
        match scope {
            TrustScope::Machine => {
                cmd.arg("/Library/Keychains/System.keychain");
            }
            TrustScope::User => {
                let home = std::env::var("HOME").unwrap_or_default();
                cmd.arg(format!("{home}/Library/Keychains/login.keychain-db"));
            }
        }
        cmd.arg(cert_path);
        run_checked(&mut cmd, "security add-trusted-cert")
    }

    fn remove_web_root_cert(
        &self,
        _scope: TrustScope,
        _suffix: &str,
    ) -> Result<(), SystemTrustError> {
        Ok(())
    }

    fn sync_split_dns_impl(
        &self,
        suffix: &str,
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<String, SystemTrustError> {
        if dns_bind_port == Some(53) {
            let dir = Path::new("/etc/resolver");
            if fs::create_dir_all(dir).is_ok()
                && fs::write(dir.join(suffix), "nameserver 127.0.0.1\n").is_ok()
            {
                let _ = sync_managed_hosts_file(suffix, host_records);
                return Ok("macos-resolver".to_owned());
            }
        }
        sync_managed_hosts_file(suffix, host_records)?;
        Ok("hosts".to_owned())
    }

    fn remove_split_dns_impl(&self, suffix: &str) -> Result<(), SystemTrustError> {
        let path = Path::new("/etc/resolver").join(suffix);
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        let _ = strip_managed_hosts_file(suffix);
        Ok(())
    }

    fn apply_install_impl(
        &self,
        _scope: InstallScope,
        _source_binary: &Path,
        _relaxed_onboarding: bool,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        Err(SystemTrustError::Unsupported(
            "macOS launchd automatic install is not yet wired; run `koi install` for preview"
                .into(),
        ))
    }

    fn apply_uninstall_impl(&self, _scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
        Ok(Vec::new())
    }
}

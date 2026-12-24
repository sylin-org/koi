//! macOS platform adapter (launchd, System/login Keychain, `/etc/resolver/<suffix>`).

use crate::platform::PlatformAdapter;
use crate::platform::common::system_command;
use crate::platform::common::{
    InstallApplyReport, SystemTrustError, TrustScope, run_checked, strip_managed_hosts_file,
    sync_managed_hosts_file,
};
use crate::platform::install::{
    InstallPlan, InstallScope, TargetOs, machine_scope_notes, user_scope_notes,
};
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

    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan {
        match scope {
            InstallScope::Machine => {
                let bin = "/usr/local/bin/koi";
                let data = "/Library/Application Support/koi";
                let onboarding_flag = if relaxed_onboarding {
                    " --onboarding relaxed"
                } else {
                    ""
                };
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::MacOs,
                    service_name: "org.sylin.koi".into(),
                    binary_path: bin.into(),
                    data_dir: data.into(),
                    certmesh_enabled: true,
                    requires_elevation: true,
                    unit_or_task_preview: format!(
                        "/Library/LaunchDaemons/org.sylin.koi.plist -> {bin} serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:53 --data-dir \"{data}\" --auto-system-trust{onboarding_flag}"
                    ),
                    notes: machine_scope_notes(),
                }
            }
            InstallScope::User => {
                let bin = "~/.local/bin/koi";
                let data = "~/Library/Application Support/koi";
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::MacOs,
                    service_name: "org.sylin.koi.user".into(),
                    binary_path: bin.into(),
                    data_dir: data.into(),
                    certmesh_enabled: false,
                    requires_elevation: false,
                    unit_or_task_preview: format!(
                        "~/Library/LaunchAgents/org.sylin.koi.user.plist -> {bin} serve --bind 127.0.0.1:5641 --data-dir \"{data}\" --no-certmesh"
                    ),
                    notes: user_scope_notes(),
                }
            }
        }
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
        crate::platform::network_posture::macos_on(
            &link.name,
            &output(route),
            &output(arp),
            trusted,
        )
    }

    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        _suffix: &crate::platform::DnsSuffix,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        let mut cmd = system_command("security");
        cmd.args(["add-trusted-cert", "-d", "-r", "trustRoot", "-k"]);
        match scope {
            TrustScope::Machine => {
                cmd.arg("/Library/Keychains/System.keychain");
            }
            TrustScope::User => {
                let home = crate::platform::common::user_directory("HOME")?;
                cmd.arg(home.join("Library/Keychains/login.keychain-db"));
            }
        }
        cmd.arg(cert_path);
        run_checked(&mut cmd, "security add-trusted-cert")
    }

    fn remove_web_root_cert(
        &self,
        _scope: TrustScope,
        _suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        Err(SystemTrustError::Unsupported(
            "macOS scoped Keychain removal is unavailable".into(),
        ))
    }

    fn sync_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<String, SystemTrustError> {
        if dns_bind_port == Some(53) {
            let dir = Path::new("/etc/resolver");
            if fs::create_dir_all(dir).is_ok()
                && fs::write(dir.join(suffix), "nameserver 127.0.0.1\n").is_ok()
            {
                sync_managed_hosts_file(suffix, host_records)?;
                return Ok("macos-resolver".to_owned());
            }
        }
        sync_managed_hosts_file(suffix, host_records)?;
        Ok("hosts".to_owned())
    }

    fn remove_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        let path = Path::new("/etc/resolver").join(suffix);
        if path.exists() {
            fs::remove_file(&path)?;
        }
        strip_managed_hosts_file(suffix)?;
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
        Err(SystemTrustError::Unsupported(
            "macOS launchd uninstall is unavailable".into(),
        ))
    }
}

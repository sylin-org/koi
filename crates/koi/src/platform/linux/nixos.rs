//! Declarative NixOS platform adapter (`/etc/nixos/koi.nix` + `nixos-rebuild switch`).
//!
//! On NixOS, `/etc/systemd/system`, `/etc/hosts`, and `/etc/ssl/certs/ca-bundle.crt`
//! are read-only symlinks into `/etc/static/*` managed declaratively by NixOS, and
//! `/usr/local/bin` does not exist by default.
//!
//! `NixOsLinuxAdapter` wraps [`LinuxDefaultAdapter`] and keeps everything cleanly
//! within NixOS's declarative model:
//! 1. **Binary path:** `/var/lib/koi/bin/koi` (writable, zero FHS assumption).
//! 2. **Service & firewall:** writes a self-contained `/etc/nixos/koi.nix` module
//!    defining `systemd.services.koi` and `networking.firewall.allowed{TCP,UDP}Ports`,
//!    imports `./koi.nix` in `/etc/nixos/configuration.nix` if absent, and runs
//!    `nixos-rebuild switch`.
//! 3. **Web Root CA & hosts:** writes `/var/lib/koi/certs/koi-web-root.crt` and
//!    `/var/lib/koi/hosts-extra` referenced conditionally by `/etc/nixos/koi.nix`
//!    (`lib.optional` / `lib.optionalString`), triggering `nixos-rebuild switch`
//!    ONLY when their contents actually change.

use crate::platform::PlatformAdapter;
use crate::platform::common::{
    HostProbe, InstallApplyReport, SystemTrustError, TrustScope, run_checked, same_path,
    set_executable_permissions, splice_managed_hosts_block, strip_managed_hosts_block,
};
use crate::platform::install::{InstallPlan, InstallScope, TargetOs, machine_scope_notes};
use crate::platform::linux::LinuxDefaultAdapter;
use crate::platform::network_posture::NetworkPosture;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

const NIXOS_BIN_PATH: &str = "/var/lib/koi/bin/koi";
const NIXOS_DATA_DIR: &str = "/var/lib/koi";
const NIXOS_MODULE_PATH: &str = "/etc/nixos/koi.nix";
const NIXOS_CONFIG_PATH: &str = "/etc/nixos/configuration.nix";
const NIXOS_WEB_ROOT_PATH: &str = "/var/lib/koi/certs/koi-web-root.crt";
const NIXOS_HOSTS_EXTRA_PATH: &str = "/var/lib/koi/hosts-extra";

/// Archetype override for declarative NixOS hosts (`/etc/nixos/koi.nix`).
#[derive(Clone, Debug)]
pub struct NixOsLinuxAdapter {
    base: LinuxDefaultAdapter,
}

impl NixOsLinuxAdapter {
    pub fn new(probe: HostProbe) -> Self {
        Self {
            base: LinuxDefaultAdapter::new(probe),
        }
    }

    fn rebuild_switch() -> Result<(), SystemTrustError> {
        run_checked(
            Command::new("nixos-rebuild").arg("switch"),
            "nixos-rebuild switch",
        )
    }
}

/// Pure helper rendering the declarative `/etc/nixos/koi.nix` module.
pub fn render_nixos_module(binary_path: &str, data_dir: &str, relaxed_onboarding: bool) -> String {
    let onboarding_flag = if relaxed_onboarding {
        " --onboarding relaxed"
    } else {
        ""
    };
    format!(
        "# Managed by Koi (ADR-049)\n\
         {{ lib, ... }}:\n\
         {{\n\
           systemd.services.koi = {{\n\
             description = \"Koi whole-machine local-network daemon (ADR-049)\";\n\
             after = [ \"network-online.target\" ];\n\
             wants = [ \"network-online.target\" ];\n\
             wantedBy = [ \"multi-user.target\" ];\n\
             environment.PATH = lib.mkForce \"/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin\";\n\
             serviceConfig = {{\n\
               Type = \"simple\";\n\
               ExecStart = \"{binary_path} serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:53 --data-dir {data_dir} --auto-system-trust{onboarding_flag}\";\n\
               Restart = \"always\";\n\
               RestartSec = 3;\n\
               AmbientCapabilities = [ \"CAP_NET_BIND_SERVICE\" ];\n\
               CapabilityBoundingSet = [ \"CAP_NET_BIND_SERVICE\" ];\n\
             }};\n\
           }};\n\n\
           networking.firewall.allowedTCPPorts = [ 443 5642 ];\n\
           networking.firewall.allowedUDPPorts = [ 5353 ];\n\n\
           security.pki.certificateFiles = lib.optional (builtins.pathExists \"{NIXOS_WEB_ROOT_PATH}\") {NIXOS_WEB_ROOT_PATH};\n\
           networking.extraHosts = lib.optionalString (builtins.pathExists \"{NIXOS_HOSTS_EXTRA_PATH}\") (builtins.readFile {NIXOS_HOSTS_EXTRA_PATH});\n\
         }}\n"
    )
}

/// Pure helper splicing `./koi.nix` into a NixOS `configuration.nix` `imports = [ ... ];` list
/// without clobbering existing imports.
pub fn splice_nixos_import(config_nix: &str) -> Option<String> {
    if config_nix.contains("./koi.nix") {
        return Some(config_nix.to_owned());
    }
    let imports_pos = config_nix.find("imports")?;
    let bracket_offset = config_nix[imports_pos..].find('[')?;
    let open_idx = imports_pos + bracket_offset;
    let close_offset = config_nix[open_idx..].find(']')?;
    let close_idx = open_idx + close_offset;

    let mut out = String::with_capacity(config_nix.len() + 24);
    out.push_str(&config_nix[..close_idx]);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("      ./koi.nix\n    ");
    out.push_str(&config_nix[close_idx..]);
    Some(out)
}

/// Pure helper removing the `./koi.nix` import line from `configuration.nix`.
pub fn strip_nixos_import(config_nix: &str) -> String {
    config_nix
        .lines()
        .filter(|line| line.trim() != "./koi.nix")
        .collect::<Vec<_>>()
        .join("\n")
        + if config_nix.ends_with('\n') { "\n" } else { "" }
}

impl PlatformAdapter for NixOsLinuxAdapter {
    fn id(&self) -> &'static str {
        "linux-nixos"
    }

    fn summary(&self) -> String {
        format!(
            "{} (declarative nixos · ca:security.pki · dns:extraHosts)",
            self.base.probe.pretty_name
        )
    }

    fn target_os(&self) -> TargetOs {
        TargetOs::Linux
    }

    fn machine_binary_path(&self) -> PathBuf {
        PathBuf::from(NIXOS_BIN_PATH)
    }

    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan {
        match scope {
            InstallScope::Machine => {
                let mut notes = machine_scope_notes();
                notes.push(
                    "NixOS declarative mode: writes /etc/nixos/koi.nix, imports it from /etc/nixos/configuration.nix, and applies via `nixos-rebuild switch`."
                        .into(),
                );
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    service_name: "koi.service (NixOS)".into(),
                    binary_path: NIXOS_BIN_PATH.into(),
                    data_dir: NIXOS_DATA_DIR.into(),
                    certmesh_enabled: true,
                    requires_elevation: true,
                    unit_or_task_preview: render_nixos_module(
                        NIXOS_BIN_PATH,
                        NIXOS_DATA_DIR,
                        relaxed_onboarding,
                    ),
                    notes,
                }
            }
            InstallScope::User => self.base.plan_install_for(
                self.id(),
                scope,
                &self.machine_binary_path(),
                relaxed_onboarding,
            ),
        }
    }

    fn detect_network_posture(&self, trusted_fingerprints: &[String]) -> NetworkPosture {
        self.base.detect_network_posture(trusted_fingerprints)
    }

    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        _suffix: &str,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        if scope != TrustScope::Machine {
            return Err(SystemTrustError::Unsupported(
                "NixOS OS trust anchors are managed declaratively via security.pki; install whole-machine"
                    .into(),
            ));
        }
        let dest = Path::new(NIXOS_WEB_ROOT_PATH);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let new_bytes = fs::read(cert_path)?;
        let existing = fs::read(dest).ok();
        if existing.as_deref() != Some(new_bytes.as_slice()) {
            fs::write(dest, &new_bytes)?;
            if Path::new(NIXOS_MODULE_PATH).exists() {
                Self::rebuild_switch()?;
            }
        }
        Ok(())
    }

    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        _suffix: &str,
    ) -> Result<(), SystemTrustError> {
        if scope != TrustScope::Machine {
            return Ok(());
        }
        let dest = Path::new(NIXOS_WEB_ROOT_PATH);
        if dest.exists() {
            fs::remove_file(dest)?;
            if Path::new(NIXOS_MODULE_PATH).exists() {
                Self::rebuild_switch()?;
            }
        }
        Ok(())
    }

    fn sync_split_dns_impl(
        &self,
        suffix: &str,
        _dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<String, SystemTrustError> {
        let hosts_path = Path::new(NIXOS_HOSTS_EXTRA_PATH);
        if let Some(parent) = hosts_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let existing = fs::read_to_string(hosts_path).unwrap_or_default();
        let updated = splice_managed_hosts_block(&existing, suffix, host_records);
        if updated != existing {
            fs::write(hosts_path, updated.as_bytes())?;
            if Path::new(NIXOS_MODULE_PATH).exists() {
                Self::rebuild_switch()?;
            }
        }
        Ok("nixos-extra-hosts".to_owned())
    }

    fn remove_split_dns_impl(&self, suffix: &str) -> Result<(), SystemTrustError> {
        let hosts_path = Path::new(NIXOS_HOSTS_EXTRA_PATH);
        if let Ok(existing) = fs::read_to_string(hosts_path) {
            let updated = strip_managed_hosts_block(&existing, suffix);
            if updated != existing {
                if updated.trim().is_empty() {
                    let _ = fs::remove_file(hosts_path);
                } else {
                    fs::write(hosts_path, updated.as_bytes())?;
                }
                if Path::new(NIXOS_MODULE_PATH).exists() {
                    Self::rebuild_switch()?;
                }
            }
        }
        Ok(())
    }

    fn apply_install_impl(
        &self,
        scope: InstallScope,
        source_binary: &Path,
        relaxed_onboarding: bool,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        match scope {
            InstallScope::Machine => {
                let mut steps = Vec::new();
                let dest_bin = Path::new(NIXOS_BIN_PATH);
                let data_dir = Path::new(NIXOS_DATA_DIR);
                if let Some(parent) = dest_bin.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::create_dir_all(data_dir)?;

                let _ = Command::new("systemctl").args(["stop", "koi"]).output();
                if !same_path(source_binary, dest_bin) {
                    fs::copy(source_binary, dest_bin)?;
                    set_executable_permissions(dest_bin);
                    steps.push(format!("Installed binary to {}", dest_bin.display()));
                }

                let module_src =
                    render_nixos_module(NIXOS_BIN_PATH, NIXOS_DATA_DIR, relaxed_onboarding);
                fs::write(NIXOS_MODULE_PATH, module_src.as_bytes())?;
                steps.push(format!("Wrote NixOS module {NIXOS_MODULE_PATH}"));

                let config_path = Path::new(NIXOS_CONFIG_PATH);
                if config_path.exists() {
                    let existing = fs::read_to_string(config_path)?;
                    if let Some(updated) = splice_nixos_import(&existing) {
                        if updated != existing {
                            fs::write(config_path, updated.as_bytes())?;
                            steps.push(format!("Added `./koi.nix` import to {NIXOS_CONFIG_PATH}"));
                        }
                    } else {
                        steps.push(format!(
                            "Could not locate `imports = [ ... ];` in {NIXOS_CONFIG_PATH}; add `./koi.nix` manually."
                        ));
                    }
                }

                Self::rebuild_switch()?;
                steps.push("Applied NixOS configuration via `nixos-rebuild switch`".to_owned());

                Ok(InstallApplyReport {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    installed_binary: NIXOS_BIN_PATH.into(),
                    data_dir: NIXOS_DATA_DIR.into(),
                    service_name: "koi.service (NixOS)".into(),
                    steps,
                })
            }
            InstallScope::User => {
                self.base
                    .apply_install_impl(scope, source_binary, relaxed_onboarding)
            }
        }
    }

    fn apply_uninstall_impl(&self, scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
        match scope {
            InstallScope::Machine => {
                let mut steps = Vec::new();
                let config_path = Path::new(NIXOS_CONFIG_PATH);
                if let Ok(existing) = fs::read_to_string(config_path) {
                    let updated = strip_nixos_import(&existing);
                    if updated != existing {
                        fs::write(config_path, updated.as_bytes())?;
                        steps.push(format!(
                            "Removed `./koi.nix` import from {NIXOS_CONFIG_PATH}"
                        ));
                    }
                }
                if Path::new(NIXOS_MODULE_PATH).exists() {
                    let _ = fs::remove_file(NIXOS_MODULE_PATH);
                    steps.push(format!("Removed {NIXOS_MODULE_PATH}"));
                }
                Self::rebuild_switch()?;
                steps.push("Rebuilt NixOS configuration via `nixos-rebuild switch`".to_owned());
                if Path::new(NIXOS_BIN_PATH).exists() {
                    let _ = fs::remove_file(NIXOS_BIN_PATH);
                    steps.push(format!("Removed binary {NIXOS_BIN_PATH}"));
                }
                Ok(steps)
            }
            InstallScope::User => self.base.apply_uninstall_impl(scope),
        }
    }

    fn discover_container_bridges(&self) -> Vec<(String, Ipv4Addr)> {
        self.base.discover_container_bridges()
    }

    fn ensure_container_bridge_firewall_rule(&self, iface: &str, port: u16) {
        self.base.ensure_container_bridge_firewall_rule(iface, port);
    }
}

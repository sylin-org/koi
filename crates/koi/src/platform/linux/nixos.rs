//! Declarative NixOS platform adapter (`/etc/nixos/koi.nix` + `nixos-rebuild switch`).
//!
//! By default on NixOS, `/etc/systemd/system`, `/etc/hosts`, and `/etc/ssl/certs/ca-bundle.crt`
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
//! 3. **DNS:** prefer resolved. Leave the declarative hosts symlink intact.
//!    Explicit hosts mode requires a writable copy at activation.

use crate::platform::PlatformAdapter;
use crate::platform::common::render_serve_args;
use crate::platform::common::system_command;
use crate::platform::common::{
    HostProbe, InstallApplyReport, SystemTrustError, TrustScope, hosts_match, run_checked,
    sync_hosts_at,
};
use crate::platform::install::{InstallPlan, InstallScope, TargetOs, machine_scope_notes};
#[cfg(test)]
use crate::platform::linux::active_trust;
use crate::platform::linux::{LinuxDefaultAdapter, bundle};
use crate::platform::network_posture::NetworkPosture;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const NIXOS_BIN_PATH: &str = "/var/lib/koi/bin/koi";
const NIXOS_DATA_DIR: &str = "/var/lib/koi";
const NIXOS_MODULE_PATH: &str = "/etc/nixos/koi.nix";
const NIXOS_CONFIG_PATH: &str = "/etc/nixos/configuration.nix";

/// Archetype override for declarative NixOS hosts (`/etc/nixos/koi.nix`).
#[derive(Clone, Debug)]
pub struct NixOsLinuxAdapter {
    base: LinuxDefaultAdapter,
}

pub(crate) fn check_configuration() -> Result<(), SystemTrustError> {
    let config = Path::new(NIXOS_CONFIG_PATH);
    let metadata = config.symlink_metadata()?;
    if !metadata.is_file() || splice_nixos_import(&fs::read_to_string(config)?).is_none() {
        return Err(SystemTrustError::Unsupported(
            "NixOS needs an editable regular configuration with an imports list".into(),
        ));
    }
    Ok(())
}
fn update_configuration(path: &Path, original: &str, next: &str) -> Result<(), SystemTrustError> {
    use std::io::Write;
    let meta = path.symlink_metadata()?;
    if !meta.is_file() {
        return Err(SystemTrustError::Unsupported(
            "Cannot replace linked NixOS configuration".into(),
        ));
    }
    let mut tmp =
        tempfile::NamedTempFile::new_in(path.parent().expect("absolute configuration path"))?;
    tmp.write_all(next.as_bytes())?;
    tmp.as_file().set_permissions(meta.permissions())?;
    tmp.as_file().sync_all()?;
    if fs::read_to_string(path)? != original {
        return Err(SystemTrustError::Unsupported(
            "NixOS configuration changed while planning".into(),
        ));
    }
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

impl NixOsLinuxAdapter {
    pub fn new(probe: HostProbe) -> Self {
        Self {
            base: LinuxDefaultAdapter::new(probe),
        }
    }

    fn rebuild_switch() -> Result<(), SystemTrustError> {
        run_checked(
            system_command("nixos-rebuild").arg("switch"),
            "nixos-rebuild switch",
        )
    }
}

/// Old generations link /etc/hosts into the Nix store. They may already be
/// correct, but must never be edited. A staged hosts-extra file says nothing
/// about the active generation. Keep reporting drift until activation.
fn reconcile_hosts(
    live: &Path,
    suffix: &str,
    records: &[(String, IpAddr)],
) -> Result<(), SystemTrustError> {
    let kind = fs::symlink_metadata(live)?.file_type();
    if kind.is_symlink() {
        fs::metadata(live)?;
        if hosts_match(live, suffix, records)? {
            return Ok(());
        }
        return Err(SystemTrustError::Unsupported(
            "NixOS /etc/hosts is still a symlink. Explicit hosts mode requires environment.etc.hosts.mode = 0644 and a rebuild.".into(),
        ));
    }
    if !kind.is_file() {
        return Err(SystemTrustError::Unsupported(
            "NixOS /etc/hosts must be a regular file".into(),
        ));
    }
    sync_hosts_at(live, suffix, records)?;
    Ok(())
}

/// Pure helper rendering the declarative `/etc/nixos/koi.nix` module.
pub fn render_nixos_module(binary_path: &str, data_dir: &str, relaxed_onboarding: bool) -> String {
    let args = render_serve_args(InstallScope::Machine, data_dir, relaxed_onboarding).join(" ");
    format!(
        "# Managed by Koi (ADR-049)\n\
         {{ config, lib, ... }}:\n\
         {{\n\
           options.networking.koiSuffix = lib.mkOption {{ type = lib.types.nullOr lib.types.str; default = null; }};\n\
           config = {{\n\
           systemd.services.koi = {{\n\
             description = \"Koi whole-machine local-network daemon (ADR-049)\";\n\
             after = [ \"network-online.target\" ];\n\
             wants = [ \"network-online.target\" ];\n\
             wantedBy = [ \"multi-user.target\" ];\n\
             environment.PATH = lib.mkForce \"/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin\";\n\
             environment.MALLOC_ARENA_MAX = \"2\";\n\
             serviceConfig = {{\n\
               Type = \"simple\";\n\
               ExecStart = \"{binary_path} {args}\";\n\
               Restart = \"always\";\n\
               RestartSec = 3;\n\
               TimeoutStopSec = 15;\n\
               AmbientCapabilities = [ \"CAP_NET_BIND_SERVICE\" ];\n\
               CapabilityBoundingSet = [ \"CAP_NET_BIND_SERVICE\" ];\n\
               LimitCORE = 0;\n\
               NoNewPrivileges = true;\n\
               PrivateTmp = true;\n\
               ProtectClock = true;\n\
               ProtectControlGroups = true;\n\
               ProtectKernelLogs = true;\n\
               ProtectKernelModules = true;\n\
               ProtectKernelTunables = true;\n\
               LockPersonality = true;\n\
               RestrictRealtime = true;\n\
               RestrictAddressFamilies = [ \"AF_UNIX\" \"AF_INET\" \"AF_INET6\" \"AF_NETLINK\" ];\n\
               SystemCallArchitectures = \"native\";\n\
             }};\n\
           }};\n\n\
           networking.firewall.allowedTCPPorts = [ 443 5642 ];\n\
           networking.firewall.allowedUDPPorts = [ 5353 ];\n\n\
           environment.etc.\"koi-trust-base.crt\".source = config.security.pki.caBundle;\n\
           environment.etc.\"ssl/certs/ca-certificates.crt\".source = lib.mkForce \"/run/koi-trust/certs/ca-certificates.crt\";\n\
           environment.etc.\"ssl/certs/ca-bundle.crt\".source = lib.mkForce \"/run/koi-trust/certs/ca-certificates.crt\";\n\
           environment.etc.\"pki/tls/certs/ca-bundle.crt\".source = lib.mkForce \"/run/koi-trust/certs/ca-certificates.crt\";\n\
           system.activationScripts.koiTrust = lib.stringAfter [ \"etc\" ] \"{binary_path} trust refresh\";\n\
           services.resolved.enable = lib.mkDefault true;\n\
           services.resolved.settings.Resolve = lib.mkIf (config.networking.koiSuffix != null) {{\n\
             DNS = [ \"127.0.0.1:5354\" ];\n\
             Domains = [ (\"~\" + config.networking.koiSuffix) ];\n\
           }};\n\
           }};\n\
         }}\n"
    )
}

/// Pure helper splicing `./koi.nix` into a NixOS `configuration.nix` `imports = [ ... ];` list
/// without clobbering existing imports.
pub fn splice_nixos_import(config_nix: &str) -> Option<String> {
    let range = imports_range(config_nix)?;
    let list = &config_nix[range.clone()];
    if mask_literals(list)?
        .split_whitespace()
        .any(|s| s == "./koi.nix")
    {
        return Some(config_nix.to_owned());
    }
    let mut result = config_nix.to_owned();
    result.insert_str(range.end, "\n      ./koi.nix\n    ");
    Some(result)
}

/// Strip only a managed line inside the active imports list.
pub fn strip_nixos_import(config_nix: &str) -> String {
    let Some(range) = imports_range(config_nix) else {
        return config_nix.into();
    };
    let list = &config_nix[range.clone()];
    let Some(mask) = mask_literals(list) else {
        return config_nix.into();
    };
    let kept = mask
        .split_inclusive('\n')
        .zip(list.split_inclusive('\n'))
        .filter_map(|(code, original)| {
            (code.trim() != "./koi.nix" || original.trim() != "./koi.nix").then_some(original)
        })
        .collect::<String>();
    let mut result = config_nix.to_owned();
    result.replace_range(range, &kept);
    result
}

fn imports_range(input: &str) -> Option<std::ops::Range<usize>> {
    let code = mask_literals(input)?;
    let mut found = None;
    for (idx, _) in code.match_indices("imports") {
        if code[..idx].ends_with(|c: char| c.is_alphanumeric() || "_-.'".contains(c)) {
            continue;
        }
        let Some(tail) = code[idx + 7..]
            .trim_start()
            .strip_prefix('=')
            .and_then(|s| s.trim_start().strip_prefix('['))
        else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        let start = code.len() - tail.len();
        let mut depth = 1;
        for (pos, b) in tail.bytes().enumerate() {
            match b {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        found = Some(start..start + pos);
                        break;
                    }
                }
                _ => {}
            }
        }
        if depth != 0 {
            return None;
        }
    }
    found
}

// Preserve byte offsets. Leave unfamiliar or incomplete expressions alone.
fn mask_literals(input: &str) -> Option<String> {
    let raw = input.as_bytes();
    let mut code = raw.to_vec();
    let mut i = 0;
    while i < raw.len() {
        let start = i;
        let tail = &raw[i..];
        if tail.starts_with(b"#") {
            i += tail.iter().position(|b| *b == b'\n').unwrap_or(tail.len());
        } else if tail.starts_with(b"/*") {
            i += tail.get(2..)?.windows(2).position(|s| s == b"*/")? + 4;
        } else if tail.starts_with(b"''") {
            i += tail.get(2..)?.windows(2).position(|s| s == b"''")? + 4;
        } else if raw[i] == b'"' {
            i += 1;
            loop {
                match raw.get(i)? {
                    b'"' => {
                        i += 1;
                        break;
                    }
                    b'\\' => i += 2,
                    _ => i += 1,
                }
            }
        } else {
            i += 1;
            continue;
        }
        for b in &mut code[start..i] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    }
    String::from_utf8(code).ok()
}

impl PlatformAdapter for NixOsLinuxAdapter {
    fn id(&self) -> &'static str {
        "linux-nixos"
    }

    fn summary(&self) -> String {
        format!(
            "{} (declarative nixos · ca:security.pki · dns:resolved)",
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
        if scope != TrustScope::Machine {
            return Err(SystemTrustError::Unsupported(
                "NixOS OS trust anchors are managed declaratively via security.pki; install whole-machine"
                    .into(),
            ));
        }
        bundle::install(suffix, cert_path)
    }

    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        if scope != TrustScope::Machine {
            return Err(SystemTrustError::Unsupported(
                "NixOS requires machine trust".into(),
            ));
        }
        bundle::remove(suffix)
    }

    fn retire_anchor(
        &self,
        suffix: &crate::platform::DnsSuffix,
        expected: &std::path::Path,
    ) -> Result<(), SystemTrustError> {
        super::bundle::remove_matching(suffix, &fs::read_to_string(expected)?)
    }
    fn native_dns(
        &self,
        suffix: &crate::platform::DnsSuffix,
        port: u16,
    ) -> Result<crate::platform::DnsMethod, SystemTrustError> {
        self.base.native_dns(suffix, port)
    }

    fn sync_hosts(
        &self,
        suffix: &crate::platform::DnsSuffix,
        records: &[(String, IpAddr)],
    ) -> Result<(), SystemTrustError> {
        reconcile_hosts(&self.managed_hosts_path(), suffix, records)
    }

    fn remove_native_dns(
        &self,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        self.base.remove_native_dns(suffix)
    }

    fn installer(&self) -> crate::platform::lifecycle::Installer {
        use crate::platform::lifecycle::Installer;
        Installer::NixOs
    }
    fn apply_install_impl(
        &self,
        resolved: &crate::platform::lifecycle::Resolved,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        let scope = resolved.plan.scope;
        match scope {
            InstallScope::Machine => {
                let mut steps = Vec::new();
                let dest_bin = Path::new(NIXOS_BIN_PATH);
                let upgrading = Path::new(NIXOS_MODULE_PATH).try_exists()?;
                let replaced = resolved.install_binary()?;
                if replaced {
                    steps.push(format!("Installed binary to {}", dest_bin.display()));
                }

                resolved.write_definition(Path::new(NIXOS_MODULE_PATH))?;
                steps.push(format!("Wrote NixOS module {NIXOS_MODULE_PATH}"));

                let config_path = Path::new(NIXOS_CONFIG_PATH);
                if config_path.try_exists()? {
                    let existing = fs::read_to_string(config_path)?;
                    if let Some(updated) = splice_nixos_import(&existing) {
                        if updated != existing {
                            update_configuration(config_path, &existing, &updated)?;
                            steps.push(format!("Added `./koi.nix` import to {NIXOS_CONFIG_PATH}"));
                        }
                    } else {
                        return Err(SystemTrustError::Unsupported(format!(
                            "No editable imports list in {NIXOS_CONFIG_PATH}. Import ./koi.nix manually"
                        )));
                    }
                } else {
                    return Err(SystemTrustError::Unsupported(
                        "NixOS configuration missing. Import ./koi.nix manually".into(),
                    ));
                }
                Self::rebuild_switch()?;
                // The executable path is stable, so an unchanged unit may not restart on switch.
                if upgrading && replaced {
                    crate::platform::common::run_checked(
                        system_command("systemctl").args(["restart", "koi.service"]),
                        "systemctl restart koi.service",
                    )?;
                }
                crate::platform::common::run_checked(
                    system_command("systemctl").args(["is-active", "--quiet", "koi.service"]),
                    "verify Koi service",
                )?;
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
            InstallScope::User => self.base.apply_install_impl(resolved),
        }
    }

    fn apply_uninstall_impl(
        &self,
        scope: InstallScope,
    ) -> Result<crate::platform::lifecycle::Cleanup, SystemTrustError> {
        match scope {
            InstallScope::Machine => {
                let mut steps = crate::platform::lifecycle::Cleanup::default();
                let config_path = Path::new(NIXOS_CONFIG_PATH);
                if config_path.try_exists()? {
                    let existing = fs::read_to_string(config_path)?;
                    let updated = strip_nixos_import(&existing);
                    if updated != existing {
                        update_configuration(config_path, &existing, &updated)?;
                        steps.push(format!(
                            "Removed `./koi.nix` import from {NIXOS_CONFIG_PATH}"
                        ));
                    }
                }
                if Path::new(NIXOS_MODULE_PATH).exists() {
                    crate::platform::lifecycle::remove_definition(
                        Path::new(NIXOS_MODULE_PATH),
                        Path::new(NIXOS_DATA_DIR),
                    )?;
                    steps.push(format!("Removed {NIXOS_MODULE_PATH}"));
                }
                Self::rebuild_switch()?;
                steps.push("Rebuilt NixOS configuration via `nixos-rebuild switch`".to_owned());
                Ok(steps)
            }
            InstallScope::User => self.base.apply_uninstall_impl(scope),
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn desired() -> [(String, IpAddr); 1] {
        [("api.peer.internal".into(), IpAddr::from([192, 0, 2, 77]))]
    }

    #[test]
    fn activation_replaces_the_hosts_copy_and_reconciliation_restores_only_our_block() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("hosts");
        let first = "127.0.0.1 localhost\n";
        let next = "127.0.0.1 localhost\n192.0.2.1 admin.internal\n";
        fs::write(&live, first).unwrap();
        reconcile_hosts(&live, "internal", &desired()).unwrap();
        assert!(hosts_match(&live, "internal", &desired()).unwrap());
        fs::write(&live, next).unwrap();
        assert!(!hosts_match(&live, "internal", &desired()).unwrap());
        reconcile_hosts(&live, "internal", &desired()).unwrap();
        assert!(hosts_match(&live, "internal", &desired()).unwrap());
        reconcile_hosts(&live, "internal", &[]).unwrap();
        assert_eq!(fs::read_to_string(&live).unwrap(), next);
    }

    #[cfg(unix)]
    #[test]
    fn staged_success_never_masks_stale_active_generation_or_mutates_the_store() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("hosts-extra");
        let store = dir.path().join("store-hosts");
        let live = dir.path().join("hosts");
        sync_hosts_at(&staged, "internal", &desired()).unwrap();
        let old = [("api.peer.internal".into(), IpAddr::from([192, 0, 2, 1]))];
        sync_hosts_at(&store, "internal", &old).unwrap();
        let before = fs::read(&store).unwrap();
        symlink(&store, &live).unwrap();
        // Neither a second attempt nor removal may write through the symlink.
        for records in [&desired()[..], &desired()[..], &[]] {
            let err = reconcile_hosts(&live, "internal", records).unwrap_err();
            assert!(matches!(err, SystemTrustError::Unsupported(ref message)
                if message.contains("symlink") && message.contains("rebuild")));
        }
        assert_eq!(fs::read(&store).unwrap(), before);
        reconcile_hosts(&live, "internal", &old).unwrap();
        fs::remove_file(&live).unwrap();
        assert!(reconcile_hosts(&live, "internal", &desired()).is_err());
        fs::write(&live, "127.0.0.1 localhost\n").unwrap();
        reconcile_hosts(&live, "internal", &desired()).unwrap();
        assert!(hosts_match(&live, "internal", &desired()).unwrap());
        assert_eq!(fs::read(&store).unwrap(), before);
    }
}

#[test]
fn commented_imports_and_strings_do_not_steal_the_koi_module() {
    let prefix =
        "# imports = [ ./koi.nix ];\n/* imports = []; */\n{ message = \"imports = [];\";\n";
    let source = format!("{prefix} imports = [ ./hardware.nix ]; }}");
    let updated = splice_nixos_import(&source).unwrap();
    assert!(updated.starts_with(prefix));
    assert!(updated[prefix.len()..].contains("./koi.nix"));
    assert_eq!(splice_nixos_import(&updated), Some(updated));
    assert!(splice_nixos_import("# imports = [ ];").is_none());
}

#[test]
fn active_generation_must_contain_the_expected_der() {
    let first = rcgen::generate_simple_self_signed(vec!["one.invalid".into()])
        .unwrap()
        .cert
        .pem();
    let other = rcgen::generate_simple_self_signed(vec!["two.invalid".into()])
        .unwrap()
        .cert
        .pem();
    assert!(!active_trust(other.as_bytes(), first.as_bytes()));
    assert!(active_trust(
        format!("{other}{first}").as_bytes(),
        first.as_bytes()
    ));
    assert!(!active_trust(b"bad", b"bad"));
}

#[test]
fn nix_strings_and_comment_brackets_do_not_get_edited() {
    let source = "{ imports = [ # ]\n ./hardware.nix ]; note = ''\n./koi.nix\n''; }";
    let out = splice_nixos_import(source).unwrap();
    assert!(out.starts_with("{ imports = [ # ]\n ./hardware.nix "));
    assert!(strip_nixos_import(&out).ends_with("note = ''\n./koi.nix\n''; }"));
    assert!(splice_nixos_import("{ imports = [ ]; imports = []; }").is_none());
}

//! Standard Linux platform adapter (`systemd`, Debian/Arch/RHEL CA trust stores,
//! `systemd-resolved` + hosts fallback, `ufw`/`firewalld`/`nftables`, and local
//! `docker0`/`podman0` container bridges).
//!
//! Used directly with zero overrides by Debian, Ubuntu, Arch, CachyOS, and standard
//! Fedora/RHEL hosts. Archetype overrides (like [`immutable::ImmutableLinuxAdapter`])
//! wrap [`LinuxDefaultAdapter`] and override only the capabilities that differ.

pub(crate) mod bundle;
mod firewall;
pub mod immutable;
pub mod nixos;
pub mod openrc;
pub mod runit;
#[cfg(target_os = "linux")]
mod steamos;

use crate::platform::PlatformAdapter;
use crate::platform::common::render_serve_args;
use crate::platform::common::system_command;
use crate::platform::common::{
    HostProbe, InstallApplyReport, LinuxCaStore, LinuxFirewall, SystemTrustError, TrustScope,
    is_container_bridge_interface, is_process_elevated, run_checked,
};
use crate::platform::install::{
    InstallPlan, InstallScope, TargetOs, machine_scope_notes, user_scope_notes,
};
use crate::platform::network_posture::{NetworkPosture, linux_on};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

fn active_trust(bundle: &[u8], root: &[u8]) -> bool {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let Ok(expected) = CertificateDer::from_pem_slice(root) else {
        return false;
    };
    CertificateDer::pem_slice_iter(bundle).any(|cert| cert.is_ok_and(|der| der == expected))
}

/// Default Linux platform adapter.
#[derive(Clone, Debug)]
pub struct LinuxDefaultAdapter {
    pub probe: HostProbe,
}

pub(crate) const PACKAGED: &str = "/usr/bin/koi";
pub(crate) const STANDALONE: &str = "/usr/local/bin/koi";

pub(crate) fn machine_executable(source: Option<&Path>) -> &'static Path {
    // Only the exact package location is eligible. Never point a root unit at
    // an arbitrary download directory, relative argv[0], or a PATH lookup.
    let pkg = Path::new(PACKAGED);
    if source == Some(pkg) {
        pkg
    } else {
        Path::new(STANDALONE)
    }
}

pub(crate) fn machine_paths<'a>(source: &Path, standalone: &'a Path) -> (&'a Path, &'a Path) {
    let package = Path::new(PACKAGED);
    if machine_executable(Some(source)) == package {
        (package, standalone)
    } else {
        (standalone, package)
    }
}

#[test]
fn package_and_immutable_standalone_are_mutual_alternates() {
    let package = Path::new(PACKAGED);
    for path in [
        "/var/usrlocal/bin/koi",
        "/var/opt/koi/bin/koi",
        "/var/lib/koi/bin/koi",
    ] {
        let standalone = Path::new(path);
        assert_eq!(machine_paths(package, standalone), (package, standalone));
        for source in [standalone, Path::new("/tmp/usr/bin/koi")] {
            assert_eq!(machine_paths(source, standalone), (standalone, package));
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) fn prepare_machine_state(root: &Path) -> Result<(), SystemTrustError> {
    let mut dir = fs::DirBuilder::new();
    dir.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.create(root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = root.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != 0 {
            return Err(SystemTrustError::Unsupported(
                "Koi data must be a private root-owned directory".into(),
            ));
        }
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

impl LinuxDefaultAdapter {
    pub fn new(probe: HostProbe) -> Self {
        Self { probe }
    }

    /// Standard whole-machine binary location on mutable Linux hosts.
    pub fn machine_binary_path(&self) -> PathBuf {
        PathBuf::from(STANDALONE)
    }

    /// Standard whole-machine state directory on Linux hosts.
    pub fn machine_data_dir(&self) -> PathBuf {
        PathBuf::from("/var/lib/koi")
    }

    /// Shared install-plan builder parameterized by adapter ID and binary path so
    /// dry-run previews and `--apply` render the exact same systemd unit.
    pub(crate) fn plan_install_for(
        &self,
        adapter_id: &str,
        scope: InstallScope,
        dest_bin: &Path,
        relaxed_onboarding: bool,
    ) -> InstallPlan {
        match scope {
            InstallScope::Machine => {
                let bin = dest_bin.display().to_string();
                let data = self.machine_data_dir().display().to_string();
                let preview = render_linux_machine_service_unit(&bin, &data, relaxed_onboarding);
                InstallPlan {
                    adapter_id: adapter_id.to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    service_name: "koi.service".into(),
                    binary_path: bin,
                    data_dir: data,
                    certmesh_enabled: true,
                    requires_elevation: true,
                    unit_or_task_preview: preview,
                    notes: machine_scope_notes(),
                }
            }
            InstallScope::User => {
                let bin = "~/.local/bin/koi".to_owned();
                let data = "~/.local/share/koi".to_owned();
                let preview = render_linux_user_service_unit(&bin, &data);
                InstallPlan {
                    adapter_id: adapter_id.to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    service_name: "koi.service".into(),
                    binary_path: bin,
                    data_dir: data,
                    certmesh_enabled: false,
                    requires_elevation: false,
                    unit_or_task_preview: preview,
                    notes: user_scope_notes(),
                }
            }
        }
    }

    /// Shared CA install helper allowing archetype wrappers (e.g., SELinux-enforcing
    /// immutable hosts) to finalize the installed anchor path before extraction.
    pub(crate) fn install_web_root_with_hook<F>(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
        cert_path: &Path,
        mut finalize_path: F,
    ) -> Result<(), SystemTrustError>
    where
        F: FnMut(&Path) -> Result<(), SystemTrustError>,
    {
        if scope != TrustScope::Machine {
            return Err(SystemTrustError::Unsupported(
                "Linux OS trust anchors are machine-wide; run with sudo or as a system service"
                    .into(),
            ));
        }
        let fname = format!("koi-{suffix}.crt");
        match self.probe.ca_store {
            LinuxCaStore::Debian => {
                let dir = Path::new("/usr/local/share/ca-certificates");
                fs::create_dir_all(dir)?;
                let dest = dir.join(&fname);
                crate::platform::common::check_anchor(&dest, Some(cert_path))?;
                fs::copy(cert_path, &dest)?;
                finalize_path(&dest)?;
                run_checked(
                    &mut system_command("update-ca-certificates"),
                    "update-ca-certificates",
                )
            }
            LinuxCaStore::Arch => {
                let dest = Path::new("/etc/ca-certificates/trust-source/anchors").join(&fname);
                crate::platform::common::check_anchor(&dest, Some(cert_path))?;
                fs::copy(cert_path, &dest)?;
                finalize_path(&dest)?;
                run_checked(
                    system_command("trust").arg("extract-compat"),
                    "trust extract-compat",
                )
            }
            LinuxCaStore::Rhel => {
                let dest = Path::new("/etc/pki/ca-trust/source/anchors").join(&fname);
                crate::platform::common::check_anchor(&dest, Some(cert_path))?;
                fs::copy(cert_path, &dest)?;
                finalize_path(&dest)?;
                run_checked(
                    system_command("update-ca-trust").arg("extract"),
                    "update-ca-trust extract",
                )
            }
            LinuxCaStore::None if self.probe.distro_id == "guix" => {
                bundle::install(suffix, cert_path)
            }
            LinuxCaStore::None => Err(SystemTrustError::Unsupported(
                "no supported Linux CA anchor directory found".into(),
            )),
        }
    }

    /// Shared split-DNS helper allowing archetype wrappers to finalize written drop-ins.
    pub(crate) fn sync_split_dns_with_hook<F>(
        &self,
        suffix: &str,
        port: u16,
        finalize_path: F,
    ) -> Result<crate::platform::DnsMethod, SystemTrustError>
    where
        F: FnMut(&Path) -> Result<(), SystemTrustError>,
    {
        use crate::platform::DnsMethod;
        let dir = Path::new("/etc/systemd/resolved.conf.d");
        if self.probe.init_system != super::LinuxInitSystem::Systemd
            || !super::common::resolved_active()
        {
            retire_resolved(dir, suffix, || Ok(()))?;
            return Ok(DnsMethod::Hosts);
        }
        if competing_global_dns(Path::new("/etc/systemd"), port)? {
            // Falling back must also retire a previous delegation, which may
            // still name a port this process no longer serves.
            retire_resolved(dir, suffix, reload_resolved)?;
            return Ok(DnsMethod::CompetingDns);
        }
        reconcile_resolved(dir, suffix, port, finalize_path, reload_resolved)?;
        Ok(DnsMethod::Resolved)
    }

    /// Shared systemd installer parameterized by destination layout and a per-file
    /// finalization hook (e.g., `restorecon -F` on SELinux hosts).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_install_with_hooks<F>(
        &self,
        adapter_id: &str,
        resolved: &crate::platform::lifecycle::Resolved,
        mut finalize_path: F,
    ) -> Result<InstallApplyReport, SystemTrustError>
    where
        F: FnMut(&Path) -> Result<(), SystemTrustError>,
    {
        let scope = resolved.plan.scope;
        let dest_bin = PathBuf::from(&resolved.plan.binary_path);
        let data_dir = PathBuf::from(&resolved.plan.data_dir);
        let mut steps = Vec::new();
        match scope {
            InstallScope::Machine => {
                if let Some(parent) = dest_bin.parent() {
                    fs::create_dir_all(parent)?;
                }
                if Path::new("/etc/systemd/system/koi.service").try_exists()? {
                    run_checked(
                        system_command("systemctl").args(["stop", "koi.service"]),
                        "systemctl",
                    )?;
                }
                if resolved.install_binary()? {
                    steps.push(format!("Installed binary to {}", dest_bin.display()));
                    finalize_path(&dest_bin)?;
                }
                let unit_path = Path::new("/etc/systemd/system/koi.service");
                resolved.write_definition(unit_path)?;
                finalize_path(unit_path)?;
                steps.push("Wrote /etc/systemd/system/koi.service".into());
                steps.push(self.configure_firewall()?);
                run_checked(
                    system_command("systemctl").arg("daemon-reload"),
                    "systemctl daemon-reload",
                )?;
                run_checked(
                    system_command("systemctl").args(["enable", "--now", "koi.service"]),
                    "systemctl enable --now koi.service",
                )?;
                run_checked(
                    system_command("systemctl").args(["is-active", "--quiet", "koi.service"]),
                    "systemctl is-active koi",
                )?;
                steps.push("Enabled and started koi.service".into());
                Ok(InstallApplyReport {
                    adapter_id: adapter_id.to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    installed_binary: dest_bin.display().to_string(),
                    data_dir: data_dir.display().to_string(),
                    service_name: "koi.service".into(),
                    steps,
                })
            }
            InstallScope::User => {
                let home = crate::platform::common::user_directory("HOME")?;
                let user_bin = dest_bin;
                let user_data = data_dir;
                let unit_dir = home.join(".config/systemd/user");
                if resolved.install_binary()? {
                    finalize_path(&user_bin)?;
                    steps.push(format!("Installed binary to {}", user_bin.display()));
                }
                fs::create_dir_all(&unit_dir)?;
                let unit_path = unit_dir.join("koi.service");
                resolved.write_definition(&unit_path)?;
                run_checked(
                    system_command("systemctl").args(["--user", "daemon-reload"]),
                    "systemctl --user daemon-reload",
                )?;
                run_checked(
                    system_command("systemctl").args(["--user", "enable", "koi.service"]),
                    "systemctl --user enable koi.service",
                )?;
                run_checked(
                    system_command("systemctl").args(["--user", "restart", "koi.service"]),
                    "systemctl --user restart koi",
                )?;
                run_checked(
                    system_command("systemctl").args([
                        "--user",
                        "is-active",
                        "--quiet",
                        "koi.service",
                    ]),
                    "systemctl --user is-active koi",
                )?;
                steps.push("Enabled and started user systemd unit koi.service".into());
                Ok(InstallApplyReport {
                    adapter_id: adapter_id.to_owned(),
                    scope,
                    os: TargetOs::Linux,
                    installed_binary: user_bin.display().to_string(),
                    data_dir: user_data.display().to_string(),
                    service_name: "koi.service".into(),
                    steps,
                })
            }
        }
    }

    pub(crate) fn configure_firewall(&self) -> Result<String, SystemTrustError> {
        match self.probe.firewall {
            LinuxFirewall::Ufw => firewall::install_ufw()?,
            LinuxFirewall::Firewalld => firewall::install_firewalld(&self.machine_data_dir())?,
            LinuxFirewall::Nftables => {
                let current = nft_input()?;
                for (protocol, ports) in [("tcp", "{443, 5642}"), ("udp", "5353")] {
                    if !current.lines().any(|line| {
                        nft_handle(line).is_some() && line.contains(&format!("{protocol} dport "))
                    }) {
                        run_checked(
                            system_command("nft").args([
                                "add",
                                "rule",
                                "inet",
                                "filter",
                                "input",
                                protocol,
                                "dport",
                                ports,
                                "accept",
                                "comment",
                                "\"koi-managed\"",
                            ]),
                            "nft add input rule",
                        )?;
                    }
                }
                let dir = Path::new("/etc/nftables.d");
                if dir.is_dir() {
                    let path = dir.join("koi.nft");
                    let rules = render_linux_nftables_rules();
                    if let Some(current) = crate::platform::common::read_regular_file(&path)? {
                        if current != rules.as_bytes() {
                            return Err(SystemTrustError::Unsupported(
                                "Preserved edited nftables rules".into(),
                            ));
                        }
                    } else {
                        crate::platform::common::stage_public_file(&path, rules.as_bytes())?;
                    }
                }
            }
            LinuxFirewall::None => {
                return Ok(
                    "No supported active firewall detected. Check LAN access manually.".into(),
                );
            }
        }
        if let crate::platform::BridgeScan::Observed(bridges) = self.discover_container_bridges()? {
            for (iface, _) in bridges {
                self.ensure_container_bridge_firewall_rule(&iface, koi_wire::DEFAULT_HTTP_PORT)?;
            }
        }
        Ok(format!(
            "Configured {} rules (5642/tcp, 443/tcp, 5353/udp)",
            self.probe.firewall.as_str()
        ))
    }

    pub(crate) fn remove_firewall(&self, steps: &mut crate::platform::lifecycle::Cleanup) {
        use crate::platform::common::{remove_if_present, report_step};
        match self.probe.firewall {
            LinuxFirewall::Ufw => firewall::remove_ufw(steps),
            LinuxFirewall::Firewalld => firewall::remove_firewalld(&self.machine_data_dir(), steps),
            LinuxFirewall::Nftables => {
                match nft_input() {
                    Err(error) => steps.record("Inspect nftables".into(), Err(error)),
                    Ok(list) => {
                        for handle in list.lines().filter_map(nft_handle) {
                            report_step(
                                steps,
                                format!("Remove nftables handle {handle}"),
                                run_checked(
                                    system_command("nft").args([
                                        "delete",
                                        "rule",
                                        "inet",
                                        "filter",
                                        "input",
                                        "handle",
                                        &handle.to_string(),
                                    ]),
                                    "nft delete rule",
                                ),
                            );
                        }
                    }
                }
                report_step(
                    steps,
                    "Remove nftables drop-in".into(),
                    (move || {
                        let path = Path::new("/etc/nftables.d/koi.nft");
                        if let Some(current) = crate::platform::common::read_regular_file(path)?
                            && current != render_linux_nftables_rules().as_bytes()
                        {
                            return Err(SystemTrustError::Unsupported(
                                "Preserved modified nftables rules".into(),
                            ));
                        }
                        remove_if_present(path)
                    })(),
                );
            }
            LinuxFirewall::None => {}
        }
    }
}

fn nft_input() -> Result<String, SystemTrustError> {
    let out = system_command("nft")
        .args(["-a", "list", "chain", "inet", "filter", "input"])
        .output()?;
    if !out.status.success() {
        return Err(SystemTrustError::CommandFailed {
            cmd: "nft list chain".into(),
            detail: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn nft_handle(line: &str) -> Option<u64> {
    let (rule, handle) = line.rsplit_once("# handle ")?;
    rule.trim_end()
        .ends_with("comment \"koi-managed\"")
        .then(|| handle.trim().parse().ok())
        .flatten()
}

pub const GUIX_INSTALL: &str = "Guix manages Koi through Shepherd. Use packaging/guix/koi.scm with a verified static binary in your operating-system configuration. Review the generation, run guix system reconfigure on that configuration, then herd status koi. See docs/HOMELAB.md.";

impl PlatformAdapter for LinuxDefaultAdapter {
    fn id(&self) -> &'static str {
        if self.probe.distro_id == "guix" {
            "linux-guix"
        } else {
            "linux-default"
        }
    }

    fn summary(&self) -> String {
        if self.installer() == crate::platform::lifecycle::Installer::Guix {
            return "Guix System (Shepherd)".into();
        }
        format!(
            "{} (systemd · ca:{} · fw:{} · dns:{})",
            self.probe.pretty_name,
            self.probe.ca_store.as_str(),
            self.probe.firewall.as_str(),
            if self.probe.has_systemd_resolved {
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
        LinuxDefaultAdapter::machine_binary_path(self)
    }

    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan {
        if self.installer() == crate::platform::lifecycle::Installer::Guix {
            return InstallPlan {
                adapter_id:self.id().into(), scope, os:TargetOs::Linux, service_name:"koi (Shepherd)".into(),
                binary_path:"/run/current-system/profile/bin/koi".into(),data_dir:self.machine_data_dir().display().to_string(),
                certmesh_enabled:true,requires_elevation:true,unit_or_task_preview:GUIX_INSTALL.into(),
                notes:vec!["Declarative machine installation only. There is no imperative --apply or user service.".into()],
            };
        }
        let source = std::env::current_exe().ok();
        self.plan_install_for(
            self.id(),
            scope,
            machine_executable(source.as_deref()),
            relaxed_onboarding,
        )
    }

    fn detect_network_posture(
        &self,
        link: &crate::kernel::LanLink,
        trusted_fingerprints: &[String],
    ) -> NetworkPosture {
        let route_txt = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let arp_txt = fs::read_to_string("/proc/net/arp").unwrap_or_default();
        use super::common::signal;
        let iface = &link.name;
        let net = std::path::Path::new("/sys/class/net").join(iface);
        let wireless = if net.join("wireless").exists() || net.join("phy80211").exists() {
            Some(true)
        } else if net.join("device").exists()
            && std::fs::read_to_string(net.join("type")).is_ok_and(|s| s.trim() == "1")
        {
            Some(false)
        } else {
            None
        };
        let chassis = std::fs::read_to_string("/sys/class/dmi/id/chassis_type").unwrap_or_default();
        let portable = linux_portable(&chassis).or_else(|| {
            signal("systemd-detect-virt", &[])
                .filter(|s| s != "none")
                .map(|_| false)
        });
        let zone = signal("firewall-cmd", &["--get-zone-of-interface", iface])
            .filter(|s| s != "no zone")
            .or_else(|| {
                let uuid = signal(
                    "nmcli",
                    &["-g", "GENERAL.CON-UUID", "device", "show", iface],
                )?;
                signal(
                    "nmcli",
                    &["-g", "connection.zone", "connection", "show", "uuid", &uuid],
                )
            });
        linux_on(Some(iface), &route_txt, &arp_txt, trusted_fingerprints).with_unix_signals(
            zone.as_deref(),
            wireless,
            portable,
            trusted_fingerprints,
        )
    }

    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        self.install_web_root_with_hook(scope, suffix, cert_path, |_| Ok(()))
    }

    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        if scope != TrustScope::Machine {
            return Err(SystemTrustError::Unsupported(
                "Linux requires machine trust".into(),
            ));
        }
        if self.probe.distro_id == "guix" {
            return bundle::remove(suffix);
        }
        let fname = format!("koi-{suffix}.crt");
        let debian = Path::new("/usr/local/share/ca-certificates").join(&fname);
        if debian.exists() {
            crate::platform::common::check_anchor(&debian, None)?;
            crate::platform::common::remove_if_present(&debian)?;
            run_checked(
                system_command("update-ca-certificates").arg("--fresh"),
                "update-ca-certificates",
            )?;
        }
        let arch = Path::new("/etc/ca-certificates/trust-source/anchors").join(&fname);
        if arch.exists() {
            crate::platform::common::check_anchor(&arch, None)?;
            crate::platform::common::remove_if_present(&arch)?;
            run_checked(
                system_command("trust").arg("extract-compat"),
                "trust extract-compat",
            )?;
        }
        let rhel = Path::new("/etc/pki/ca-trust/source/anchors").join(&fname);
        if rhel.exists() {
            crate::platform::common::check_anchor(&rhel, None)?;
            crate::platform::common::remove_if_present(&rhel)?;
            run_checked(
                system_command("update-ca-trust").arg("extract"),
                "update-ca-trust extract",
            )?;
        }
        Ok(())
    }

    fn retire_anchor(
        &self,
        suffix: &crate::platform::DnsSuffix,
        expected: &std::path::Path,
    ) -> Result<(), SystemTrustError> {
        if self.probe.distro_id == "guix" {
            return bundle::remove_matching(suffix, &fs::read_to_string(expected)?);
        }
        for dir in [
            "/usr/local/share/ca-certificates",
            "/etc/ca-certificates/trust-source/anchors",
            "/etc/pki/ca-trust/source/anchors",
        ] {
            crate::platform::common::check_anchor(
                &Path::new(dir).join(format!("koi-{suffix}.crt")),
                Some(expected),
            )?;
        }
        self.remove_web_root_cert(TrustScope::Machine, suffix)
    }
    fn native_dns(
        &self,
        suffix: &crate::platform::DnsSuffix,
        port: u16,
    ) -> Result<crate::platform::DnsMethod, SystemTrustError> {
        self.sync_split_dns_with_hook(suffix, port, |_| Ok(()))
    }

    fn remove_native_dns(
        &self,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        retire_resolved(Path::new("/etc/systemd/resolved.conf.d"), suffix, || {
            if super::common::resolved_active() {
                reload_resolved()?;
            }
            Ok(())
        })
    }

    fn installer(&self) -> crate::platform::lifecycle::Installer {
        use crate::platform::lifecycle::Installer;
        if self.probe.distro_id == "guix" {
            Installer::Guix
        } else {
            Installer::Systemd
        }
    }
    fn apply_install_impl(
        &self,
        resolved: &crate::platform::lifecycle::Resolved,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        self.apply_install_with_hooks(self.id(), resolved, |_| Ok(()))
    }

    fn apply_uninstall_impl(
        &self,
        scope: InstallScope,
    ) -> Result<crate::platform::lifecycle::Cleanup, SystemTrustError> {
        if self.installer() == crate::platform::lifecycle::Installer::Guix {
            return Err(SystemTrustError::Unsupported(GUIX_INSTALL.into()));
        }
        let mut steps = crate::platform::lifecycle::Cleanup::default();
        match scope {
            InstallScope::Machine => {
                if Path::new("/etc/systemd/system/koi.service").try_exists()? {
                    crate::platform::common::run_checked(
                        system_command("systemctl").args(["disable", "--now", "koi.service"]),
                        "systemctl",
                    )?;
                }
                crate::platform::lifecycle::remove_definition(
                    Path::new("/etc/systemd/system/koi.service"),
                    &self.machine_data_dir(),
                )?;
                crate::platform::common::run_checked(
                    system_command("systemctl").arg("daemon-reload"),
                    "systemctl",
                )?;
                steps.push("Disabled and removed /etc/systemd/system/koi.service".into());
                self.remove_firewall(&mut steps);
            }
            InstallScope::User => {
                let home = crate::platform::common::user_directory("HOME")?;
                if home.join(".config/systemd/user/koi.service").try_exists()? {
                    crate::platform::common::run_checked(
                        system_command("systemctl").args([
                            "--user",
                            "disable",
                            "--now",
                            "koi.service",
                        ]),
                        "systemctl",
                    )?;
                }
                crate::platform::lifecycle::remove_definition(
                    &home.join(".config/systemd/user/koi.service"),
                    &home.join(".local/share/koi"),
                )?;
                crate::platform::common::run_checked(
                    system_command("systemctl").args(["--user", "daemon-reload"]),
                    "systemctl",
                )?;
                steps.push("Disabled and removed user systemd unit koi.service".into());
            }
        }
        Ok(steps)
    }

    fn discover_container_bridges(&self) -> std::io::Result<crate::platform::BridgeScan> {
        let mut out = Vec::new();
        let ifaces = if_addrs::get_if_addrs()?;
        for iface in ifaces {
            if iface.is_loopback() || !is_container_bridge_interface(&iface.name) {
                continue;
            }
            if let IpAddr::V4(v4) = iface.ip()
                && crate::kernel::lan::usable_address(IpAddr::V4(v4))
                && !out.iter().any(|(_, ip)| *ip == v4)
            {
                out.push((iface.name, v4));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(crate::platform::BridgeScan::Observed(out))
    }

    fn ensure_container_bridge_firewall_rule(
        &self,
        iface: &str,
        port: u16,
    ) -> Result<(), SystemTrustError> {
        if !is_process_elevated() || !is_container_bridge_interface(iface) || port == 0 {
            return Err(SystemTrustError::Unsupported(
                "requires elevation and a known bridge and port".into(),
            ));
        }
        match self.probe.firewall {
            LinuxFirewall::Ufw => firewall::bridge(iface, port, false)?,
            LinuxFirewall::Firewalld => firewall::firewalld(
                &self.machine_data_dir(),
                &format!("{port}/tcp"),
                true,
                false,
            )?,
            LinuxFirewall::Nftables | LinuxFirewall::None => {}
        }
        Ok(())
    }
}

fn retire_resolved(
    dir: &Path,
    suffix: &str,
    reload: impl FnOnce() -> Result<(), SystemTrustError>,
) -> Result<(), SystemTrustError> {
    let conf = dir.join(format!("koi-{suffix}.conf"));
    let pending = conf.with_extension("conf.pending");

    if conf.try_exists()? || pending.try_exists()? {
        if conf.try_exists()? {
            if !conf.symlink_metadata()?.is_file()
                || !owned_resolved(&fs::read_to_string(&conf)?, suffix)
            {
                return Err(SystemTrustError::Unsupported(
                    "Unmanaged resolver file".into(),
                ));
            }
            crate::platform::common::stage_public_file(&pending, b"")?;
            fs::remove_file(&conf)?;
        }
        reload()?;
        fs::remove_file(pending)?;
    }
    Ok(())
}

fn reload_resolved() -> Result<(), SystemTrustError> {
    run_checked(
        system_command("systemctl").args(["reload-or-restart", "systemd-resolved"]),
        "systemctl reload-or-restart systemd-resolved",
    )
}

fn server(port: u16) -> String {
    if port == 53 {
        "127.0.0.1".to_owned()
    } else {
        format!("127.0.0.1:{port}")
    }
}

/// A route-only domain does not select a particular global server.
/// Empty assignments reset the server list in configuration order.
fn competing_entries<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>, port: u16) -> bool {
    let expected = server(port);
    let mut competing = false;
    for (name, text) in files {
        if name.starts_with("koi-") && name.ends_with(".conf") {
            continue;
        }
        let mut resolve = true;
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') {
                resolve = line == "[Resolve]";
                continue;
            }
            let Some((key, values)) = line.split_once('=') else {
                continue;
            };
            if !resolve || key.trim() != "DNS" {
                continue;
            }
            let mut values = values
                .split_whitespace()
                .take_while(|v| !v.starts_with(['#', ';']))
                .peekable();
            if values.peek().is_none() {
                competing = false;
            } else if values.any(|v| v != expected) {
                competing = true;
            }
        }
    }
    competing
}

fn competing_global_dns(base: &Path, port: u16) -> std::io::Result<bool> {
    let mut files = Vec::new();
    let main = base.join("resolved.conf");
    if main.try_exists()? {
        files.push(("resolved.conf".to_owned(), fs::read_to_string(main)?));
    }
    let dir = base.join("resolved.conf.d");
    if dir.try_exists()? {
        let mut paths = fs::read_dir(dir)?
            .map(|e| e.map(|v| v.path()))
            .collect::<Result<Vec<_>, _>>()?;
        paths.sort();
        for path in paths {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(".conf") && !name.starts_with("koi-") {
                files.push((name.to_owned(), fs::read_to_string(&path)?));
            }
        }
    }
    Ok(competing_entries(
        files
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_str())),
        port,
    ))
}

fn owned_resolved(data: &str, suffix: &str) -> bool {
    let port = data
        .lines()
        .find_map(|v| v.strip_prefix("DNS=127.0.0.1:"))
        .and_then(|v| v.parse().ok())
        .unwrap_or(53);
    data == render_systemd_resolved_dropin(suffix, port)
}

/// Record the intent before replacing the file. A crash or failed reload leaves
/// a non-.conf marker so the next attempt can retry without rewriting the rule.
fn reconcile_resolved(
    dir: &Path,
    suffix: &str,
    port: u16,
    mut finalize: impl FnMut(&Path) -> Result<(), SystemTrustError>,
    reload: impl FnOnce() -> Result<(), SystemTrustError>,
) -> Result<(), SystemTrustError> {
    let conf = dir.join(format!("koi-{suffix}.conf"));
    let pending = conf.with_extension("conf.pending");
    let desired = render_systemd_resolved_dropin(suffix, port);
    let changed = match fs::read(&conf) {
        Ok(bytes)
            if conf.symlink_metadata()?.is_file()
                && owned_resolved(&String::from_utf8_lossy(&bytes), suffix) =>
        {
            bytes != desired.as_bytes()
        }
        Ok(_) => {
            return Err(SystemTrustError::Unsupported(
                "Unmanaged resolver file".into(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(err) => return Err(err.into()),
    };
    if changed {
        fs::create_dir_all(dir)?;
        crate::platform::common::stage_public_file(&pending, b"")?;
        crate::platform::common::stage_public_file(&conf, desired.as_bytes())?;
    } else if !pending.try_exists()? {
        return Ok(());
    }
    finalize(&conf)?;
    reload()?;
    if fs::read_to_string(&conf)? != desired {
        return Err(SystemTrustError::Unsupported(
            "Resolver configuration changed during reload".into(),
        ));
    }
    fs::remove_file(pending)?;
    Ok(())
}

/// Pure helper rendering a Linux `systemd-resolved` split-DNS drop-in for `suffix`.
pub fn render_systemd_resolved_dropin(suffix: &str, port: u16) -> String {
    let address = server(port);
    format!("# Managed by Koi (ADR-049)\n[Resolve]\nDNS={address}\nDomains=~{suffix}\n")
}

/// Pure helper rendering the Koi nftables drop-in snippet when pure `nftables` is active.
pub fn render_linux_nftables_rules() -> String {
    "# Managed by Koi (ADR-049)\n\
     table inet filter {\n\
       chain input {\n\
         tcp dport { 443, 5642 } accept comment \"koi-managed\"\n\
         udp dport 5353 accept comment \"koi-managed\"\n\
       }\n\
     }\n"
    .to_owned()
}

const SYSTEMD_SANDBOX_DIRECTIVES: &str = "\
Environment=MALLOC_ARENA_MAX=2\n\
TimeoutStopSec=15\n\
LimitCORE=0\n\
NoNewPrivileges=yes\n\
PrivateTmp=yes\n\
ProtectClock=yes\n\
ProtectControlGroups=yes\n\
ProtectKernelLogs=yes\n\
ProtectKernelModules=yes\n\
ProtectKernelTunables=yes\n\
LockPersonality=yes\n\
RestrictRealtime=yes\n\
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n\
SystemCallArchitectures=native\n";

/// Pure helper rendering a Linux per-user systemd unit (zero elevation, ADR-049).
pub fn render_linux_user_service_unit(binary_path: &str, data_dir: &str) -> String {
    let binary_path = unit_arg(binary_path);
    let args = systemd_args(InstallScope::User, data_dir, false);
    format!(
        "[Unit]\n\
         Description=Koi local-network daemon (user scope)\n\n\
         [Service]\n\
         ExecStart={binary_path} {args}\n\
         Restart=on-failure\n\
         {SYSTEMD_SANDBOX_DIRECTIVES}\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

fn service_account(user: &str) -> Result<String, SystemTrustError> {
    let valid = !user.is_empty()
        && user.len() <= 32
        && user != "root"
        && user.as_bytes()[0].is_ascii_lowercase()
        && user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !valid {
        return Err(SystemTrustError::Unsupported(format!(
            "invalid non-root service user `{user}` (expected lowercase POSIX username, e.g. `koi`)"
        )));
    }
    let header = format!(
        "User={user}\nGroup={user}\nRuntimeDirectory=koi\nRuntimeDirectoryMode=0755\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nStateDirectory=koi\nStateDirectoryMode=0700\n"
    );
    Ok(header)
}

/// Pure helper rendering a Linux whole-machine systemd unit with automatic system trust.
pub fn render_linux_machine_service_unit(
    binary_path: &str,
    data_dir: &str,
    relaxed_onboarding: bool,
) -> String {
    machine_unit(
        binary_path,
        data_dir,
        &crate::platform::lifecycle::Options {
            relaxed: relaxed_onboarding,
            ..Default::default()
        },
    )
    .expect("unrestricted service")
}
pub(crate) fn machine_unit(
    binary_path: &str,
    data_dir: &str,
    options: &crate::platform::lifecycle::Options,
) -> Result<String, SystemTrustError> {
    let mount = if binary_path == "/opt/koi/bin/koi" {
        "RequiresMountsFor=/opt/koi/bin\n"
    } else {
        ""
    };
    let binary_path = unit_arg(binary_path);
    let mut settings = String::new();
    if let Some(account) = &options.account {
        settings.push_str(&service_account(account)?)
    }
    if options.sealed {
        use super::seal::{CREDENTIAL, HOST_BLOB};
        let path = unit_arg(&format!("{data_dir}/{HOST_BLOB}"));
        settings.push_str(&format!("LoadCredentialEncrypted={CREDENTIAL}:{path}\n"));
    }
    let args = super::common::machine_args(data_dir, options)
        .iter()
        .map(|a| unit_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!(
        "[Unit]\n\
         Description=Koi whole-machine local-network daemon (ADR-049)\n\
         After=network-online.target\n\
         Wants=network-online.target\n{mount}\n\
         [Service]\n\
{settings}Type=simple\n\
         ExecStart={binary_path} {args}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
         {SYSTEMD_SANDBOX_DIRECTIVES}\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

#[cfg(test)]
mod resolved_tests {
    use super::*;

    #[test]
    fn system_service_uses_only_known_binary_locations() {
        assert_eq!(
            machine_executable(Some(Path::new(PACKAGED))),
            Path::new(PACKAGED)
        );
        for source in [
            None,
            Some(Path::new("/tmp/koi")),
            Some(Path::new("koi")),
            Some(Path::new("/home/user/usr/bin/koi")),
        ] {
            assert_eq!(machine_executable(source), Path::new(STANDALONE));
        }
    }

    #[test]
    fn unprivileged_service_unit_sets_least_privilege_user_and_rejects_root() {
        let render = |user: &str| {
            machine_unit(
                "/usr/local/bin/koi",
                "/var/lib/koi",
                &crate::platform::lifecycle::Options {
                    account: Some(user.into()),
                    ..Default::default()
                },
            )
        };
        let unpriv = render("koi").expect("valid user");
        assert!(unpriv.contains("\nUser=koi\nGroup=koi\n"));
        assert!(unpriv.contains("\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"));
        assert!(unpriv.contains("\nStateDirectory=koi\nStateDirectoryMode=0700\n"));
        assert!(unpriv.contains("--no-auto-system-trust"));
        assert!(!unpriv.contains("--auto-system-trust"));

        assert!(render("root").is_err());
        assert!(render("bad\nExecStart=/bin/sh").is_err());
    }

    #[test]
    fn fallback_retires_only_owned_rules_and_retries_interrupted_reload() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path();
        let conf = dir.join("koi-internal.conf");
        let other = dir.join("upstream.conf");
        fs::write(&conf, render_systemd_resolved_dropin("internal", 53)).unwrap();
        fs::write(&other, "DNS=192.0.2.1").unwrap();
        assert!(
            retire_resolved(dir, "internal", || Err(SystemTrustError::Unsupported(
                "failed".into()
            )))
            .is_err()
        );
        assert!(!conf.exists());
        let mut reloads = 0;
        for _ in 0..2 {
            retire_resolved(dir, "internal", || {
                reloads += 1;
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(reloads, 1);
        fs::write(&conf, "# custom").unwrap();
        assert!(retire_resolved(dir, "internal", || panic!()).is_err());
        assert_eq!(fs::read_to_string(conf).unwrap(), "# custom");
        assert_eq!(fs::read_to_string(other).unwrap(), "DNS=192.0.2.1");
    }

    #[test]
    fn global_dns_competition_and_owned_dropin_migration() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("resolved.conf.d");
        fs::create_dir(&dir).unwrap();
        let conf = dir.join("koi-internal.conf");
        fs::write(&conf, render_systemd_resolved_dropin("internal", 53)).unwrap();
        fs::write(
            base.path().join("resolved.conf"),
            "[Resolve]\n# DNS=10.0.0.1\n;DNS=foo\nFallbackDNS=9.9.9.9\n",
        )
        .unwrap();
        assert!(!competing_global_dns(base.path(), 5354).unwrap());
        fs::write(
            dir.join("custom.conf"),
            "[Resolve]\n DNS = 127.0.0.1:5354 192.0.2.1\n",
        )
        .unwrap();
        assert!(competing_global_dns(base.path(), 5354).unwrap());
        assert!(!competing_entries(
            [
                ("koi-old.conf", "DNS=9.9.9.9"),
                ("a.conf", "DNS=8.8.8.8\nDNS=\nDNS=127.0.0.1:5354")
            ],
            5354
        ));
        let mut finalizes = 0;
        let mut reloads = 0;
        for _ in 0..3 {
            reconcile_resolved(
                &dir,
                "internal",
                5354,
                |_| {
                    finalizes += 1;
                    Ok(())
                },
                || {
                    reloads += 1;
                    Ok(())
                },
            )
            .unwrap();
        }
        assert_eq!((finalizes, reloads), (1, 1));
        assert!(
            fs::read_to_string(&conf)
                .unwrap()
                .contains("DNS=127.0.0.1:5354\nDomains=~internal")
        );
        fs::write(&conf, "foreign").unwrap();
        assert!(reconcile_resolved(&dir, "internal", 5354, |_| Ok(()), || Ok(())).is_err());
        assert_eq!(fs::read_to_string(conf).unwrap(), "foreign");
    }

    #[test]
    fn failed_reload_retries_after_restart_without_rewriting() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            reconcile_resolved(
                dir.path(),
                "internal",
                5354,
                |_| Ok(()),
                || Err(SystemTrustError::Unsupported("reload failed".into()))
            )
            .is_err()
        );
        let conf = dir.path().join("koi-internal.conf");
        let pending = dir.path().join("koi-internal.conf.pending");
        assert!(pending.exists());
        let stamp = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        fs::File::options()
            .write(true)
            .open(&conf)
            .unwrap()
            .set_modified(stamp)
            .unwrap();
        let mut retries = 0;
        for _ in 0..2 {
            reconcile_resolved(
                dir.path(),
                "internal",
                5354,
                |_| Ok(()),
                || {
                    retries += 1;
                    Ok(())
                },
            )
            .unwrap();
        }
        assert_eq!(retries, 1);
        assert!(!pending.exists());
        assert_eq!(fs::metadata(conf).unwrap().modified().unwrap(), stamp);
    }
}

#[test]
fn cleanup_only_selects_exact_managed_nft_handles() {
    assert_eq!(
        nft_handle(r#"udp dport 5353 accept comment "koi-managed" # handle 42"#),
        Some(42)
    );
    assert_eq!(nft_handle(r#"comment "not-koi-managed" # handle 6"#), None);
    assert_eq!(nft_handle(r#"comment "koi-managed" # handle 2 junk"#), None);
}

fn unit_arg(arg: &str) -> String {
    let escaped = arg.replace('%', "%%").replace('$', "$$");
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\\' | '\'' | '"'))
    {
        format!(
            "\"{}\"",
            escaped
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        )
    } else {
        escaped
    }
}
fn systemd_args(scope: InstallScope, data_dir: &str, relaxed: bool) -> String {
    render_serve_args(scope, data_dir, relaxed)
        .iter()
        .map(|a| unit_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn linux_portable(class: &str) -> Option<bool> {
    match class.trim().parse::<u8>().ok()? {
        8..=11 | 14 | 30..=32 => Some(true),
        3..=7 | 13 | 15..=17 | 23 | 24 | 28 | 29 | 33..=36 => Some(false),
        _ => None,
    }
}
#[test]
fn linux_chassis_signals() {
    assert_eq!(linux_portable("4"), Some(false));
    assert_eq!(linux_portable("3"), Some(false));
    assert_eq!(linux_portable("10"), Some(true));
    assert_eq!(linux_portable("2"), None);
}

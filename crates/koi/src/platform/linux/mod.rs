//! Standard Linux platform adapter (`systemd`, Debian/Arch/RHEL CA trust stores,
//! `systemd-resolved` + hosts fallback, `ufw`/`firewalld`/`nftables`, and local
//! `docker0`/`podman0` container bridges).
//!
//! Used directly with zero overrides by Debian, Ubuntu, Arch, CachyOS, and standard
//! Fedora/RHEL hosts. Archetype overrides (like [`immutable::ImmutableLinuxAdapter`])
//! wrap [`LinuxDefaultAdapter`] and override only the capabilities that differ.

pub(crate) mod bundle;
pub mod immutable;
pub mod nixos;
pub mod openrc;
pub mod runit;

use crate::platform::PlatformAdapter;
use crate::platform::common::render_serve_args;
use crate::platform::common::system_command;
use crate::platform::common::{
    HostProbe, InstallApplyReport, LinuxCaStore, LinuxFirewall, SystemTrustError, TrustScope,
    is_container_bridge_interface, is_process_elevated, run_checked, same_path,
    strip_managed_hosts_file, sync_managed_hosts_file,
};
use crate::platform::install::{
    InstallPlan, InstallScope, TargetOs, machine_scope_notes, user_scope_notes,
};
use crate::platform::network_posture::{NetworkPosture, linux_on};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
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

const PACKAGED: &str = "/usr/bin/koi";
const STANDALONE: &str = "/usr/local/bin/koi";

fn machine_executable(source: Option<&Path>) -> &'static Path {
    // Only the exact package location is eligible. Never point a root unit at
    // an arbitrary download directory, relative argv[0], or a PATH lookup.
    let pkg = Path::new(PACKAGED);
    if source == Some(pkg) {
        pkg
    } else {
        Path::new(STANDALONE)
    }
}

pub(crate) fn check_package_owner(source: &Path) -> Result<(), SystemTrustError> {
    #[cfg(target_os = "linux")]
    {
        let other = if source == Path::new(PACKAGED) {
            STANDALONE
        } else {
            PACKAGED
        };
        if Path::new(other).try_exists()? {
            return Err(SystemTrustError::Unsupported(format!(
                "Found {other}. Use a single installation method. See docs/MIGRATION.md before switching."
            )));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = source;
    Ok(())
}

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
        F: FnMut(&Path),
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
                finalize_path(&dest);
                run_checked(
                    &mut system_command("update-ca-certificates"),
                    "update-ca-certificates",
                )
            }
            LinuxCaStore::Arch => {
                let dest = Path::new("/etc/ca-certificates/trust-source/anchors").join(&fname);
                crate::platform::common::check_anchor(&dest, Some(cert_path))?;
                fs::copy(cert_path, &dest)?;
                finalize_path(&dest);
                run_checked(
                    system_command("trust").arg("extract-compat"),
                    "trust extract-compat",
                )
            }
            LinuxCaStore::Rhel => {
                let dest = Path::new("/etc/pki/ca-trust/source/anchors").join(&fname);
                crate::platform::common::check_anchor(&dest, Some(cert_path))?;
                fs::copy(cert_path, &dest)?;
                finalize_path(&dest);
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
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
        finalize_path: F,
    ) -> Result<String, SystemTrustError>
    where
        F: FnMut(&Path),
    {
        if dns_bind_port == Some(53) && self.probe.has_systemd_resolved {
            // A changing mesh affects the hosts block, not resolved's suffix rule.
            // Keep the fallback useful even while a failed reload is pending.
            return sync_resolved_and_hosts(
                Path::new("/etc/systemd/resolved.conf.d"),
                suffix,
                finalize_path,
                reload_resolved,
                || sync_managed_hosts_file(suffix, host_records),
            );
        }
        sync_managed_hosts_file(suffix, host_records)?;
        Ok("hosts".to_owned())
    }

    /// Shared systemd installer parameterized by destination layout and a per-file
    /// finalization hook (e.g., `restorecon -F` on SELinux hosts).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_install_with_hooks<F>(
        &self,
        adapter_id: &str,
        scope: InstallScope,
        source_binary: &Path,
        dest_bin: PathBuf,
        data_dir: PathBuf,
        relaxed_onboarding: bool,
        mut finalize_path: F,
    ) -> Result<InstallApplyReport, SystemTrustError>
    where
        F: FnMut(&Path),
    {
        let mut steps = Vec::new();
        match scope {
            InstallScope::Machine => {
                if let Some(parent) = dest_bin.parent() {
                    fs::create_dir_all(parent)?;
                }
                prepare_machine_state(&data_dir)?;
                let sealed = data_dir.join(super::seal::HOST_BLOB).try_exists()?;
                let replace = !same_path(source_binary, &dest_bin);
                let token = super::profile::enabled(&data_dir)?;
                let package = dest_bin == Path::new(PACKAGED);
                if package && source_binary != Path::new(PACKAGED) {
                    return Err(SystemTrustError::Unsupported(
                        "refusing to replace the package manager's Koi".into(),
                    ));
                }
                if replace || sealed || token || package {
                    // Stop any running koi.service before replacing the binary (avoids ETXTBSY).
                    if Path::new("/etc/systemd/system/koi.service").try_exists()? {
                        crate::platform::common::run_checked(
                            system_command("systemctl").args(["stop", "koi.service"]),
                            "systemctl",
                        )?;
                    }
                }
                if package {
                    steps.push("The package manager owns /usr/bin/koi. Restart the service after upgrading the package.".into());
                } else {
                    if replace {
                        crate::platform::common::install_binary_atomic(
                            source_binary,
                            &dest_bin,
                            &data_dir,
                        )?;
                        steps.push(format!("Installed binary to {}", dest_bin.display()));
                    }
                    finalize_path(&dest_bin);
                }
                let unit_path = Path::new("/etc/systemd/system/koi.service");
                let unit = render_linux_machine_service_unit(
                    &dest_bin.display().to_string(),
                    &data_dir.display().to_string(),
                    relaxed_onboarding,
                );
                let unit = if sealed {
                    steps.push("Configured encrypted journal credential for koi.service".into());
                    sealed_unit(&unit, &data_dir.display().to_string())
                } else {
                    unit
                };
                let unit = if token {
                    super::profile::protect_command(&unit)?
                } else {
                    unit
                };
                crate::platform::common::stage_public_file(unit_path, unit.as_bytes())?;
                finalize_path(unit_path);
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
                let bin_dir = home.join(".local/bin");
                let user_bin = bin_dir.join("koi");
                let user_data = home.join(".local/share/koi");
                let unit_dir = home.join(".config/systemd/user");
                if crate::platform::common::install_binary_atomic(
                    source_binary,
                    &user_bin,
                    &user_data,
                )? {
                    finalize_path(&user_bin);
                    steps.push(format!("Installed binary to {}", user_bin.display()));
                }
                fs::create_dir_all(&unit_dir)?;
                let unit_path = unit_dir.join("koi.service");
                let unit = render_linux_user_service_unit(
                    &user_bin.display().to_string(),
                    &user_data.display().to_string(),
                );
                fs::write(&unit_path, unit)?;
                run_checked(
                    system_command("systemctl").args(["--user", "daemon-reload"]),
                    "systemctl --user daemon-reload",
                )?;
                run_checked(
                    system_command("systemctl").args(["--user", "enable", "--now", "koi.service"]),
                    "systemctl --user enable --now koi.service",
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
            LinuxFirewall::Ufw => {
                for (port, label) in [
                    ("5642/tcp", "Koi Certmesh Peer"),
                    ("443/tcp", "Koi Pond HTTPS"),
                    ("5353/udp", "Koi mDNS"),
                ] {
                    run_checked(
                        system_command("ufw").args(["allow", port, "comment", label]),
                        "ufw allow",
                    )?;
                }
            }
            LinuxFirewall::Firewalld => {
                run_checked(
                    system_command("firewall-cmd").args([
                        "--permanent",
                        "--add-port=5642/tcp",
                        "--add-port=443/tcp",
                        "--add-port=5353/udp",
                    ]),
                    "firewalld add ports",
                )?;
                run_checked(
                    system_command("firewall-cmd").arg("--reload"),
                    "firewalld reload",
                )?;
            }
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
                    fs::write(dir.join("koi.nft"), render_linux_nftables_rules())?;
                }
            }
            LinuxFirewall::None => {
                return Ok(
                    "No supported active firewall detected. Check LAN access manually.".into(),
                );
            }
        }
        for (iface, _) in self.discover_container_bridges() {
            self.ensure_container_bridge_firewall_rule(&iface, koi_wire::DEFAULT_HTTP_PORT)?;
        }
        Ok(format!(
            "Configured {} rules (5642/tcp, 443/tcp, 5353/udp)",
            self.probe.firewall.as_str()
        ))
    }

    pub(crate) fn remove_firewall(&self, steps: &mut Vec<String>) {
        use crate::platform::common::{remove_if_present, report_step};
        match self.probe.firewall {
            LinuxFirewall::Ufw => {
                for port in ["5642/tcp", "443/tcp", "5353/udp"] {
                    report_step(
                        steps,
                        format!("Remove UFW rule {port}"),
                        run_checked(
                            system_command("ufw").args(["delete", "allow", port]),
                            "ufw delete",
                        ),
                    );
                }
                for iface in crate::kernel::lan::WORKLOAD_BRIDGES {
                    report_step(
                        steps,
                        format!("Remove UFW bridge rule {iface}"),
                        run_checked(
                            system_command("ufw").args([
                                "delete", "allow", "in", "on", iface, "to", "any", "port", "5641",
                                "proto", "tcp",
                            ]),
                            "ufw delete bridge",
                        ),
                    );
                }
            }
            LinuxFirewall::Firewalld => {
                for (label, args) in [
                    (
                        "runtime Docker bridge",
                        &["--zone=docker", "--remove-port=5641/tcp"][..],
                    ),
                    (
                        "permanent ports",
                        &[
                            "--permanent",
                            "--remove-port=5642/tcp",
                            "--remove-port=443/tcp",
                            "--remove-port=5353/udp",
                        ][..],
                    ),
                    ("reload", &["--reload"][..]),
                ] {
                    report_step(
                        steps,
                        format!("firewalld {label}"),
                        run_checked(system_command("firewall-cmd").args(args), "firewall-cmd"),
                    );
                }
            }
            LinuxFirewall::Nftables => {
                match nft_input() {
                    Err(error) => {
                        steps.push(format!("Warning: could not inspect nftables ({error})"))
                    }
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
                    remove_if_present("/etc/nftables.d/koi.nft"),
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
        if self.id() == "linux-guix" {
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
        if self.id() == "linux-guix" {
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
        self.install_web_root_with_hook(scope, suffix, cert_path, |_| {})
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

    fn sync_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<String, SystemTrustError> {
        self.sync_split_dns_with_hook(suffix, dns_bind_port, host_records, |_| {})
    }

    fn remove_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        let conf = Path::new("/etc/systemd/resolved.conf.d").join(format!("koi-{suffix}.conf"));
        let pending = conf.with_extension("conf.pending");
        strip_managed_hosts_file(suffix)?;
        if conf.try_exists()? || pending.try_exists()? {
            if conf.try_exists()? {
                if !conf.symlink_metadata()?.is_file()
                    || fs::read_to_string(&conf)? != render_systemd_resolved_dropin(suffix)
                {
                    return Err(SystemTrustError::Unsupported(
                        "Unmanaged resolver file".into(),
                    ));
                }
                fs::write(&pending, [])?;
                fs::remove_file(&conf)?;
            }
            reload_resolved()?;
            fs::remove_file(pending)?;
        }
        Ok(())
    }

    fn apply_install_impl(
        &self,
        scope: InstallScope,
        source_binary: &Path,
        relaxed_onboarding: bool,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        if self.id() == "linux-guix" {
            return Err(SystemTrustError::Unsupported(GUIX_INSTALL.into()));
        }
        if scope == InstallScope::Machine {
            check_package_owner(source_binary)?;
        }
        self.apply_install_with_hooks(
            self.id(),
            scope,
            source_binary,
            machine_executable(Some(source_binary)).to_owned(),
            self.machine_data_dir(),
            relaxed_onboarding,
            |_| {},
        )
    }

    fn apply_uninstall_impl(&self, scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
        if self.id() == "linux-guix" {
            return Err(SystemTrustError::Unsupported(GUIX_INSTALL.into()));
        }
        let mut steps = Vec::new();
        match scope {
            InstallScope::Machine => {
                crate::platform::common::run_checked(
                    system_command("systemctl").args(["disable", "--now", "koi.service"]),
                    "systemctl",
                )?;
                crate::platform::common::remove_if_present("/etc/systemd/system/koi.service")?;
                crate::platform::common::run_checked(
                    system_command("systemctl").arg("daemon-reload"),
                    "systemctl",
                )?;
                steps.push("Disabled and removed /etc/systemd/system/koi.service".into());
                self.remove_firewall(&mut steps);
            }
            InstallScope::User => {
                let home = crate::platform::common::user_directory("HOME")?;
                crate::platform::common::run_checked(
                    system_command("systemctl").args(["--user", "disable", "--now", "koi.service"]),
                    "systemctl",
                )?;
                crate::platform::common::remove_if_present(
                    home.join(".config/systemd/user/koi.service"),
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

    fn discover_container_bridges(&self) -> Vec<(String, Ipv4Addr)> {
        let mut out = Vec::new();
        let Ok(ifaces) = if_addrs::get_if_addrs() else {
            return out;
        };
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
        out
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
        let port_str = port.to_string();
        match self.probe.firewall {
            LinuxFirewall::Ufw => {
                crate::platform::common::run_checked(
                    system_command("ufw").args([
                        "allow",
                        "in",
                        "on",
                        iface,
                        "to",
                        "any",
                        "port",
                        &port_str,
                        "proto",
                        "tcp",
                        "comment",
                        "Koi Container Bridge",
                    ]),
                    "ufw",
                )?;
            }
            LinuxFirewall::Firewalld => {
                let port_proto = format!("{port}/tcp");
                crate::platform::common::run_checked(
                    system_command("firewall-cmd")
                        .args(["--zone=docker", &format!("--add-port={port_proto}")]),
                    "firewall-cmd",
                )?;
            }
            LinuxFirewall::Nftables | LinuxFirewall::None => {}
        }
        Ok(())
    }
}

fn reload_resolved() -> Result<(), SystemTrustError> {
    run_checked(
        system_command("systemctl").args(["reload-or-restart", "systemd-resolved"]),
        "systemctl reload-or-restart systemd-resolved",
    )
}

fn sync_resolved_and_hosts(
    dir: &Path,
    suffix: &str,
    finalize: impl FnMut(&Path),
    reload: impl FnOnce() -> Result<(), SystemTrustError>,
    sync_hosts: impl FnOnce() -> Result<(), SystemTrustError>,
) -> Result<String, SystemTrustError> {
    let resolved = reconcile_resolved(dir, suffix, finalize, reload);
    let hosts = sync_hosts();
    resolved?;
    hosts?;
    Ok("systemd-resolved".to_owned())
}

/// Record the intent before replacing the file. A crash or failed reload leaves
/// a non-.conf marker so the next attempt can retry without rewriting the rule.
fn reconcile_resolved(
    dir: &Path,
    suffix: &str,
    mut finalize: impl FnMut(&Path),
    reload: impl FnOnce() -> Result<(), SystemTrustError>,
) -> Result<(), SystemTrustError> {
    let conf = dir.join(format!("koi-{suffix}.conf"));
    let pending = conf.with_extension("conf.pending");
    let desired = render_systemd_resolved_dropin(suffix);
    let changed = match fs::read(&conf) {
        Ok(bytes) if conf.symlink_metadata()?.is_file() => bytes != desired.as_bytes(),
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
        let staged = conf.with_extension("conf.new");
        fs::write(&staged, desired)?;
        fs::write(&pending, [])?;
        fs::rename(staged, &conf)?;
    } else if !pending.try_exists()? {
        return Ok(());
    }
    finalize(&conf);
    reload()?;
    fs::remove_file(pending)?;
    Ok(())
}

/// Pure helper rendering a Linux `systemd-resolved` split-DNS drop-in for `suffix`.
pub fn render_systemd_resolved_dropin(suffix: &str) -> String {
    format!("# Managed by Koi (ADR-049)\n[Resolve]\nDNS=127.0.0.1\nDomains=~{suffix}\n")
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

pub(crate) fn sealed_unit(unit: &str, data_dir: &str) -> String {
    use super::seal::{CREDENTIAL, HOST_BLOB};
    let path = unit_arg(&format!("{data_dir}/{HOST_BLOB}"));
    let mut settings = format!("[Service]\nLoadCredentialEncrypted={CREDENTIAL}:{path}\n");
    if !unit.contains("\nLimitCORE=0\n") {
        settings.push_str("LimitCORE=0\n");
    }
    if !unit.contains("\nNoNewPrivileges=yes\n") {
        settings.push_str("NoNewPrivileges=yes\n");
    }
    unit.replacen("[Service]\n", &settings, 1)
}

/// Validates a non-root POSIX service username and transforms a Linux systemd
/// whole-machine unit to run under a dedicated unprivileged account with
/// `CAP_NET_BIND_SERVICE` and `--no-auto-system-trust` for steady-state execution.
pub(crate) fn unprivileged_service_unit(
    unit: &str,
    user: &str,
) -> Result<String, SystemTrustError> {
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
        "[Service]\nUser={user}\nGroup={user}\nRuntimeDirectory=koi\nRuntimeDirectoryMode=0755\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nStateDirectory=koi\nStateDirectoryMode=0700\n"
    );
    let rendered = unit
        .replacen("[Service]\n", &header, 1)
        .replace("--auto-system-trust", "--no-auto-system-trust");
    Ok(rendered)
}

/// Pure helper rendering a Linux whole-machine systemd unit with automatic system trust.
pub fn render_linux_machine_service_unit(
    binary_path: &str,
    data_dir: &str,
    relaxed_onboarding: bool,
) -> String {
    let binary_path = unit_arg(binary_path);
    let args = systemd_args(InstallScope::Machine, data_dir, relaxed_onboarding);
    format!(
        "[Unit]\n\
         Description=Koi whole-machine local-network daemon (ADR-049)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={binary_path} {args}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
         {SYSTEMD_SANDBOX_DIRECTIVES}\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

#[cfg(test)]
mod resolved_tests {
    use super::*;
    use crate::platform::common::splice_managed_hosts_block;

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
        let base = render_linux_machine_service_unit("/usr/local/bin/koi", "/var/lib/koi", false);
        let unpriv = unprivileged_service_unit(&base, "koi").expect("valid user");
        assert!(unpriv.contains("\nUser=koi\nGroup=koi\n"));
        assert!(unpriv.contains("\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"));
        assert!(unpriv.contains("\nStateDirectory=koi\nStateDirectoryMode=0700\n"));
        assert!(unpriv.contains("--no-auto-system-trust"));
        assert!(!unpriv.contains("--auto-system-trust"));

        assert!(unprivileged_service_unit(&base, "root").is_err());
        assert!(unprivileged_service_unit(&base, "bad\nExecStart=/bin/sh").is_err());
    }

    #[test]
    fn discovery_changes_only_update_hosts_until_the_resolver_rule_changes() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("koi-internal.conf");
        let mut reloads = 0;
        let mut installs = 0;
        let mut hosts = "127.0.0.1 localhost\n".to_owned();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for (suffix, records) in [
            ("internal", vec![("a.internal".into(), ip)]),
            ("internal", vec![("a.internal".into(), ip)]),
            ("internal", vec![("b.internal".into(), ip)]),
            ("internal", vec![]),
        ] {
            sync_resolved_and_hosts(
                dir.path(),
                suffix,
                |_| installs += 1,
                || {
                    reloads += 1;
                    Ok(())
                },
                || {
                    hosts = splice_managed_hosts_block(&hosts, suffix, &records);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!((installs, reloads), (1, 1));
            for name in ["a.internal", "b.internal"] {
                assert_eq!(hosts.contains(name), records.iter().any(|(k, _)| k == name));
            }
        }
        assert_eq!(hosts, "127.0.0.1 localhost\n");
        fs::write(&conf, "stale").unwrap();
        for suffix in ["internal", "internal", "lab.internal", "lab.internal"] {
            reconcile_resolved(
                dir.path(),
                suffix,
                |_| installs += 1,
                || {
                    reloads += 1;
                    Ok(())
                },
            )
            .unwrap();
        }
        assert_eq!((installs, reloads), (3, 3));
        assert_eq!(
            fs::read_to_string(conf).unwrap(),
            render_systemd_resolved_dropin("internal")
        );
    }

    #[test]
    fn failed_reload_retries_after_restart_without_rewriting_or_losing_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let mut hosts_synced = false;
        let err = sync_resolved_and_hosts(
            dir.path(),
            "internal",
            |_| {},
            || Err(SystemTrustError::Unsupported("reload failed".into())),
            || {
                hosts_synced = true;
                Ok(())
            },
        );
        assert!(err.is_err() && hosts_synced);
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
                |_| {},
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

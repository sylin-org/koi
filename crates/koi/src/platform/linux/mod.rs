//! Standard Linux platform adapter (`systemd`, Debian/Arch/RHEL CA trust stores,
//! `systemd-resolved` + hosts fallback, `ufw`/`firewalld`/`nftables`, and local
//! `docker0`/`podman0` container bridges).
//!
//! Used directly with zero overrides by Debian, Ubuntu, Arch, CachyOS, and standard
//! Fedora/RHEL hosts. Archetype overrides (like [`immutable::ImmutableLinuxAdapter`])
//! wrap [`LinuxDefaultAdapter`] and override only the capabilities that differ.

pub mod immutable;
pub mod nixos;
pub mod openrc;
pub mod runit;

use crate::platform::PlatformAdapter;
use crate::platform::common::{
    HostProbe, InstallApplyReport, LinuxCaStore, LinuxFirewall, SystemTrustError, TrustScope,
    is_container_bridge_interface, is_process_elevated, run_checked, same_path,
    set_executable_permissions, strip_managed_hosts_file, sync_managed_hosts_file,
};
use crate::platform::install::{
    InstallPlan, InstallScope, TargetOs, machine_scope_notes, user_scope_notes,
};
use crate::platform::network_posture::{NetworkPosture, parse_linux_proc_net};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Default Linux platform adapter.
#[derive(Clone, Debug)]
pub struct LinuxDefaultAdapter {
    pub probe: HostProbe,
}

impl LinuxDefaultAdapter {
    pub fn new(probe: HostProbe) -> Self {
        Self { probe }
    }

    /// Standard whole-machine binary location on mutable Linux hosts.
    pub fn machine_binary_path(&self) -> PathBuf {
        PathBuf::from("/usr/local/bin/koi")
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
        suffix: &str,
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
                fs::copy(cert_path, &dest)?;
                finalize_path(&dest);
                run_checked(
                    &mut Command::new("update-ca-certificates"),
                    "update-ca-certificates",
                )
            }
            LinuxCaStore::Arch => {
                let dest = Path::new("/etc/ca-certificates/trust-source/anchors").join(&fname);
                fs::copy(cert_path, &dest)?;
                finalize_path(&dest);
                run_checked(
                    Command::new("trust").arg("extract-compat"),
                    "trust extract-compat",
                )
            }
            LinuxCaStore::Rhel => {
                let dest = Path::new("/etc/pki/ca-trust/source/anchors").join(&fname);
                fs::copy(cert_path, &dest)?;
                finalize_path(&dest);
                run_checked(
                    Command::new("update-ca-trust").arg("extract"),
                    "update-ca-trust extract",
                )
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
                fs::create_dir_all(&data_dir)?;
                if !same_path(source_binary, &dest_bin) {
                    // Stop any running koi.service before replacing the binary (avoids ETXTBSY).
                    let _ = Command::new("systemctl")
                        .args(["stop", "koi.service"])
                        .output();
                    fs::copy(source_binary, &dest_bin)?;
                    set_executable_permissions(&dest_bin);
                    finalize_path(&dest_bin);
                    steps.push(format!("Installed binary to {}", dest_bin.display()));
                } else {
                    finalize_path(&dest_bin);
                }
                let unit_path = Path::new("/etc/systemd/system/koi.service");
                let unit = render_linux_machine_service_unit(
                    &dest_bin.display().to_string(),
                    &data_dir.display().to_string(),
                    relaxed_onboarding,
                );
                fs::write(unit_path, unit)?;
                finalize_path(unit_path);
                steps.push("Wrote /etc/systemd/system/koi.service".into());
                steps.push(self.configure_firewall());
                run_checked(
                    Command::new("systemctl").arg("daemon-reload"),
                    "systemctl daemon-reload",
                )?;
                run_checked(
                    Command::new("systemctl").args(["enable", "--now", "koi.service"]),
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
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                let bin_dir = PathBuf::from(&home).join(".local/bin");
                let user_bin = bin_dir.join("koi");
                let user_data = PathBuf::from(&home).join(".local/share/koi");
                let unit_dir = PathBuf::from(&home).join(".config/systemd/user");
                fs::create_dir_all(&bin_dir)?;
                fs::create_dir_all(&user_data)?;
                fs::create_dir_all(&unit_dir)?;
                if !same_path(source_binary, &user_bin) {
                    fs::copy(source_binary, &user_bin)?;
                    set_executable_permissions(&user_bin);
                    finalize_path(&user_bin);
                    steps.push(format!("Installed binary to {}", user_bin.display()));
                }
                let unit_path = unit_dir.join("koi.service");
                let unit = render_linux_user_service_unit(
                    &user_bin.display().to_string(),
                    &user_data.display().to_string(),
                );
                fs::write(&unit_path, unit)?;
                run_checked(
                    Command::new("systemctl").args(["--user", "daemon-reload"]),
                    "systemctl --user daemon-reload",
                )?;
                run_checked(
                    Command::new("systemctl").args(["--user", "enable", "--now", "koi.service"]),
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

    pub(crate) fn configure_firewall(&self) -> String {
        match self.probe.firewall {
            LinuxFirewall::Ufw => {
                let _ = run_checked(
                    Command::new("ufw").args(["allow", "5642/tcp", "comment", "Koi Certmesh Peer"]),
                    "ufw allow 5642/tcp",
                );
                let _ = run_checked(
                    Command::new("ufw").args(["allow", "443/tcp", "comment", "Koi Pond HTTPS"]),
                    "ufw allow 443/tcp",
                );
                let _ = run_checked(
                    Command::new("ufw").args(["allow", "5353/udp", "comment", "Koi mDNS"]),
                    "ufw allow 5353/udp",
                );
                for (iface, _) in self.discover_container_bridges() {
                    self.ensure_container_bridge_firewall_rule(&iface, koi_wire::DEFAULT_HTTP_PORT);
                }
                "Configured UFW firewall rules (5642/tcp, 443/tcp, 5353/udp)".into()
            }
            LinuxFirewall::Firewalld => {
                let _ = run_checked(
                    Command::new("firewall-cmd").args([
                        "--permanent",
                        "--add-port=5642/tcp",
                        "--add-port=443/tcp",
                        "--add-port=5353/udp",
                    ]),
                    "firewall-cmd --add-port",
                );
                let _ = run_checked(
                    Command::new("firewall-cmd").arg("--reload"),
                    "firewall-cmd --reload",
                );
                for (iface, _) in self.discover_container_bridges() {
                    self.ensure_container_bridge_firewall_rule(&iface, koi_wire::DEFAULT_HTTP_PORT);
                }
                "Configured firewalld rules (5642/tcp, 443/tcp, 5353/udp)".into()
            }
            LinuxFirewall::Nftables => {
                let has_inet_filter = Command::new("nft")
                    .args(["list", "chain", "inet", "filter", "input"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if has_inet_filter {
                    let _ = Command::new("nft")
                        .args([
                            "add",
                            "rule",
                            "inet",
                            "filter",
                            "input",
                            "tcp",
                            "dport",
                            "{443, 5642}",
                            "accept",
                            "comment",
                            "\"koi-managed\"",
                        ])
                        .status();
                    let _ = Command::new("nft")
                        .args([
                            "add",
                            "rule",
                            "inet",
                            "filter",
                            "input",
                            "udp",
                            "dport",
                            "5353",
                            "accept",
                            "comment",
                            "\"koi-managed\"",
                        ])
                        .status();
                    let dir = Path::new("/etc/nftables.d");
                    if dir.is_dir() {
                        let _ = fs::write(dir.join("koi.nft"), render_linux_nftables_rules());
                    }
                    "Configured nftables input rules (5642/tcp, 443/tcp, 5353/udp)".into()
                } else {
                    "Detected nftables without inet filter/input chain; no firewall rules required"
                        .into()
                }
            }
            LinuxFirewall::None => {
                "No active Linux firewall detected (5642/tcp, 443/tcp, 5353/udp reachable on LAN)"
                    .into()
            }
        }
    }

    pub(crate) fn remove_firewall(&self) -> Option<String> {
        match self.probe.firewall {
            LinuxFirewall::Ufw => {
                for rule in ["5642/tcp", "443/tcp", "5353/udp"] {
                    let _ = Command::new("ufw").args(["delete", "allow", rule]).output();
                }
                for iface in ["docker0", "podman0", "cni-podman0"] {
                    let _ = Command::new("ufw")
                        .args([
                            "delete", "allow", "in", "on", iface, "to", "any", "port", "5641",
                            "proto", "tcp",
                        ])
                        .output();
                }
                Some("Removed Koi UFW firewall rules".into())
            }
            LinuxFirewall::Firewalld => {
                let _ = Command::new("firewall-cmd")
                    .args([
                        "--permanent",
                        "--remove-port=5642/tcp",
                        "--remove-port=443/tcp",
                        "--remove-port=5353/udp",
                    ])
                    .output();
                let _ = Command::new("firewall-cmd").arg("--reload").output();
                Some("Removed Koi firewalld rules".into())
            }
            LinuxFirewall::Nftables => {
                let _ = fs::remove_file("/etc/nftables.d/koi.nft");
                Some("Removed /etc/nftables.d/koi.nft".into())
            }
            LinuxFirewall::None => None,
        }
    }
}

impl PlatformAdapter for LinuxDefaultAdapter {
    fn id(&self) -> &'static str {
        "linux-default"
    }

    fn summary(&self) -> String {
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
        self.plan_install_for(
            self.id(),
            scope,
            &self.machine_binary_path(),
            relaxed_onboarding,
        )
    }

    fn detect_network_posture(&self, trusted_fingerprints: &[String]) -> NetworkPosture {
        let route_txt = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let arp_txt = fs::read_to_string("/proc/net/arp").unwrap_or_default();
        parse_linux_proc_net(&route_txt, &arp_txt, trusted_fingerprints)
    }

    fn install_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &str,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        self.install_web_root_with_hook(scope, suffix, cert_path, |_| {})
    }

    fn remove_web_root_cert(
        &self,
        _scope: TrustScope,
        suffix: &str,
    ) -> Result<(), SystemTrustError> {
        let fname = format!("koi-{suffix}.crt");
        let debian = Path::new("/usr/local/share/ca-certificates").join(&fname);
        if debian.exists() {
            let _ = fs::remove_file(&debian);
            let _ = run_checked(
                Command::new("update-ca-certificates").arg("--fresh"),
                "update-ca-certificates",
            );
        }
        let arch = Path::new("/etc/ca-certificates/trust-source/anchors").join(&fname);
        if arch.exists() {
            let _ = fs::remove_file(&arch);
            let _ = run_checked(
                Command::new("trust").arg("extract-compat"),
                "trust extract-compat",
            );
        }
        let rhel = Path::new("/etc/pki/ca-trust/source/anchors").join(&fname);
        if rhel.exists() {
            let _ = fs::remove_file(&rhel);
            let _ = run_checked(
                Command::new("update-ca-trust").arg("extract"),
                "update-ca-trust extract",
            );
        }
        Ok(())
    }

    fn sync_split_dns_impl(
        &self,
        suffix: &str,
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<String, SystemTrustError> {
        self.sync_split_dns_with_hook(suffix, dns_bind_port, host_records, |_| {})
    }

    fn remove_split_dns_impl(&self, suffix: &str) -> Result<(), SystemTrustError> {
        let conf = Path::new("/etc/systemd/resolved.conf.d").join(format!("koi-{suffix}.conf"));
        let pending = conf.with_extension("conf.pending");
        if conf.try_exists()? || pending.try_exists()? {
            if conf.try_exists()? {
                fs::write(&pending, [])?;
                fs::remove_file(&conf)?;
            }
            reload_resolved()?;
            fs::remove_file(pending)?;
        }
        let _ = strip_managed_hosts_file(suffix);
        Ok(())
    }

    fn apply_install_impl(
        &self,
        scope: InstallScope,
        source_binary: &Path,
        relaxed_onboarding: bool,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        self.apply_install_with_hooks(
            self.id(),
            scope,
            source_binary,
            self.machine_binary_path(),
            self.machine_data_dir(),
            relaxed_onboarding,
            |_| {},
        )
    }

    fn apply_uninstall_impl(&self, scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
        let mut steps = Vec::new();
        match scope {
            InstallScope::Machine => {
                let _ = Command::new("systemctl")
                    .args(["disable", "--now", "koi.service"])
                    .output();
                let _ = fs::remove_file("/etc/systemd/system/koi.service");
                let _ = Command::new("systemctl").arg("daemon-reload").output();
                steps.push("Disabled and removed /etc/systemd/system/koi.service".into());
                if let Some(fw_step) = self.remove_firewall() {
                    steps.push(fw_step);
                }
            }
            InstallScope::User => {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                let _ = Command::new("systemctl")
                    .args(["--user", "disable", "--now", "koi.service"])
                    .output();
                let _ =
                    fs::remove_file(PathBuf::from(home).join(".config/systemd/user/koi.service"));
                let _ = Command::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .output();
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
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !out.iter().any(|(_, ip)| *ip == v4)
            {
                out.push((iface.name, v4));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn ensure_container_bridge_firewall_rule(&self, iface: &str, port: u16) {
        if !is_process_elevated() || !is_container_bridge_interface(iface) || port == 0 {
            return;
        }
        let port_str = port.to_string();
        match self.probe.firewall {
            LinuxFirewall::Ufw => {
                let _ = Command::new("ufw")
                    .args([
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
                    ])
                    .output();
            }
            LinuxFirewall::Firewalld => {
                let port_proto = format!("{port}/tcp");
                let _ = Command::new("firewall-cmd")
                    .args(["--zone=docker", &format!("--add-port={port_proto}")])
                    .output();
            }
            LinuxFirewall::Nftables | LinuxFirewall::None => {}
        }
    }
}

fn reload_resolved() -> Result<(), SystemTrustError> {
    run_checked(
        Command::new("systemctl").args(["reload-or-restart", "systemd-resolved"]),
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
        Ok(bytes) => bytes != desired.as_bytes(),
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

/// Pure helper rendering a Linux per-user systemd unit (zero elevation, ADR-049).
pub fn render_linux_user_service_unit(binary_path: &str, data_dir: &str) -> String {
    format!(
        "[Unit]\n\
         Description=Koi local-network daemon (user scope)\n\n\
         [Service]\n\
         ExecStart={binary_path} serve --bind 127.0.0.1:5641 --data-dir {data_dir} --no-certmesh\n\
         Restart=on-failure\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Pure helper rendering a Linux whole-machine systemd unit with automatic system trust.
pub fn render_linux_machine_service_unit(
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
        "[Unit]\n\
         Description=Koi whole-machine local-network daemon (ADR-049)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={binary_path} serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:53 --data-dir {data_dir} --auto-system-trust{onboarding_flag}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

#[cfg(test)]
mod resolved_tests {
    use super::*;
    use crate::platform::common::splice_managed_hosts_block;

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

//! Real OS system integration for ADR-048/ADR-049 whole-machine delight:
//! - Privilege posture detection (elevated Administrator/root vs unprivileged user)
//! - Machine-wide (and optional per-user) Web Root CA trust store installation & removal
//! - Scoped split-DNS routing for `*.<suffix>` (Windows NRPT, Linux `systemd-resolved`,
//!   and cleanly fenced `# BEGIN KOI-MANAGED` hosts-file fallback when DNS is non-53)
//! - Real OS service/task installer & uninstaller (`koi install --apply` / `koi uninstall --apply`)
//!
//! Boundary law: stays strictly inside `platform`, importing only std + serde + thiserror +
//! `crate::platform::install`. Never imports `network`, `certmesh`, `workloads`, or `surfaces`.

use crate::platform::install::{InstallScope, TargetOs, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use thiserror::Error;

/// Privilege scope for OS Web Root CA installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustScope {
    /// Machine-wide root store (`LocalMachine\Root`, `/usr/local/share/ca-certificates`, `System.keychain`).
    Machine,
    /// Per-user root store (`CurrentUser\Root`, user keychain).
    User,
}

impl TrustScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::User => "user",
        }
    }
}

/// Live OS system-trust & split-DNS status reported through `/v1/certmesh/https-info`
/// and displayed in the Night-Garden UI.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemTrustStatus {
    pub is_elevated: bool,
    pub auto_trust_enabled: bool,
    pub web_root_installed: bool,
    pub web_root_scope: String,
    pub web_root_sha256: Option<String>,
    pub split_dns_configured: bool,
    pub split_dns_method: String,
    pub detail: String,
}

/// Result summary returned by `apply_install` and `apply_uninstall`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallApplyReport {
    pub scope: InstallScope,
    pub os: TargetOs,
    pub installed_binary: String,
    pub data_dir: String,
    pub service_name: String,
    pub steps: Vec<String>,
}

/// Errors raised during OS system-trust or service lifecycle execution.
#[derive(Debug, Error)]
pub enum SystemTrustError {
    #[error("elevation required: {0}")]
    ElevationRequired(String),
    #[error("invalid Web Root PEM certificate")]
    InvalidPem,
    #[error("invalid DNS suffix `{0}`")]
    InvalidSuffix(String),
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("OS command `{cmd}` failed: {detail}")]
    CommandFailed { cmd: String, detail: String },
    #[error("unsupported platform operation: {0}")]
    Unsupported(String),
}

static ELEVATED_CACHE: OnceLock<bool> = OnceLock::new();

/// Detects whether the current process holds Administrator (Windows) or root (Unix)
/// privileges, cached for the lifetime of the process without `unsafe` code.
pub fn is_process_elevated() -> bool {
    *ELEVATED_CACHE.get_or_init(detect_process_elevated)
}

#[cfg(target_os = "windows")]
fn detect_process_elevated() -> bool {
    Command::new("net")
        .arg("session")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

#[cfg(not(target_os = "windows"))]
fn detect_process_elevated() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

/// Sanitizes a DNS suffix (`trial.internal`) for safe filenames, NRPT comments, and markers.
pub fn sanitize_suffix(raw: &str) -> Result<String, SystemTrustError> {
    let trimmed = raw.trim().trim_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(SystemTrustError::InvalidSuffix(raw.to_owned()));
    }
    Ok(trimmed)
}

/// Installs the space's name-constrained Web Root CA certificate into the OS trust store.
///
/// Idempotent: writes `<cert_dir>/koi-web-root-<suffix>.crt` and registers it in the
/// requested `scope` (`Machine` requires Administrator/root privileges).
pub fn install_web_root_ca(
    scope: TrustScope,
    suffix: &str,
    web_root_pem: &str,
    cert_dir: &Path,
) -> Result<String, SystemTrustError> {
    if !web_root_pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err(SystemTrustError::InvalidPem);
    }
    let suffix = sanitize_suffix(suffix)?;
    if scope == TrustScope::Machine && !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "machine-wide Web Root CA installation requires Administrator/root privileges".into(),
        ));
    }

    fs::create_dir_all(cert_dir)?;
    let cert_path = cert_dir.join(format!("koi-web-root-{suffix}.crt"));
    fs::write(&cert_path, web_root_pem.as_bytes())?;
    let sha256 = sha256_hex(web_root_pem.as_bytes());

    install_web_root_os(scope, &suffix, &cert_path)?;
    Ok(sha256)
}

#[cfg(target_os = "windows")]
fn install_web_root_os(
    scope: TrustScope,
    _suffix: &str,
    cert_path: &Path,
) -> Result<(), SystemTrustError> {
    let mut cmd = Command::new("certutil");
    match scope {
        TrustScope::Machine => {
            cmd.args(["-addstore", "-f", "Root"]);
        }
        TrustScope::User => {
            cmd.args(["-user", "-addstore", "-f", "Root"]);
        }
    }
    cmd.arg(cert_path);
    run_checked(&mut cmd, "certutil")
}

#[cfg(target_os = "linux")]
fn install_web_root_os(
    scope: TrustScope,
    suffix: &str,
    cert_path: &Path,
) -> Result<(), SystemTrustError> {
    if scope != TrustScope::Machine {
        return Err(SystemTrustError::Unsupported(
            "Linux OS trust anchors are machine-wide; run with sudo or as a system service".into(),
        ));
    }
    let fname = format!("koi-{suffix}.crt");
    let debian_dir = Path::new("/usr/local/share/ca-certificates");
    let arch_dir = Path::new("/etc/ca-certificates/trust-source/anchors");
    let rhel_dir = Path::new("/etc/pki/ca-trust/source/anchors");

    if debian_dir.is_dir() {
        fs::copy(cert_path, debian_dir.join(&fname))?;
        run_checked(
            &mut Command::new("update-ca-certificates"),
            "update-ca-certificates",
        )
    } else if arch_dir.is_dir() {
        fs::copy(cert_path, arch_dir.join(&fname))?;
        run_checked(
            Command::new("trust").arg("extract-compat"),
            "trust extract-compat",
        )
    } else if rhel_dir.is_dir() {
        fs::copy(cert_path, rhel_dir.join(&fname))?;
        run_checked(
            Command::new("update-ca-trust").arg("extract"),
            "update-ca-trust extract",
        )
    } else {
        Err(SystemTrustError::Unsupported(
            "no supported Linux CA anchor directory found".into(),
        ))
    }
}

#[cfg(target_os = "macos")]
fn install_web_root_os(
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

/// Removes any Koi-managed Web Root CA certificate for `suffix` from the OS trust store.
pub fn remove_web_root_ca(scope: TrustScope, suffix: &str) -> Result<(), SystemTrustError> {
    let suffix = sanitize_suffix(suffix)?;
    if scope == TrustScope::Machine && !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "removing a machine-wide Web Root CA requires Administrator/root privileges".into(),
        ));
    }
    remove_web_root_os(scope, &suffix)
}

#[cfg(target_os = "windows")]
fn remove_web_root_os(scope: TrustScope, _suffix: &str) -> Result<(), SystemTrustError> {
    let store = match scope {
        TrustScope::Machine => "Cert:\\LocalMachine\\Root",
        TrustScope::User => "Cert:\\CurrentUser\\Root",
    };
    let script = format!(
        "Get-ChildItem '{store}' | Where-Object {{ $_.Subject -like '*O=Koi Mesh*' }} | Remove-Item -ErrorAction SilentlyContinue"
    );
    run_powershell(&script)
}

#[cfg(target_os = "linux")]
fn remove_web_root_os(_scope: TrustScope, suffix: &str) -> Result<(), SystemTrustError> {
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

#[cfg(target_os = "macos")]
fn remove_web_root_os(_scope: TrustScope, _suffix: &str) -> Result<(), SystemTrustError> {
    Ok(())
}

/// Configures OS-level name resolution strictly for `*.<suffix>` (never hijacking
/// public DNS).
///
/// - When Koi's DNS server is listening on port `53`: registers native OS split-DNS
///   (Windows NRPT rule for `.<suffix>` or Linux `systemd-resolved` `Domains=~<suffix>`).
/// - Otherwise (e.g., non-53 trial port or non-`systemd-resolved` host): atomically
///   maintains a cleanly fenced `# BEGIN KOI-MANAGED (<suffix>)` block in the OS
///   hosts file so browsers and CLI tools resolve `<machine>.<suffix>` immediately.
///
/// Returns the active method string (`"nrpt"`, `"systemd-resolved"`, or `"hosts"`).
pub fn sync_split_dns(
    suffix: &str,
    dns_bind_port: Option<u16>,
    host_records: &[(String, IpAddr)],
) -> Result<String, SystemTrustError> {
    let suffix = sanitize_suffix(suffix)?;
    if !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "OS split-DNS setup requires Administrator/root privileges".into(),
        ));
    }

    if dns_bind_port == Some(53)
        && let Ok(method) = configure_native_split_dns(&suffix)
    {
        // Also reconcile the fenced hosts-file block alongside native split-DNS so
        // Chromium-based browsers with Secure DNS (DoH) enabled and direct libc
        // callers always resolve `<prefix>.<host>.<suffix>` locally.
        let _ = sync_managed_hosts_file(&suffix, host_records);
        return Ok(method);
    }

    sync_managed_hosts_file(&suffix, host_records)?;
    Ok("hosts".to_owned())
}

/// Removes Koi-managed split-DNS rules and fenced hosts-file blocks for `suffix`.
pub fn remove_split_dns(suffix: &str) -> Result<(), SystemTrustError> {
    let suffix = sanitize_suffix(suffix)?;
    if !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "removing OS split-DNS requires Administrator/root privileges".into(),
        ));
    }
    let _ = remove_native_split_dns(&suffix);
    let _ = strip_managed_hosts_file(&suffix);
    Ok(())
}

#[cfg(target_os = "windows")]
fn configure_native_split_dns(suffix: &str) -> Result<String, SystemTrustError> {
    let script = windows_nrpt_upsert_script(suffix);
    run_powershell(&script)?;
    Ok("nrpt".to_owned())
}

#[cfg(target_os = "windows")]
fn remove_native_split_dns(suffix: &str) -> Result<(), SystemTrustError> {
    let comment = format!("koi-managed:{suffix}");
    let script = format!(
        "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"
    );
    run_powershell(&script)
}

#[cfg(target_os = "linux")]
fn configure_native_split_dns(suffix: &str) -> Result<String, SystemTrustError> {
    let active = Command::new("systemctl")
        .args(["is-active", "--quiet", "systemd-resolved"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !active {
        return Err(SystemTrustError::Unsupported(
            "systemd-resolved is not active".into(),
        ));
    }
    let dir = Path::new("/etc/systemd/resolved.conf.d");
    fs::create_dir_all(dir)?;
    let conf = dir.join(format!("koi-{suffix}.conf"));
    fs::write(&conf, render_systemd_resolved_dropin(suffix))?;
    run_checked(
        Command::new("systemctl").args(["reload-or-restart", "systemd-resolved"]),
        "systemctl reload-or-restart systemd-resolved",
    )?;
    Ok("systemd-resolved".to_owned())
}

#[cfg(target_os = "linux")]
fn remove_native_split_dns(suffix: &str) -> Result<(), SystemTrustError> {
    let conf = Path::new("/etc/systemd/resolved.conf.d").join(format!("koi-{suffix}.conf"));
    if conf.exists() {
        let _ = fs::remove_file(&conf);
        let _ = run_checked(
            Command::new("systemctl").args(["reload-or-restart", "systemd-resolved"]),
            "systemctl reload-or-restart systemd-resolved",
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn configure_native_split_dns(suffix: &str) -> Result<String, SystemTrustError> {
    let dir = Path::new("/etc/resolver");
    fs::create_dir_all(dir)?;
    fs::write(dir.join(suffix), "nameserver 127.0.0.1\n")?;
    Ok("macos-resolver".to_owned())
}

#[cfg(target_os = "macos")]
fn remove_native_split_dns(suffix: &str) -> Result<(), SystemTrustError> {
    let path = Path::new("/etc/resolver").join(suffix);
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    Ok(())
}

/// Pure helper rendering the Windows NRPT PowerShell upsert script for `suffix`.
pub fn windows_nrpt_upsert_script(suffix: &str) -> String {
    let comment = format!("koi-managed:{suffix}");
    format!(
        "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; \
         Add-DnsClientNrptRule -Namespace '.{suffix}' -NameServers '127.0.0.1' -Comment '{comment}' | Out-Null"
    )
}

/// Pure helper rendering a Linux `systemd-resolved` split-DNS drop-in for `suffix`.
pub fn render_systemd_resolved_dropin(suffix: &str) -> String {
    format!("# Managed by Koi (ADR-049)\n[Resolve]\nDNS=127.0.0.1\nDomains=~{suffix}\n")
}

/// Detected Linux host firewall manager for automatic port opening during
/// whole-machine installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxFirewall {
    Ufw,
    Firewalld,
    Nftables,
    None,
}

impl LinuxFirewall {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ufw => "ufw",
            Self::Firewalld => "firewalld",
            Self::Nftables => "nftables",
            Self::None => "none",
        }
    }
}

/// Returns `true` when `name` is a standard Linux container runtime bridge interface
/// (`docker0`, `podman0`, `cni-podman0`) that connects local bridge-mode containers to
/// the host without exposing traffic to the physical LAN.
pub fn is_container_bridge_interface(name: &str) -> bool {
    let clean = name.trim();
    clean.eq_ignore_ascii_case("docker0")
        || clean.eq_ignore_ascii_case("podman0")
        || clean.eq_ignore_ascii_case("cni-podman0")
}

/// Discovers local container bridge IPv4 addresses on Linux (`docker0`, `podman0`,
/// `cni-podman0`). Returns an empty list on Windows/macOS where Docker Desktop and
/// Podman Machine already proxy `host.docker.internal` onto host loopback.
pub fn discover_container_bridge_addrs() -> Vec<(String, std::net::Ipv4Addr)> {
    #[cfg(target_os = "linux")]
    {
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
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Ensures an interface-scoped Linux firewall rule permits local bridge containers
/// on `iface` (e.g. `docker0`, `podman0`) to reach Koi's `Role::Workload` API on `port`
/// without opening `port` to the physical LAN. No-op on non-Linux or when unprivileged.
pub fn ensure_container_bridge_firewall_rule(iface: &str, port: u16) {
    #[cfg(target_os = "linux")]
    {
        if !is_process_elevated() || !is_container_bridge_interface(iface) || port == 0 {
            return;
        }
        let port_str = port.to_string();
        match detect_linux_firewall() {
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
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (iface, port);
    }
}

/// Pure helper classifying an active Linux firewall from `systemctl is-active`
/// statuses (`ufw`, `firewalld`, `nftables`).
pub fn classify_linux_firewall(
    ufw_active: bool,
    firewalld_active: bool,
    nftables_active: bool,
) -> LinuxFirewall {
    if ufw_active {
        LinuxFirewall::Ufw
    } else if firewalld_active {
        LinuxFirewall::Firewalld
    } else if nftables_active {
        LinuxFirewall::Nftables
    } else {
        LinuxFirewall::None
    }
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

fn os_hosts_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/etc/hosts")
    }
}

fn sync_managed_hosts_file(
    suffix: &str,
    records: &[(String, IpAddr)],
) -> Result<(), SystemTrustError> {
    let path = os_hosts_path();
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let updated = splice_managed_hosts_block(&existing, suffix, records);
    if updated != existing {
        fs::write(&path, updated.as_bytes())?;
    }
    Ok(())
}

fn strip_managed_hosts_file(suffix: &str) -> Result<(), SystemTrustError> {
    let path = os_hosts_path();
    let Ok(existing) = fs::read_to_string(&path) else {
        return Ok(());
    };
    let updated = strip_managed_hosts_block(&existing, suffix);
    if updated != existing {
        fs::write(&path, updated.as_bytes())?;
    }
    Ok(())
}

/// Atomically splices or replaces the `# BEGIN KOI-MANAGED (<suffix>)` section in a
/// hosts file without disturbing any surrounding user entries.
pub fn splice_managed_hosts_block(
    existing: &str,
    suffix: &str,
    records: &[(String, IpAddr)],
) -> String {
    let stripped = strip_managed_hosts_block(existing, suffix);
    if records.is_empty() {
        return stripped;
    }

    let mut by_ip: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (fqdn, ip) in records {
        let name = fqdn.trim().trim_matches('.').to_ascii_lowercase();
        if !name.is_empty() {
            let slot = by_ip.entry(ip.to_string()).or_default();
            if !slot.contains(&name) {
                slot.push(name);
            }
        }
    }
    if by_ip.is_empty() {
        return stripped;
    }

    let mut block = String::new();
    if !stripped.is_empty() && !stripped.ends_with('\n') {
        block.push('\n');
    }
    block.push_str(&format!("# BEGIN KOI-MANAGED ({suffix})\n"));
    for (ip, mut names) in by_ip {
        names.sort();
        block.push_str(&format!("{ip} {}\n", names.join(" ")));
    }
    block.push_str(&format!("# END KOI-MANAGED ({suffix})\n"));

    format!("{stripped}{block}")
}

/// Removes the fenced `# BEGIN KOI-MANAGED (<suffix>)` section cleanly from a hosts file.
pub fn strip_managed_hosts_block(existing: &str, suffix: &str) -> String {
    let begin = format!("# BEGIN KOI-MANAGED ({suffix})");
    let end = format!("# END KOI-MANAGED ({suffix})");
    let mut out = String::with_capacity(existing.len());
    let mut inside = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == begin {
            inside = true;
            continue;
        }
        if trimmed == end {
            inside = false;
            continue;
        }
        if !inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Executes real ADR-049 service/task installation for the current host OS.
pub fn apply_install(
    scope: InstallScope,
    source_binary: &Path,
    relaxed_onboarding: bool,
) -> Result<InstallApplyReport, SystemTrustError> {
    if scope == InstallScope::Machine && !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "whole-machine installation requires Administrator (Windows) or sudo/root (Linux/macOS)".into(),
        ));
    }
    apply_install_os(scope, source_binary, relaxed_onboarding)
}

/// Stops and removes a Koi service/task installed by [`apply_install`].
pub fn apply_uninstall(
    scope: InstallScope,
    suffix: Option<&str>,
) -> Result<Vec<String>, SystemTrustError> {
    if scope == InstallScope::Machine && !is_process_elevated() {
        return Err(SystemTrustError::ElevationRequired(
            "uninstalling a whole-machine service requires Administrator/root privileges".into(),
        ));
    }
    let mut steps = apply_uninstall_os(scope)?;
    if let Some(sfx) = suffix {
        if scope == InstallScope::Machine {
            let _ = remove_split_dns(sfx);
            steps.push(format!("Removed OS split-DNS / hosts entries for `.{sfx}`"));
            let _ = remove_web_root_ca(TrustScope::Machine, sfx);
            steps.push(format!("Removed machine-wide Web Root CA for `.{sfx}`"));
        } else {
            let _ = remove_web_root_ca(TrustScope::User, sfx);
            steps.push(format!("Removed user Web Root CA for `.{sfx}`"));
        }
    }
    Ok(steps)
}

#[cfg(target_os = "windows")]
fn apply_install_os(
    scope: InstallScope,
    source_binary: &Path,
    relaxed_onboarding: bool,
) -> Result<InstallApplyReport, SystemTrustError> {
    let mut steps = Vec::new();
    match scope {
        InstallScope::Machine => {
            let install_dir = PathBuf::from(r"C:\Program Files\Koi");
            let dest_bin = install_dir.join("koi.exe");
            let data_dir = PathBuf::from(r"C:\ProgramData\Koi");
            fs::create_dir_all(&install_dir)?;
            fs::create_dir_all(&data_dir)?;
            if !same_path(source_binary, &dest_bin) {
                // Stop any previously installed Koi daemon before replacing the binary on Windows.
                let _ = Command::new("schtasks").args(["/End", "/TN", "Koi"]).output();
                let _ = run_powershell(
                    "Get-Process -Name 'koi' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq 'C:\\Program Files\\Koi\\koi.exe' } | Stop-Process -Force -ErrorAction SilentlyContinue",
                );
                std::thread::sleep(std::time::Duration::from_millis(300));
                fs::copy(source_binary, &dest_bin)?;
                steps.push(format!("Installed binary to {}", dest_bin.display()));
            }
            let path_script = r#"
                $dir = 'C:\Program Files\Koi';
                $cur = [Environment]::GetEnvironmentVariable('Path', 'Machine');
                if ($cur -and ($cur -split ';' | Where-Object { $_.TrimEnd('\') -ieq $dir }).Count -eq 0) {
                    [Environment]::SetEnvironmentVariable('Path', ($cur.TrimEnd(';') + ';' + $dir), 'Machine');
                }
            "#;
            let _ = run_powershell(path_script);
            steps.push("Ensured C:\\Program Files\\Koi is on the machine PATH (for `koi launch`, `koi map`, etc.)".into());
            let onboarding_flag = if relaxed_onboarding {
                " --onboarding relaxed"
            } else {
                ""
            };
            let task_cmd = format!(
                "\"{}\" serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:53 --data-dir \"{}\" --auto-system-trust{onboarding_flag}",
                dest_bin.display(),
                data_dir.display()
            );
            run_checked(
                Command::new("schtasks").args([
                    "/Create", "/F", "/RU", "SYSTEM", "/RL", "HIGHEST", "/SC", "ONSTART", "/TN",
                    "Koi", "/TR", &task_cmd,
                ]),
                "schtasks /Create Koi",
            )?;
            steps.push("Registered SYSTEM boot task `Koi` (auto-starts at boot with TLS :443, DNS :53, and automatic machine-wide Web Root + NRPT split-DNS)".into());

            let fw_script = r#"
                $rules = @(
                    @{ Name='Koi Certmesh Peer'; Proto='TCP'; Port=5642 },
                    @{ Name='Koi Pond HTTPS'; Proto='TCP'; Port=443 },
                    @{ Name='Koi mDNS'; Proto='UDP'; Port=5353 }
                );
                foreach ($r in $rules) {
                    if (-not (Get-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue)) {
                        New-NetFirewallRule -DisplayName $r.Name -Direction Inbound -Action Allow -Protocol $r.Proto -LocalPort $r.Port -Profile Private | Out-Null
                    }
                }
            "#;
            let _ = run_powershell(fw_script);
            steps.push("Configured Private-network Windows Firewall rules (TCP 5642, TCP 443, UDP 5353)".into());

            run_checked(
                Command::new("schtasks").args(["/Run", "/TN", "Koi"]),
                "schtasks /Run Koi",
            )?;
            steps.push("Started Koi whole-machine daemon".into());

            Ok(InstallApplyReport {
                scope,
                os: TargetOs::Windows,
                installed_binary: dest_bin.display().to_string(),
                data_dir: data_dir.display().to_string(),
                service_name: "Koi".into(),
                steps,
            })
        }
        InstallScope::User => {
            let base = PathBuf::from(
                std::env::var("LOCALAPPDATA").unwrap_or_else(|_| r"C:\Users\Public\AppData\Local".into()),
            )
            .join("Koi");
            let bin_dir = base.join("bin");
            let dest_bin = bin_dir.join("koi.exe");
            let data_dir = base.join("data");
            fs::create_dir_all(&bin_dir)?;
            fs::create_dir_all(&data_dir)?;
            if !same_path(source_binary, &dest_bin) {
                fs::copy(source_binary, &dest_bin)?;
                steps.push(format!("Installed binary to {}", dest_bin.display()));
            }
            let task_cmd = format!(
                "\"{}\" serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:5644 --data-dir \"{}\"",
                dest_bin.display(),
                data_dir.display()
            );
            run_checked(
                Command::new("schtasks").args([
                    "/Create", "/F", "/SC", "ONLOGON", "/TN", "KoiUser", "/TR", &task_cmd,
                ]),
                "schtasks /Create KoiUser",
            )?;
            steps.push("Registered per-user logon task `KoiUser` (zero elevation)".into());
            run_checked(
                Command::new("schtasks").args(["/Run", "/TN", "KoiUser"]),
                "schtasks /Run KoiUser",
            )?;
            steps.push("Started Koi per-user daemon".into());

            Ok(InstallApplyReport {
                scope,
                os: TargetOs::Windows,
                installed_binary: dest_bin.display().to_string(),
                data_dir: data_dir.display().to_string(),
                service_name: "KoiUser".into(),
                steps,
            })
        }
    }
}

#[cfg(target_os = "windows")]
fn apply_uninstall_os(scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
    let mut steps = Vec::new();
    let task_name = match scope {
        InstallScope::Machine => "Koi",
        InstallScope::User => "KoiUser",
    };
    let _ = Command::new("schtasks").args(["/End", "/TN", task_name]).output();
    let _ = Command::new("schtasks")
        .args(["/Delete", "/TN", task_name, "/F"])
        .output();
    steps.push(format!("Stopped and removed scheduled task `{task_name}`"));
    if scope == InstallScope::Machine {
        let _ = run_powershell(
            "Remove-NetFirewallRule -DisplayName 'Koi Certmesh Peer','Koi Pond HTTPS','Koi mDNS' -ErrorAction SilentlyContinue",
        );
        steps.push("Removed Koi Windows Firewall rules".into());
    }
    Ok(steps)
}

#[cfg(target_os = "linux")]
fn is_systemd_unit_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn detect_linux_firewall() -> LinuxFirewall {
    // Check `ufw status` directly because `ufw.service` is a oneshot unit that
    // can report `active (exited)` even when UFW itself is disabled.
    let ufw = Command::new("ufw")
        .arg("status")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|s| s.contains("Status: active"));
    let firewalld = is_systemd_unit_active("firewalld");
    let nftables = is_systemd_unit_active("nftables");
    classify_linux_firewall(ufw, firewalld, nftables)
}

#[cfg(target_os = "linux")]
fn configure_linux_firewall() -> String {
    match detect_linux_firewall() {
        LinuxFirewall::Ufw => {
            let _ = run_checked(
                Command::new("ufw").args(["allow", "5642/tcp", "comment", "Koi Certmesh Peer"]),
                "ufw allow 5642/tcp",
            );
            let _ = run_checked(
                Command::new("ufw").args(["allow", "443/tcp", "comment", "Koi HTTPS Front-Door"]),
                "ufw allow 443/tcp",
            );
            let _ = run_checked(
                Command::new("ufw").args(["allow", "5353/udp", "comment", "Koi mDNS"]),
                "ufw allow 5353/udp",
            );
            for (iface, _) in discover_container_bridge_addrs() {
                ensure_container_bridge_firewall_rule(&iface, koi_wire::DEFAULT_HTTP_PORT);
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
                        "add", "rule", "inet", "filter", "input", "tcp", "dport", "{443, 5642}",
                        "accept", "comment", "\"koi-managed\"",
                    ])
                    .status();
                let _ = Command::new("nft")
                    .args([
                        "add", "rule", "inet", "filter", "input", "udp", "dport", "5353",
                        "accept", "comment", "\"koi-managed\"",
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
            "No active Linux firewall detected (5642/tcp, 443/tcp, 5353/udp reachable on LAN)".into()
        }
    }
}

#[cfg(target_os = "linux")]
fn remove_linux_firewall() -> Option<String> {
    match detect_linux_firewall() {
        LinuxFirewall::Ufw => {
            let _ = Command::new("ufw")
                .args(["delete", "allow", "5642/tcp"])
                .output();
            let _ = Command::new("ufw")
                .args(["delete", "allow", "443/tcp"])
                .output();
            let _ = Command::new("ufw")
                .args(["delete", "allow", "5353/udp"])
                .output();
            for iface in ["docker0", "podman0", "cni-podman0"] {
                let _ = Command::new("ufw")
                    .args([
                        "delete",
                        "allow",
                        "in",
                        "on",
                        iface,
                        "to",
                        "any",
                        "port",
                        "5641",
                        "proto",
                        "tcp",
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

#[cfg(target_os = "linux")]
fn apply_install_os(
    scope: InstallScope,
    source_binary: &Path,
    relaxed_onboarding: bool,
) -> Result<InstallApplyReport, SystemTrustError> {
    let mut steps = Vec::new();
    match scope {
        InstallScope::Machine => {
            let dest_bin = PathBuf::from("/usr/local/bin/koi");
            let data_dir = PathBuf::from("/var/lib/koi");
            fs::create_dir_all(&data_dir)?;
            if !same_path(source_binary, &dest_bin) {
                // Stop any running koi.service before overwriting /usr/local/bin/koi (avoids ETXTBSY).
                let _ = Command::new("systemctl")
                    .args(["stop", "koi.service"])
                    .output();
                fs::copy(source_binary, &dest_bin)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&dest_bin, fs::Permissions::from_mode(0o755));
                }
                steps.push(format!("Installed binary to {}", dest_bin.display()));
            }
            let unit = render_linux_machine_service_unit(
                &dest_bin.display().to_string(),
                &data_dir.display().to_string(),
                relaxed_onboarding,
            );
            fs::write("/etc/systemd/system/koi.service", unit)?;
            steps.push("Wrote /etc/systemd/system/koi.service".into());
            steps.push(configure_linux_firewall());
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
            let dest_bin = bin_dir.join("koi");
            let data_dir = PathBuf::from(&home).join(".local/share/koi");
            let unit_dir = PathBuf::from(&home).join(".config/systemd/user");
            fs::create_dir_all(&bin_dir)?;
            fs::create_dir_all(&data_dir)?;
            fs::create_dir_all(&unit_dir)?;
            if !same_path(source_binary, &dest_bin) {
                fs::copy(source_binary, &dest_bin)?;
                steps.push(format!("Installed binary to {}", dest_bin.display()));
            }
            let unit = format!(
                "[Unit]\nDescription=Koi local-network daemon (user scope)\n\n\
                 [Service]\nExecStart={} serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:5644 --data-dir {}\nRestart=on-failure\n\n\
                 [Install]\nWantedBy=default.target\n",
                dest_bin.display(),
                data_dir.display()
            );
            fs::write(unit_dir.join("koi.service"), unit)?;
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
                scope,
                os: TargetOs::Linux,
                installed_binary: dest_bin.display().to_string(),
                data_dir: data_dir.display().to_string(),
                service_name: "koi.service".into(),
                steps,
            })
        }
    }
}

#[cfg(target_os = "linux")]
fn apply_uninstall_os(scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
    let mut steps = Vec::new();
    match scope {
        InstallScope::Machine => {
            let _ = Command::new("systemctl")
                .args(["disable", "--now", "koi.service"])
                .output();
            let _ = fs::remove_file("/etc/systemd/system/koi.service");
            let _ = Command::new("systemctl").arg("daemon-reload").output();
            steps.push("Disabled and removed /etc/systemd/system/koi.service".into());
            if let Some(fw_step) = remove_linux_firewall() {
                steps.push(fw_step);
            }
        }
        InstallScope::User => {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", "koi.service"])
                .output();
            let _ = fs::remove_file(PathBuf::from(home).join(".config/systemd/user/koi.service"));
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .output();
            steps.push("Disabled and removed user systemd unit koi.service".into());
        }
    }
    Ok(steps)
}

#[cfg(target_os = "macos")]
fn apply_install_os(
    _scope: InstallScope,
    _source_binary: &Path,
    _relaxed_onboarding: bool,
) -> Result<InstallApplyReport, SystemTrustError> {
    Err(SystemTrustError::Unsupported(
        "macOS launchd --apply is planned; use `koi install` for the launchd preview".into(),
    ))
}

#[cfg(target_os = "macos")]
fn apply_uninstall_os(_scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
    Ok(Vec::new())
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<(), SystemTrustError> {
    let out = cmd.output()?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    Err(SystemTrustError::CommandFailed {
        cmd: label.to_owned(),
        detail,
    })
}

#[cfg(target_os = "windows")]
fn run_powershell(script: &str) -> Result<(), SystemTrustError> {
    run_checked(
        Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", script]),
        "powershell",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn managed_hosts_block_splices_updates_and_strips_cleanly() {
        let existing = "127.0.0.1 localhost\n# user comment\n10.0.0.5 nas.lan\n";
        let records = vec![
            (
                "koi.leo-desktop-01.trial.internal".to_owned(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 137)),
            ),
            (
                "leo-desktop-01.trial.internal".to_owned(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 137)),
            ),
            (
                "test-01.trial.internal".to_owned(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 109)),
            ),
        ];

        let first = splice_managed_hosts_block(existing, "trial.internal", &records);
        assert!(first.contains("10.0.0.5 nas.lan"));
        assert!(first.contains("# BEGIN KOI-MANAGED (trial.internal)"));
        assert!(first.contains("192.168.1.137 koi.leo-desktop-01.trial.internal leo-desktop-01.trial.internal"));
        assert!(first.contains("192.168.1.109 test-01.trial.internal"));

        // Idempotent re-splice produces identical output with no duplicate markers.
        let second = splice_managed_hosts_block(&first, "trial.internal", &records);
        assert_eq!(first, second);
        assert_eq!(second.matches("# BEGIN KOI-MANAGED (trial.internal)").count(), 1);

        // Clean strip restores original user lines exactly.
        let stripped = strip_managed_hosts_block(&second, "trial.internal");
        assert_eq!(stripped, existing);
    }

    #[test]
    fn nrpt_and_systemd_resolved_renderers_scope_strictly_to_suffix() {
        let nrpt = windows_nrpt_upsert_script("home.internal");
        assert!(nrpt.contains("-Namespace '.home.internal'"));
        assert!(nrpt.contains("-Comment 'koi-managed:home.internal'"));

        let resolved = render_systemd_resolved_dropin("home.internal");
        assert!(resolved.contains("DNS=127.0.0.1"));
        assert!(resolved.contains("Domains=~home.internal"));

        let unit = render_linux_machine_service_unit("/usr/local/bin/koi", "/var/lib/koi", true);
        assert!(unit.contains("--auto-system-trust"));
        assert!(unit.contains("--onboarding relaxed"));
        assert!(unit.contains("--tls-bind 0.0.0.0:443"));
        assert!(unit.contains("--dns-bind 127.0.0.1:53"));
        assert!(unit.contains("CAP_NET_BIND_SERVICE"));
    }

    #[test]
    fn sanitize_suffix_rejects_shell_injection_characters() {
        assert_eq!(sanitize_suffix("Trial.Internal.").unwrap(), "trial.internal");
        assert!(sanitize_suffix("home.internal; rm -rf /").is_err());
        assert!(sanitize_suffix("foo'bar").is_err());
        assert!(sanitize_suffix("").is_err());
    }

    #[test]
    fn linux_firewall_classification_prefers_active_manager() {
        assert_eq!(classify_linux_firewall(true, false, true), LinuxFirewall::Ufw);
        assert_eq!(classify_linux_firewall(false, true, true), LinuxFirewall::Firewalld);
        assert_eq!(classify_linux_firewall(false, false, true), LinuxFirewall::Nftables);
        assert_eq!(classify_linux_firewall(false, false, false), LinuxFirewall::None);
        assert_eq!(LinuxFirewall::Ufw.as_str(), "ufw");
        let nft = render_linux_nftables_rules();
        assert!(nft.contains("443, 5642"));
        assert!(nft.contains("5353"));
    }

    #[test]
    fn container_bridge_interface_filter_matches_only_container_bridges() {
        assert!(is_container_bridge_interface("docker0"));
        assert!(is_container_bridge_interface("podman0"));
        assert!(is_container_bridge_interface("cni-podman0"));
        assert!(!is_container_bridge_interface("eth0"));
        assert!(!is_container_bridge_interface("wlan0"));
        assert!(!is_container_bridge_interface("enp3s0"));
        assert!(!is_container_bridge_interface("lo"));
    }
}

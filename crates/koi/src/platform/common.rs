//! Shared pure platform types, host probe facts, and OS-agnostic helpers.
//!
//! Boundary law: stays strictly inside `platform`, importing only `std`, `serde`,
//! `thiserror`, and `crate::platform::install`. Never imports sibling contexts.

use crate::platform::install::{InstallScope, TargetOs};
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
    /// Machine-wide root store (`LocalMachine\Root`, OS trust anchors, `System.keychain`).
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

/// Result summary returned by `PlatformAdapter::apply_install`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallApplyReport {
    pub adapter_id: String,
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

/// Detected Linux init system / service supervisor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxInitSystem {
    #[default]
    Systemd,
    OpenRc,
    Runit,
    Other,
}

/// Detected Linux host firewall manager for automatic port opening.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxFirewall {
    Ufw,
    Firewalld,
    Nftables,
    #[default]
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

/// Detected Linux OS CA anchor layout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxCaStore {
    /// Debian/Ubuntu (`/usr/local/share/ca-certificates` + `update-ca-certificates`).
    Debian,
    /// Arch/CachyOS (`/etc/ca-certificates/trust-source/anchors` + `trust extract-compat`).
    Arch,
    /// Fedora/Bluefin/RHEL/SUSE (`/etc/pki/ca-trust/source/anchors` + `update-ca-trust extract`).
    Rhel,
    #[default]
    None,
}

impl LinuxCaStore {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debian => "debian",
            Self::Arch => "arch",
            Self::Rhel => "rhel",
            Self::None => "none",
        }
    }
}

/// Pure, serializable snapshot of host OS characteristics used to select the
/// exact [`crate::platform::PlatformAdapter`] without scattered runtime guessing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProbe {
    pub os: TargetOs,
    pub distro_id: String,
    pub distro_id_like: String,
    pub pretty_name: String,
    pub is_ostree_booted: bool,
    pub usr_is_readonly: bool,
    pub usr_local_writable: bool,
    pub opt_writable: bool,
    pub selinux_enforcing: bool,
    pub init_system: LinuxInitSystem,
    pub firewall: LinuxFirewall,
    pub ca_store: LinuxCaStore,
    pub has_systemd_resolved: bool,
}

impl HostProbe {
    /// Returns `true` when this Linux host is declarative NixOS.
    pub fn is_nixos(&self) -> bool {
        self.os == TargetOs::Linux && self.distro_id.eq_ignore_ascii_case("nixos")
    }

    /// Returns `true` when this Linux host uses an immutable / atomic root layout
    /// (OSTree/bootc, read-only `/usr`, or a known atomic distro family).
    pub fn is_immutable_linux(&self) -> bool {
        if self.os != TargetOs::Linux {
            return false;
        }
        if self.is_ostree_booted || self.usr_is_readonly {
            return true;
        }
        let id = self.distro_id.to_ascii_lowercase();
        matches!(
            id.as_str(),
            "bluefin"
                | "bazzite"
                | "aurora"
                | "silverblue"
                | "kinoite"
                | "fedora-atomic"
                | "microos"
                | "aeon"
                | "kalpa"
                | "steamos"
        )
    }

    /// Probes the currently running host once to build a concrete [`HostProbe`].
    pub fn detect() -> Self {
        let os = TargetOs::current();
        if os != TargetOs::Linux {
            let pretty = match os {
                TargetOs::Windows => "Windows".to_owned(),
                TargetOs::MacOs => "macOS".to_owned(),
                TargetOs::FreeBsd => detect_freebsd_pretty_name(),
                TargetOs::Linux => "Linux".to_owned(),
            };
            let distro_id = match os {
                TargetOs::Windows => "windows",
                TargetOs::MacOs => "macos",
                TargetOs::FreeBsd => "freebsd",
                TargetOs::Linux => "linux",
            };
            return Self {
                os,
                distro_id: distro_id.to_owned(),
                distro_id_like: String::new(),
                pretty_name: pretty,
                is_ostree_booted: false,
                usr_is_readonly: false,
                usr_local_writable: os == TargetOs::FreeBsd,
                opt_writable: false,
                selinux_enforcing: false,
                init_system: LinuxInitSystem::Other,
                firewall: LinuxFirewall::None,
                ca_store: LinuxCaStore::None,
                has_systemd_resolved: false,
            };
        }

        let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
        let (distro_id, distro_id_like, pretty_name) = parse_os_release(&os_release);
        let is_ostree_booted = Path::new("/run/ostree-booted").exists();
        let usr_is_readonly = probe_mount_readonly("/usr");
        let usr_local_writable = !probe_mount_readonly("/usr/local");
        let opt_writable = Path::new("/opt").is_dir() && !probe_mount_readonly("/opt");
        let selinux_enforcing = Command::new("getenforce")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("enforcing"));
        let init_system = detect_linux_init_system_live();
        let firewall = detect_linux_firewall_live();
        let ca_store = detect_linux_ca_store_live();
        let has_systemd_resolved = init_system == LinuxInitSystem::Systemd
            && Command::new("systemctl")
                .args(["is-active", "--quiet", "systemd-resolved"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

        Self {
            os,
            distro_id,
            distro_id_like,
            pretty_name,
            is_ostree_booted,
            usr_is_readonly,
            usr_local_writable,
            opt_writable,
            selinux_enforcing,
            init_system,
            firewall,
            ca_store,
            has_systemd_resolved,
        }
    }
}

fn detect_freebsd_pretty_name() -> String {
    if let Ok(out) = Command::new("freebsd-version").arg("-u").output()
        && out.status.success()
        && let Ok(ver) = String::from_utf8(out.stdout)
    {
        let trimmed = ver.trim();
        if !trimmed.is_empty() {
            return format!("FreeBSD {trimmed}");
        }
    }
    "FreeBSD".to_owned()
}

/// Pure parser extracting `(ID, ID_LIKE, PRETTY_NAME)` from `/etc/os-release`.
pub fn parse_os_release(raw: &str) -> (String, String, String) {
    let mut id = String::new();
    let mut id_like = String::new();
    let mut pretty = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_owned();
            match k.trim() {
                "ID" => id = val,
                "ID_LIKE" => id_like = val,
                "PRETTY_NAME" => pretty = val,
                _ => {}
            }
        }
    }
    if pretty.is_empty() {
        pretty = if id.is_empty() {
            "Linux".to_owned()
        } else {
            id.clone()
        };
    }
    (id, id_like, pretty)
}

/// Pure helper classifying an active Linux firewall from active probes.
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

fn detect_linux_init_system_live() -> LinuxInitSystem {
    if Path::new("/run/systemd/system").is_dir() {
        LinuxInitSystem::Systemd
    } else if Path::new("/sbin/openrc").exists()
        || Path::new("/usr/sbin/openrc").exists()
        || Path::new("/sbin/rc-service").exists()
    {
        LinuxInitSystem::OpenRc
    } else if Path::new("/etc/sv").is_dir()
        && (Path::new("/usr/bin/sv").exists()
            || Path::new("/sbin/sv").exists()
            || Path::new("/var/service").exists())
    {
        LinuxInitSystem::Runit
    } else {
        LinuxInitSystem::Other
    }
}

fn detect_linux_firewall_live() -> LinuxFirewall {
    let ufw = Command::new("ufw")
        .arg("status")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|out| {
            out.lines()
                .any(|l| l.trim().eq_ignore_ascii_case("status: active"))
        })
        .unwrap_or_else(|| {
            // Non-root fallback (`ufw status` requires root): check `/etc/ufw/ufw.conf`.
            fs::read_to_string("/etc/ufw/ufw.conf")
                .map(|raw| {
                    raw.lines()
                        .any(|l| l.trim().eq_ignore_ascii_case("enabled=yes"))
                })
                .unwrap_or(false)
        });
    let firewalld = Command::new("systemctl")
        .args(["is-active", "--quiet", "firewalld"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let nftables = Command::new("systemctl")
        .args(["is-active", "--quiet", "nftables"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    classify_linux_firewall(ufw, firewalld, nftables)
}

fn detect_linux_ca_store_live() -> LinuxCaStore {
    if Path::new("/usr/local/share/ca-certificates").is_dir()
        || Path::new("/usr/bin/update-ca-certificates").exists()
        || Path::new("/usr/sbin/update-ca-certificates").exists()
    {
        LinuxCaStore::Debian
    } else if Path::new("/etc/ca-certificates/trust-source/anchors").is_dir() {
        LinuxCaStore::Arch
    } else if Path::new("/etc/pki/ca-trust/source/anchors").is_dir() {
        LinuxCaStore::Rhel
    } else {
        LinuxCaStore::None
    }
}

fn probe_mount_readonly(path: &str) -> bool {
    let Ok(out) = Command::new("findmnt")
        .args(["-no", "OPTIONS", "--target", path])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .split(',')
        .any(|opt| opt.trim() == "ro")
}

/// Returns `true` when `name` is a standard Linux container runtime bridge interface
/// (`docker0`, `podman0`, `cni-podman0`).
pub fn is_container_bridge_interface(name: &str) -> bool {
    let clean = name.trim();
    clean.eq_ignore_ascii_case("docker0")
        || clean.eq_ignore_ascii_case("podman0")
        || clean.eq_ignore_ascii_case("cni-podman0")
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

/// Detects the live OS hostname without relying on stale shell environment
/// variables on Unix (checks `/proc/sys/kernel/hostname` and `/etc/hostname`
/// first so live `hostnamectl set-hostname` changes are observed immediately).
pub fn detect_local_hostname() -> String {
    #[cfg(not(target_os = "windows"))]
    {
        for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(raw) = std::fs::read_to_string(path) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_owned();
                }
            }
        }
        if let Ok(out) = Command::new("hostname").output()
            && out.status.success()
            && let Ok(raw) = String::from_utf8(out.stdout)
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    for key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    #[cfg(target_os = "windows")]
    if let Ok(out) = Command::new("hostname").output()
        && out.status.success()
        && let Ok(raw) = String::from_utf8(out.stdout)
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    "local-host".to_owned()
}

/// Sanitizes a DNS suffix (`internal` / `home.internal`) for safe filenames and markers.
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

pub(crate) fn os_hosts_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/etc/hosts")
    }
}

pub(crate) fn sync_managed_hosts_file(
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

pub(crate) fn strip_managed_hosts_file(suffix: &str) -> Result<(), SystemTrustError> {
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

pub(crate) fn run_checked(cmd: &mut Command, label: &str) -> Result<(), SystemTrustError> {
    let out = cmd.output()?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("exit code {:?}", out.status.code())
    };
    Err(SystemTrustError::CommandFailed {
        cmd: label.to_owned(),
        detail,
    })
}

pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

pub(crate) fn set_executable_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

//! Shared pure platform types, host probe facts, and OS-agnostic helpers.
//!
//! Boundary law: stays strictly inside `platform`, importing only `std`, `serde`,
//! `thiserror`, and `crate::platform::install`. Never imports sibling contexts.

use crate::platform::install::{InstallScope, TargetOs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use thiserror::Error;

/// Disables process core dumps at startup (`RLIMIT_CORE = 0` on Unix) so an
/// unexpected abort cannot spill ML-DSA-65, ECDSA, or TOTP secrets to disk.
pub fn harden_process_memory() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let zero = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        let _ = setrlimit(Resource::Core, zero);
    }
}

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
        let selinux_enforcing = system_command("getenforce")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("enforcing"));
        let init_system = detect_linux_init_system_live();
        let firewall = detect_linux_firewall_live();
        let ca_store = detect_linux_ca_store_live();
        let has_systemd_resolved = init_system == LinuxInitSystem::Systemd
            && system_command("systemctl")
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
    if let Ok(out) = system_command("freebsd-version").arg("-u").output()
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
    let ufw = system_command("ufw")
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
    let firewalld = system_command("systemctl")
        .args(["is-active", "--quiet", "firewalld"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let nftables = system_command("systemctl")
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
    let Ok(out) = system_command("findmnt")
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

pub use crate::kernel::lan::is_container_bridge_interface;

static ELEVATED_CACHE: OnceLock<bool> = OnceLock::new();

/// Detects whether the current process holds Administrator (Windows) or root (Unix)
/// privileges, cached for the lifetime of the process without `unsafe` code.
pub fn is_process_elevated() -> bool {
    *ELEVATED_CACHE.get_or_init(detect_process_elevated)
}

#[cfg(target_os = "windows")]
fn detect_process_elevated() -> bool {
    system_command("powershell")
        .args(["-NoProfile","-NonInteractive","-Command",
            "$p = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()); if (!$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 1 }"])
        .output().is_ok_and(|o|o.status.success())
}

#[cfg(unix)]
fn detect_process_elevated() -> bool {
    rustix::process::geteuid().is_root()
}

#[cfg(not(any(unix, windows)))]
fn detect_process_elevated() -> bool {
    false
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
        if let Ok(out) = system_command("hostname").output()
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
    if let Ok(out) = system_command("hostname").output()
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
        || trimmed.split('.').any(|label| {
            label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
        })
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
    sync_hosts_at(&os_hosts_path(), suffix, records)?;
    Ok(())
}

pub(crate) fn hosts_match(
    path: &Path,
    suffix: &str,
    records: &[(String, IpAddr)],
) -> std::io::Result<bool> {
    let existing = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(records.is_empty()),
        Err(err) => return Err(err),
    };
    Ok(render_hosts(&existing, suffix, records)? == existing)
}

/// Read and validate the existing file before opening it for writing. Updating the
/// same file retains its owner, ACLs and mount point (e.g. a bind-mounted hosts).
pub fn sync_hosts_at(
    path: &Path,
    suffix: &str,
    records: &[(String, IpAddr)],
) -> std::io::Result<bool> {
    use std::io::{Error, ErrorKind, Read, Seek, Write};
    if sanitize_suffix(suffix).as_deref().ok() != Some(suffix)
        || records.iter().any(|(name, _)| {
            name.contains(char::is_whitespace)
                || name.contains(char::is_control)
                || name.contains('#')
        })
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "invalid hosts block suffix or name",
        ));
    }
    let existing = match fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    let old = existing.as_deref().unwrap_or_default();
    let updated = render_hosts(old, suffix, records)?;
    if updated == old {
        return Ok(false);
    }
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create_new(existing.is_none());
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1); // FILE_SHARE_READ: exclude writers while committing.
    }
    let mut file = options.open(path)?;
    let mut current = String::new();
    file.read_to_string(&mut current)?;
    if current != old {
        return Err(Error::other("hosts changed during reconciliation"));
    }
    file.rewind()?;
    file.write_all(updated.as_bytes())?;
    file.set_len(updated.len() as u64)?;
    file.sync_all()?;
    if fs::read(path)? != updated.as_bytes() {
        return Err(Error::other("hosts update did not persist"));
    }
    Ok(true)
}

pub(crate) fn strip_managed_hosts_file(suffix: &str) -> Result<(), SystemTrustError> {
    sync_managed_hosts_file(suffix, &[])
}

/// Render one complete fenced block in place. Leave malformed input untouched
/// for preview callers. OS writes use the checked renderer and report the error.
pub fn splice_managed_hosts_block(
    existing: &str,
    suffix: &str,
    records: &[(String, IpAddr)],
) -> String {
    render_hosts(existing, suffix, records).unwrap_or_else(|_| existing.to_owned())
}

pub fn strip_managed_hosts_block(existing: &str, suffix: &str) -> String {
    splice_managed_hosts_block(existing, suffix, &[])
}

fn render_hosts(
    existing: &str,
    suffix: &str,
    records: &[(String, IpAddr)],
) -> std::io::Result<String> {
    let begin = format!("# BEGIN KOI-MANAGED ({suffix})");
    let end = format!("# END KOI-MANAGED ({suffix})");
    let malformed = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "incomplete or nested Koi hosts markers",
        )
    };
    let mut block = String::new();
    if !records.is_empty() {
        let mut by_ip: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (fqdn, ip) in records {
            let name = fqdn.trim().trim_matches('.').to_ascii_lowercase();
            if !name.is_empty() {
                by_ip.entry(ip.to_string()).or_default().push(name);
            }
        }
        if !by_ip.is_empty() {
            let nl = if existing.contains("\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            block.push_str(&format!("{begin}{nl}"));
            for (ip, mut names) in by_ip {
                names.sort();
                names.dedup();
                block.push_str(&format!("{ip} {}{nl}", names.join(" ")));
            }
            block.push_str(&format!("{end}{nl}"));
        }
    }
    let mut out = String::with_capacity(existing.len());
    let text = existing.strip_prefix('\u{feff}').unwrap_or(existing);
    out.push_str(&existing[..existing.len() - text.len()]);
    let mut inside = false;
    let mut replaced = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed == begin && !inside {
            inside = true;
        } else if trimmed == end && inside {
            if !replaced {
                out.push_str(&block);
            }
            replaced = true;
            inside = false;
        } else if trimmed == end
            || (inside
                && (trimmed.starts_with("# BEGIN KOI-MANAGED (")
                    || trimmed.starts_with("# END KOI-MANAGED (")))
        {
            return Err(malformed());
        } else if !inside {
            out.push_str(line);
        }
    }
    if inside {
        return Err(malformed());
    }
    if !replaced && !block.is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&block);
    }
    Ok(out)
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

/// Raw argv shared by every service manager. Quoting belongs to the adapter.
pub(crate) fn render_serve_args(
    scope: InstallScope,
    data_dir: &str,
    relaxed_onboarding: bool,
) -> Vec<String> {
    serve_args(
        scope,
        data_dir,
        &super::lifecycle::Options {
            relaxed: relaxed_onboarding,
            ..Default::default()
        },
    )
}
pub(crate) fn machine_args(data_dir: &str, opts: &super::lifecycle::Options) -> Vec<String> {
    serve_args(InstallScope::Machine, data_dir, opts)
}
fn serve_args(
    scope: InstallScope,
    data_dir: &str,
    opts: &super::lifecycle::Options,
) -> Vec<String> {
    let mut args = vec!["serve"];
    if opts.token {
        args.push("--require-token")
    }
    args.extend(["--bind", "127.0.0.1:5641"]);
    if scope == InstallScope::Machine {
        args.extend([
            "--peer-bind",
            "0.0.0.0:5642",
            "--pond-bind",
            "0.0.0.0:5643",
            "--tls-bind",
            "0.0.0.0:443",
            "--dns-bind",
            "127.0.0.1:53",
        ]);
    }
    args.extend(["--data-dir", data_dir]);
    match scope {
        InstallScope::Machine => {
            args.push(if opts.account.is_some() {
                "--no-auto-system-trust"
            } else {
                "--auto-system-trust"
            });
            if opts.relaxed {
                args.extend(["--onboarding", "relaxed"]);
            }
        }
        InstallScope::User => args.push("--no-certmesh"),
    }
    args.into_iter().map(str::to_owned).collect()
}

pub(crate) fn read_regular_file(path: &Path) -> Result<Option<Vec<u8>>, SystemTrustError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(fs::read(path)?)),
        Ok(_) => Err(SystemTrustError::Unsupported(format!(
            "Expected a regular file at {}",
            path.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn stage_public_file(path: &Path, bytes: &[u8]) -> Result<(), SystemTrustError> {
    let parent = path
        .parent()
        .ok_or_else(|| SystemTrustError::Unsupported("Missing directory".into()))?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// A single digest is the original receipt format. During replacement both
/// the previous and intended digest are valid until the atomic rename commits.
/// This allows retry after interruption without keeping executable copies.
pub(crate) fn recorded_digest(
    path: &Path,
    receipt: &Path,
) -> Result<Option<String>, SystemTrustError> {
    let Some(bytes) = read_regular_file(path)? else {
        return Ok(None);
    };
    let digest = super::sha256_hex(&bytes);
    let Some(record) = read_regular_file(receipt)? else {
        return Ok(None);
    };
    // One committed digest or exactly two during atomic replacement.
    let lines: Vec<_> = record
        .strip_suffix(b"\n")
        .unwrap_or(&record)
        .split(|v| *v == b'\n')
        .collect();
    let valid = matches!(lines.len(), 1 | 2)
        && lines.iter().all(|line| {
            line.len() == 64
                && line
                    .iter()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
        && lines.contains(&digest.as_bytes());
    if !valid {
        return Err(SystemTrustError::Unsupported(format!(
            "Preserved modified file {}",
            path.display()
        )));
    }
    Ok(Some(digest))
}

pub(crate) fn verify_binary(binary: &Path, receipt: &Path) -> Result<(), SystemTrustError> {
    if recorded_digest(binary, receipt)?.is_none() && binary.try_exists()? {
        return Err(SystemTrustError::Unsupported(format!(
            "Preserved unmanaged executable {}",
            binary.display()
        )));
    }
    Ok(())
}

pub(crate) fn replace_recorded(
    path: &Path,
    receipt: &Path,
    digest: &str,
    write: impl FnOnce() -> Result<(), SystemTrustError>,
) -> Result<(), SystemTrustError> {
    let old = recorded_digest(path, receipt)?;
    if old.is_none() && path.try_exists()? {
        return Err(SystemTrustError::Unsupported(format!(
            "Preserved unmanaged file {}",
            path.display()
        )));
    }
    let pending = match old.as_deref() {
        Some(previous) if previous != digest => format!("{previous}\n{digest}"),
        _ => digest.to_owned(),
    };
    stage_public_file(receipt, pending.as_bytes())?;
    write()?;
    if recorded_digest(path, receipt)?.as_deref() != Some(digest) {
        return Err(SystemTrustError::Unsupported(format!(
            "Could not verify {}",
            path.display()
        )));
    }
    if pending != digest {
        stage_public_file(receipt, digest.as_bytes())?;
    }
    Ok(())
}

pub(crate) fn install_recorded_binary(
    source: &Path,
    binary: &Path,
    data: &Path,
    receipt: &Path,
) -> Result<bool, SystemTrustError> {
    if same_path(source, binary) {
        return Ok(false);
    }
    // Stage before publishing the digest, so source changes cannot alter
    // which bytes the receipt authorizes.
    let staged = stage_binary(source, binary, data)?;
    let digest = super::sha256_hex(&fs::read(staged.path())?);
    replace_recorded(binary, receipt, &digest, || {
        staged.persist(binary).map_err(|e| e.error)?;
        Ok(())
    })?;
    Ok(true)
}

fn stage_binary(
    source: &Path,
    binary: &Path,
    data: &Path,
) -> Result<tempfile::NamedTempFile, SystemTrustError> {
    if let Some(dir) = binary.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::create_dir_all(data)?;
    let mut staged = tempfile::NamedTempFile::new_in(binary.parent().unwrap_or(Path::new(".")))?;
    std::io::copy(&mut fs::File::open(source)?, staged.as_file_mut())?;
    set_executable_permissions(staged.path())?;
    staged.as_file().sync_all()?;
    Ok(staged)
}

pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

pub(crate) fn set_executable_permissions(path: &Path) -> Result<(), SystemTrustError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod hosts_tests {
    use super::*;

    fn routes(ip: &str) -> Vec<(String, IpAddr)> {
        ["app.peer.internal", "app-mcp.peer.internal"]
            .map(|name| (name.to_owned(), ip.parse().unwrap()))
            .to_vec()
    }

    #[test]
    fn host_records_cannot_insert_another_line_or_comment() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("hosts");
        for name in ["demo\nextra", "demo other", "demo#comment"] {
            assert!(
                sync_hosts_at(
                    &path,
                    "internal",
                    &[(name.to_owned(), IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))]
                )
                .is_err()
            );
        }
        assert!(sync_hosts_at(&path, "bad\nzone", &[]).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn invalid_input_never_becomes_an_empty_hosts_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        for invalid in [
            &b"# user comment \xff\n127.0.0.1 localhost\n"[..],
            b"# BEGIN KOI-MANAGED (internal)\n192.0.2.9 unrelated\n",
            b"# END KOI-MANAGED (internal)\n192.0.2.9 unrelated\n",
        ] {
            fs::write(&path, invalid).unwrap();
            let result = sync_hosts_at(&path, "internal", &routes("192.0.2.7"));
            assert_eq!(fs::read(&path).unwrap(), invalid);
            assert!(result.is_err());
        }
    }

    #[test]
    fn a_moving_peer_replaces_only_its_managed_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        let before = "\u{feff}# local\r\n127.0.0.1 localhost\r\n";
        let after = "192.0.2.20 workstation\r\n# keep this";
        let old = splice_managed_hosts_block("", "internal", &routes("192.0.2.3"));
        fs::write(&path, format!("{before}{old}{after}")).unwrap();
        let desired = routes("192.0.2.7");
        sync_hosts_at(&path, "internal", &desired).unwrap();
        let updated = fs::read_to_string(&path).unwrap();
        assert!(updated.starts_with(before));
        assert!(updated.ends_with(after));
        assert!(!updated.contains("192.0.2.3"));
        assert!(updated.contains("192.0.2.7 app-mcp.peer.internal app.peer.internal"));
        assert_eq!(
            strip_managed_hosts_block(&updated, "internal"),
            format!("{before}{after}")
        );
        assert_eq!(
            splice_managed_hosts_block(&updated, "internal", &desired),
            updated
        );
    }
}

#[test]
fn dns_labels_have_bounds_and_no_empty_intermediate_labels() {
    for bad in ["a..b", "a.-b", "a-.b", "test';exit", "a/b", &"z".repeat(64)] {
        assert!(sanitize_suffix(bad).is_err());
    }
}

/// Normalized DNS suffix for OS command arguments and path components.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsSuffix(String);
impl DnsSuffix {
    pub fn new(raw: &str) -> Result<Self, SystemTrustError> {
        sanitize_suffix(raw).map(Self)
    }
}
impl std::ops::Deref for DnsSuffix {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Display for DnsSuffix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl AsRef<Path> for DnsSuffix {
    fn as_ref(&self) -> &Path {
        Path::new(&self.0)
    }
}

fn checked_directory(
    name: &str,
    value: Option<std::ffi::OsString>,
) -> Result<PathBuf, SystemTrustError> {
    value
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute() && dir.parent().is_some())
        .ok_or_else(|| {
            SystemTrustError::Unsupported(format!("{name} must specify an absolute user directory"))
        })
}

pub(crate) fn user_directory(name: &str) -> Result<PathBuf, SystemTrustError> {
    checked_directory(name, std::env::var_os(name))
}

pub(crate) fn signal(name: &str, args: &[&str]) -> Option<String> {
    let out = system_command(name)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .ok()?;
    let value = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (out.status.success() && !value.is_empty()).then_some(value)
}

pub(crate) fn system_command(name: &str) -> Command {
    assert!(!name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
    #[cfg(windows)]
    {
        let system = Path::new(r"C:\Windows\System32");
        let file = if name == "powershell" {
            system.join(r"WindowsPowerShell\v1.0\powershell.exe")
        } else {
            system.join(format!("{name}.exe"))
        };
        let mut child = Command::new(file);
        child.env("PATH",r"C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0")
             .env("PSModulePath",r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules;C:\Program Files\WindowsPowerShell\Modules");
        child
    }
    #[cfg(not(windows))]
    {
        const DIRS: &[&str] = &[
            "/usr/sbin",
            "/sbin",
            "/usr/bin",
            "/bin",
            "/run/current-system/sw/bin",
            "/run/current-system/profile/bin",
            "/run/current-system/profile/sbin",
            "/nix/var/nix/profiles/default/bin",
            "/usr/local/sbin",
            "/usr/local/bin",
        ];
        let file = DIRS
            .iter()
            .map(|base| Path::new(base).join(name))
            .find(|file| file.is_file())
            .unwrap_or_else(|| Path::new(DIRS[0]).join(name));
        let mut child = Command::new(file);
        child.env("PATH", DIRS.join(":"));
        child
    }
}

pub(crate) fn report_step(
    steps: &mut super::lifecycle::Cleanup,
    label: String,
    result: Result<(), SystemTrustError>,
) {
    steps.record(label, result);
}

pub(crate) fn check_anchor(path: &Path, new: Option<&Path>) -> Result<(), SystemTrustError> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(m) if m.is_file() => {}
        _ => return Err(SystemTrustError::InvalidPem),
    }
    let pem = std::fs::read_to_string(path)?;
    if !crate::web_pki::managed_root(&pem) {
        return Err(SystemTrustError::InvalidPem);
    }
    if let Some(new) = new
        && crate::web_pki::certificate(&pem)
            != crate::web_pki::certificate(&std::fs::read_to_string(new)?)
    {
        return Err(SystemTrustError::Unsupported(
            "Managed root changed. Verify the space before koi trust install --replace".into(),
        ));
    }
    Ok(())
}

pub(crate) fn remove_if_present(path: impl AsRef<Path>) -> Result<(), SystemTrustError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[test]
fn adapter_inputs_and_commands_are_scoped() {
    for name in ["HOME", "LOCALAPPDATA"] {
        assert!(checked_directory(name, None).is_err());
        assert!(checked_directory(name, Some("relative".into())).is_err());
    }
    for input in ["a;exit", "a\\b", "../etc", "a'b", "a..b", "a$()"] {
        assert!(DnsSuffix::new(input).is_err());
    }
    for name in ["powershell", "systemctl", "nixos-rebuild", "nonexistent"] {
        assert!(Path::new(system_command(name).get_program()).is_absolute());
    }
    #[cfg(unix)]
    {
        let command = system_command("hostname");
        let path = command
            .get_envs()
            .find(|(k, _)| *k == "PATH")
            .unwrap()
            .1
            .unwrap();
        for bin in [
            "/run/current-system/profile/bin",
            "/run/current-system/profile/sbin",
        ] {
            assert!(std::env::split_paths(path).any(|p| p == Path::new(bin)));
        }
    }
    let mut steps = super::lifecycle::Cleanup::default();
    report_step(
        &mut steps,
        "Remove DNS".into(),
        Err(SystemTrustError::Unsupported("fixture".into())),
    );
    assert!(!steps.complete());
    assert!(
        matches!(&steps.0[0],super::lifecycle::Effect::Failed{operation,reason} if operation=="Remove DNS" && reason.contains("fixture"))
    );
}

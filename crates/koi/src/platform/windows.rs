//! Windows platform adapter (Task Scheduler SYSTEM/ONLOGON, Cert:\LocalMachine\Root,
//! NRPT scoped split-DNS, Windows Firewall Private rules, fenced hosts fallback).

use crate::platform::PlatformAdapter;
use crate::platform::common::{
    InstallApplyReport, SystemTrustError, TrustScope, run_checked, same_path,
    strip_managed_hosts_file, sync_managed_hosts_file,
};
use crate::platform::install::{
    InstallPlan, InstallScope, TargetOs, machine_scope_notes, user_scope_notes,
};
use crate::platform::network_posture::{
    NetworkPosture, WINDOWS_POSTURE_SCRIPT, parse_windows_posture_output,
};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Windows OS platform adapter.
#[derive(Debug, Default)]
pub struct WindowsAdapter;

impl WindowsAdapter {
    pub fn new() -> Self {
        Self
    }
}

/// Pure helper rendering the Windows NRPT PowerShell upsert script for `suffix`.
pub fn windows_nrpt_upsert_script(suffix: &str) -> String {
    let comment = format!("koi-managed:{suffix}");
    format!(
        "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; \
         Add-DnsClientNrptRule -Namespace '.{suffix}' -NameServers '127.0.0.1' -Comment '{comment}' | Out-Null"
    )
}

fn run_powershell(script: &str) -> Result<(), SystemTrustError> {
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    run_checked(&mut cmd, "powershell")
}

impl PlatformAdapter for WindowsAdapter {
    fn id(&self) -> &'static str {
        "windows"
    }

    fn summary(&self) -> String {
        "Windows (Task Scheduler · LocalMachine\\Root · NRPT · Windows Firewall)".to_owned()
    }

    fn target_os(&self) -> TargetOs {
        TargetOs::Windows
    }

    fn plan_install(&self, scope: InstallScope, relaxed_onboarding: bool) -> InstallPlan {
        match scope {
            InstallScope::Machine => {
                let bin = r"C:\Program Files\Koi\koi.exe";
                let data = r"C:\ProgramData\Koi";
                let onboarding_flag = if relaxed_onboarding {
                    " --onboarding relaxed"
                } else {
                    ""
                };
                let task_cmd = format!(
                    "\"{bin}\" serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:53 --data-dir \"{data}\" --auto-system-trust{onboarding_flag}"
                );
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Windows,
                    service_name: "Koi".into(),
                    binary_path: bin.into(),
                    data_dir: data.into(),
                    certmesh_enabled: true,
                    requires_elevation: true,
                    unit_or_task_preview: format!(
                        r#"schtasks /Create /F /RU SYSTEM /RL HIGHEST /SC ONSTART /TN "Koi" /TR "{task_cmd}""#
                    ),
                    notes: machine_scope_notes(),
                }
            }
            InstallScope::User => {
                let bin = r"%LOCALAPPDATA%\Koi\bin\koi.exe";
                let data = r"%LOCALAPPDATA%\Koi\data";
                let task_cmd = format!(
                    "\"{bin}\" serve --bind 127.0.0.1:5641 --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:5644 --data-dir \"{data}\""
                );
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Windows,
                    service_name: "KoiUser".into(),
                    binary_path: bin.into(),
                    data_dir: data.into(),
                    certmesh_enabled: false,
                    requires_elevation: false,
                    unit_or_task_preview: format!(
                        r#"schtasks /Create /F /SC ONLOGON /TN "KoiUser" /TR "{task_cmd}""#
                    ),
                    notes: user_scope_notes(),
                }
            }
        }
    }

    fn detect_network_posture(&self, trusted_fingerprints: &[String]) -> NetworkPosture {
        let output = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                WINDOWS_POSTURE_SCRIPT,
            ])
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let raw = String::from_utf8_lossy(&out.stdout);
                parse_windows_posture_output(&raw, trusted_fingerprints)
            }
            _ => parse_windows_posture_output("", trusted_fingerprints),
        }
    }

    fn install_web_root_cert(
        &self,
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

    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        _suffix: &str,
    ) -> Result<(), SystemTrustError> {
        let store = match scope {
            TrustScope::Machine => "Cert:\\LocalMachine\\Root",
            TrustScope::User => "Cert:\\CurrentUser\\Root",
        };
        let script = format!(
            "Get-ChildItem '{store}' | Where-Object {{ $_.Subject -like '*O=Koi Mesh*' }} | Remove-Item -ErrorAction SilentlyContinue"
        );
        run_powershell(&script)
    }

    fn sync_split_dns_impl(
        &self,
        suffix: &str,
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<String, SystemTrustError> {
        if dns_bind_port == Some(53)
            && run_powershell(&windows_nrpt_upsert_script(suffix)).is_ok()
        {
            let _ = sync_managed_hosts_file(suffix, host_records);
            return Ok("nrpt".to_owned());
        }
        sync_managed_hosts_file(suffix, host_records)?;
        Ok("hosts".to_owned())
    }

    fn remove_split_dns_impl(&self, suffix: &str) -> Result<(), SystemTrustError> {
        let comment = format!("koi-managed:{suffix}");
        let script = format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"
        );
        let _ = run_powershell(&script);
        let _ = strip_managed_hosts_file(suffix);
        Ok(())
    }

    fn apply_install_impl(
        &self,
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
                    let _ = Command::new("schtasks")
                        .args(["/End", "/TN", "Koi"])
                        .output();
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
                steps.push("Ensured C:\\Program Files\\Koi is on the machine PATH".into());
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
                steps.push("Registered SYSTEM boot task `Koi`".into());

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
                steps.push(
                    "Configured Private-network Windows Firewall rules (TCP 5642, TCP 443, UDP 5353)"
                        .into(),
                );

                run_checked(
                    Command::new("schtasks").args(["/Run", "/TN", "Koi"]),
                    "schtasks /Run Koi",
                )?;
                steps.push("Started Koi whole-machine daemon".into());

                Ok(InstallApplyReport {
                    adapter_id: self.id().to_owned(),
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
                    std::env::var("LOCALAPPDATA")
                        .unwrap_or_else(|_| r"C:\Users\Public\AppData\Local".into()),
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
                    adapter_id: self.id().to_owned(),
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

    fn apply_uninstall_impl(&self, scope: InstallScope) -> Result<Vec<String>, SystemTrustError> {
        let mut steps = Vec::new();
        match scope {
            InstallScope::Machine => {
                let _ = Command::new("schtasks")
                    .args(["/End", "/TN", "Koi"])
                    .output();
                let _ = Command::new("schtasks")
                    .args(["/Delete", "/F", "/TN", "Koi"])
                    .output();
                let _ = run_powershell(
                    "Get-Process -Name 'koi' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq 'C:\\Program Files\\Koi\\koi.exe' } | Stop-Process -Force -ErrorAction SilentlyContinue",
                );
                let _ = run_powershell(
                    "Remove-NetFirewallRule -DisplayName 'Koi Certmesh Peer','Koi Pond HTTPS','Koi mDNS' -ErrorAction SilentlyContinue",
                );
                steps.push("Stopped and removed SYSTEM task `Koi` and firewall rules".into());
            }
            InstallScope::User => {
                let _ = Command::new("schtasks")
                    .args(["/End", "/TN", "KoiUser"])
                    .output();
                let _ = Command::new("schtasks")
                    .args(["/Delete", "/F", "/TN", "KoiUser"])
                    .output();
                steps.push("Stopped and removed per-user task `KoiUser`".into());
            }
        }
        Ok(steps)
    }
}

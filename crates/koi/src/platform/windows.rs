//! Windows platform adapter (Task Scheduler SYSTEM/ONLOGON, Cert:\LocalMachine\Root,
//! NRPT scoped split-DNS, Windows Firewall Private rules, fenced hosts fallback).

use crate::platform::PlatformAdapter;
use crate::platform::common::render_serve_args;
use crate::platform::common::system_command;
use crate::platform::common::{
    InstallApplyReport, SystemTrustError, TrustScope, run_checked, strip_managed_hosts_file,
    sync_managed_hosts_file,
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

/// Windows OS platform adapter.
#[derive(Debug, Default)]
pub struct WindowsAdapter;

impl WindowsAdapter {
    pub fn new() -> Self {
        Self
    }
}

/// Pure helper rendering the Windows NRPT PowerShell upsert script for `suffix`.
pub fn windows_nrpt_upsert_script(suffix: &crate::platform::DnsSuffix) -> String {
    let comment = format!("koi-managed:{suffix}");
    format!(
        r#"$ErrorActionPreference = 'Stop'
$rules = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' }})
if ($rules.Count -eq 1 -and ($rules[0].Namespace -join ',') -eq '.{suffix}' -and ($rules[0].NameServers -join ',') -eq '127.0.0.1') {{ return }}
$rules | Remove-DnsClientNrptRule -Force
Add-DnsClientNrptRule -Namespace '.{suffix}' -NameServers '127.0.0.1' -Comment '{comment}' | Out-Null"#
    )
}

/// Pure helper rendering the Windows Error Reporting (WER) crash-dump exclusion
/// script so Windows never writes or uploads process memory dumps of `koi.exe`.
pub fn windows_wer_exclude_script() -> &'static str {
    r#"$wer = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications'
if (!(Test-Path -LiteralPath $wer)) { New-Item -Path $wer -Force | Out-Null }
New-ItemProperty -LiteralPath $wer -Name 'koi.exe' -Value 1 -PropertyType DWord -Force | Out-Null"#
}

/// Pure helper removing Koi's WER crash-dump exclusion entry during uninstall.
pub fn windows_wer_remove_script() -> &'static str {
    r#"$wer = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications'
if (Test-Path -LiteralPath $wer) { Remove-ItemProperty -LiteralPath $wer -Name 'koi.exe' -ErrorAction SilentlyContinue }"#
}

// Hosts overrides can shadow a successful NRPT lookup. Both paths therefore
// require the desired hosts block to have been applied.
fn sync_windows_dns(
    dns_bind_port: Option<u16>,
    apply_rule: impl FnOnce() -> Result<(), SystemTrustError>,
    sync_hosts: impl FnOnce() -> Result<(), SystemTrustError>,
) -> Result<crate::platform::DnsMethod, SystemTrustError> {
    let nrpt = dns_bind_port == Some(53) && apply_rule().is_ok();
    sync_hosts()?;
    Ok(if nrpt {
        super::DnsMethod::Nrpt
    } else {
        super::DnsMethod::Hosts
    })
}

fn run_powershell(script: &str) -> Result<(), SystemTrustError> {
    let mut cmd = system_command("powershell");
    let script = format!("$ErrorActionPreference = 'Stop'; {script}");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    run_checked(&mut cmd, "powershell")
}

/// Only the SYSTEM service and elevated administrators can read machine tokens.
/// Do this before writing a seal request or marker. Reject redirected data paths.
#[cfg(windows)]
pub(crate) fn protect_machine_state() -> Result<(), SystemTrustError> {
    run_powershell(
        r#"
$path = 'C:\ProgramData\Koi'
if (!(Test-Path -LiteralPath $path)) { New-Item -Path $path -ItemType Directory | Out-Null }
$item = Get-Item -LiteralPath $path -Force
if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid Koi state path' }
$acl = Get-Acl -LiteralPath $path
$acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)', [Security.AccessControl.AccessControlSections]'Owner,Access')
Set-Acl -LiteralPath $path -AclObject $acl
"#,
    )
}

fn trust_paths(scope: TrustScope, suffix: &crate::platform::DnsSuffix) -> (&'static str, String) {
    let (store, hive) = match scope {
        TrustScope::Machine => (r"Cert:\LocalMachine\Root", "HKLM"),
        TrustScope::User => (r"Cert:\CurrentUser\Root", "HKCU"),
    };
    (store, format!(r"{hive}:\SOFTWARE\Koi\WebRoots\{suffix}"))
}

fn removal_script(scope: TrustScope, suffix: &crate::platform::DnsSuffix) -> String {
    let (store, path) = trust_paths(scope, suffix);
    format!(
        r#"
if (!(Test-Path -LiteralPath '{path}')) {{ exit 0 }}
$empty = $false
$key = Get-Item -LiteralPath '{path}'
try {{
  if ($key.GetValueNames() -contains 'SHA256') {{
    $pin = $key.GetValue('SHA256', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($pin -isnot [string] -or $pin -notmatch '\A[0-9a-f]{{64}}\z') {{ throw 'Invalid Koi certificate receipt' }}
    $sha = [Security.Cryptography.SHA256]::Create()
    try {{
      Get-ChildItem -LiteralPath '{store}' | Where-Object {{
        [BitConverter]::ToString($sha.ComputeHash($_.RawData)).Replace('-','') -eq $pin
      }} | ForEach-Object {{
        $cn = $_.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        if ($_.Subject -ne $_.Issuer -or !$cn.EndsWith(' Web Root CA')) {{ throw 'Refusing to remove non-Koi CA' }}
        $_ | Remove-Item -ErrorAction Stop
      }}
    }} finally {{ $sha.Dispose() }}
    Remove-ItemProperty -LiteralPath '{path}' -Name SHA256 -ErrorAction Stop
  }}
  $empty = ($key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0)
}} finally {{ $key.Dispose() }}
if ($empty) {{
  Remove-Item -LiteralPath '{path}' -ErrorAction Stop
}}
"#
    )
}

/// Install first, verify by DER digest, then retire only the recorded root.
/// A conflicting receipt always requires an explicit operator replacement.
pub(crate) fn install_root(
    scope: TrustScope,
    suffix: &crate::platform::DnsSuffix,
    pem: &str,
    replace: bool,
) -> Result<(), SystemTrustError> {
    run_powershell(&install_script(scope, suffix, pem, replace)?)
}

fn install_script(
    scope: TrustScope,
    suffix: &crate::platform::DnsSuffix,
    pem: &str,
    replace: bool,
) -> Result<String, SystemTrustError> {
    if !crate::web_pki::managed_root(pem) || !crate::web_pki::root_valid(pem) {
        return Err(SystemTrustError::InvalidPem);
    }
    let der = crate::web_pki::certificate(pem).ok_or(SystemTrustError::InvalidPem)?;
    let pin = crate::web_pki::sha256_hex(&der);
    let (_, path) = trust_paths(scope, suffix);
    let location = match scope {
        TrustScope::Machine => "LocalMachine",
        TrustScope::User => "CurrentUser",
    };
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    Ok(format!(
        r#"
$receipt = '{path}'
if (!(Test-Path -LiteralPath $receipt)) {{ New-Item -Path $receipt -Force | Out-Null }}
$old = (Get-ItemProperty -LiteralPath $receipt).SHA256
if ($null -ne $old -and ($old -isnot [string] -or $old -notmatch '\A[0-9a-f]{{64}}\z')) {{ throw 'Invalid Koi certificate receipt' }}
if ($old -and $old -ne '{pin}' -and !${replace}) {{ throw 'Another CA is recorded for this suffix. Verify the space, then run koi trust install --replace' }}
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String('{encoded}'))
$root = [Security.Cryptography.X509Certificates.X509Store]::new('Root', [Security.Cryptography.X509Certificates.StoreLocation]::{location})
$sha = [Security.Cryptography.SHA256]::Create()
function Find-KoiRoot([string]$digest) {{
  $root.Certificates | Where-Object {{ [BitConverter]::ToString($sha.ComputeHash($_.RawData)).Replace('-','') -eq $digest }}
}}
try {{
  $root.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
  $previous = $null
  if ($old -and $old -ne '{pin}') {{
    $previous = Find-KoiRoot $old
    if ($previous) {{
      $cn = $previous.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
      if ($previous.Subject -ne $previous.Issuer -or !$cn.EndsWith(' Web Root CA')) {{ throw 'Refusing to replace non-Koi CA' }}
    }}
  }}
  $present = Find-KoiRoot '{pin}'
  try {{
    if (!$present) {{ $root.Add($cert) }}
    if (!(Find-KoiRoot '{pin}')) {{ throw 'Web Root missing after OS import' }}
    New-ItemProperty -LiteralPath $receipt -Name SHA256 -Value '{pin}' -PropertyType String -Force | Out-Null
    if ($previous) {{
      $root.Remove($previous)
      if (Find-KoiRoot $old) {{ throw 'Previous Web Root still installed' }}
    }}
  }} catch {{
    if ($previous -and !(Find-KoiRoot $old)) {{ $root.Add($previous) }}
    if ($old) {{
      New-ItemProperty -LiteralPath $receipt -Name SHA256 -Value $old -PropertyType String -Force | Out-Null
    }} else {{
      Remove-ItemProperty -LiteralPath $receipt -Name SHA256 -ErrorAction SilentlyContinue
    }}
    if (!$present) {{ $root.Remove($cert) }}
    throw
  }}
}} finally {{ $sha.Dispose(); $root.Close(); $cert.Dispose() }}"#
    ))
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
                let task_cmd = task_command(
                    bin,
                    data,
                    scope,
                    &super::lifecycle::Options {
                        relaxed: relaxed_onboarding,
                        ..Default::default()
                    },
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
                    unit_or_task_preview: task_preview(scope, &task_cmd),
                    notes: machine_scope_notes(),
                }
            }
            InstallScope::User => {
                let bin = r"%LOCALAPPDATA%\Koi\bin\koi.exe";
                let data = r"%LOCALAPPDATA%\Koi\data";
                let task_cmd = task_command(bin, data, scope, &Default::default());
                InstallPlan {
                    adapter_id: self.id().to_owned(),
                    scope,
                    os: TargetOs::Windows,
                    service_name: "KoiUser".into(),
                    binary_path: bin.into(),
                    data_dir: data.into(),
                    certmesh_enabled: false,
                    requires_elevation: false,
                    unit_or_task_preview: task_preview(scope, &task_cmd),
                    notes: user_scope_notes(),
                }
            }
        }
    }

    fn detect_network_posture(
        &self,
        link: &crate::kernel::LanLink,
        trusted_fingerprints: &[String],
    ) -> NetworkPosture {
        let Some(index) = link.index.filter(|i| *i > 0) else {
            return NetworkPosture::unknown();
        };
        let script = format!("$selected = {index}; {WINDOWS_POSTURE_SCRIPT}");
        let output = system_command("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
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
        suffix: &crate::platform::DnsSuffix,
        cert_path: &Path,
    ) -> Result<(), SystemTrustError> {
        let pem = fs::read_to_string(cert_path)?;
        install_root(scope, suffix, &pem, false)
    }

    fn remove_web_root_cert(
        &self,
        scope: TrustScope,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        run_powershell(&removal_script(scope, suffix))
    }

    fn sync_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
        dns_bind_port: Option<u16>,
        host_records: &[(String, IpAddr)],
    ) -> Result<crate::platform::DnsMethod, SystemTrustError> {
        sync_windows_dns(
            dns_bind_port,
            || run_powershell(&windows_nrpt_upsert_script(suffix)),
            || sync_managed_hosts_file(suffix, host_records),
        )
    }

    fn remove_split_dns_impl(
        &self,
        suffix: &crate::platform::DnsSuffix,
    ) -> Result<(), SystemTrustError> {
        let comment = format!("koi-managed:{suffix}");
        let script = format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' }} | Remove-DnsClientNrptRule -Force -ErrorAction Stop"
        );
        let result = run_powershell(&script);
        strip_managed_hosts_file(suffix)?;
        result?;
        Ok(())
    }

    fn installer(&self) -> crate::platform::lifecycle::Installer {
        use crate::platform::lifecycle::Installer;
        Installer::Windows
    }
    fn apply_install_impl(
        &self,
        resolved: &crate::platform::lifecycle::Resolved,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        let scope = resolved.plan.scope;
        let mut steps = Vec::new();
        match scope {
            InstallScope::Machine => {
                let dest_bin = Path::new(&resolved.plan.binary_path);
                stop_task(scope)?;
                if resolved.install_binary()? {
                    steps.push(format!("Installed binary to {}", dest_bin.display()));
                }
                let path_script = r#"
                    $dir = 'C:\Program Files\Koi';
                    $cur = [Environment]::GetEnvironmentVariable('Path', 'Machine');
                    if ($cur -and ($cur -split ';' | Where-Object { $_.TrimEnd('\') -ieq $dir }).Count -eq 0) {
                        [Environment]::SetEnvironmentVariable('Path', ($cur.TrimEnd(';') + ';' + $dir), 'Machine');
                    }
                "#;
                run_powershell(path_script)?;
                steps.push("Ensured C:\\Program Files\\Koi is on the machine PATH".into());
                run_powershell(windows_wer_exclude_script())?;
                steps.push("Excluded koi.exe from Windows Error Reporting memory dumps".into());
                let task_cmd = resolved
                    .task_command
                    .as_deref()
                    .expect("resolved Windows task");
                run_checked(
                    system_command("schtasks").args([
                        "/Create", "/F", "/RU", "SYSTEM", "/RL", "HIGHEST", "/SC", "ONSTART",
                        "/TN", "Koi", "/TR", task_cmd,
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
                            New-NetFirewallRule -DisplayName $r.Name -Group Koi.Managed -Direction Inbound -Action Allow -Protocol $r.Proto -LocalPort $r.Port -Profile Private | Out-Null
                        }
                    }
                "#;
                run_powershell(fw_script)?;
                steps.push(
                    "Configured Private-network Windows Firewall rules (TCP 5642, TCP 443, UDP 5353)"
                        .into(),
                );

                run_checked(
                    system_command("schtasks").args(["/Run", "/TN", "Koi"]),
                    "schtasks /Run Koi",
                )?;
                steps.push("Started Koi whole-machine daemon".into());

                Ok(resolved.report(steps))
            }
            InstallScope::User => {
                let dest_bin = Path::new(&resolved.plan.binary_path);
                stop_task(scope)?;
                if resolved.install_binary()? {
                    steps.push(format!("Installed binary to {}", dest_bin.display()));
                }
                let task_cmd = resolved
                    .task_command
                    .as_deref()
                    .expect("resolved Windows task");
                run_checked(
                    system_command("schtasks").args([
                        "/Create", "/F", "/SC", "ONLOGON", "/TN", "KoiUser", "/TR", task_cmd,
                    ]),
                    "schtasks /Create KoiUser",
                )?;
                steps.push("Registered per-user logon task `KoiUser` (zero elevation)".into());
                run_checked(
                    system_command("schtasks").args(["/Run", "/TN", "KoiUser"]),
                    "schtasks /Run KoiUser",
                )?;
                steps.push("Started Koi per-user daemon".into());
                Ok(resolved.report(steps))
            }
        }
    }

    fn apply_uninstall_impl(
        &self,
        scope: InstallScope,
    ) -> Result<crate::platform::lifecycle::Cleanup, SystemTrustError> {
        let mut steps = crate::platform::lifecycle::Cleanup::default();
        let name = if scope == InstallScope::Machine {
            "Koi"
        } else {
            "KoiUser"
        };
        crate::platform::common::report_step(
            &mut steps,
            format!("Remove scheduled task {name}"),
            run_powershell(&format!(
                r#"
            $task = Get-ScheduledTask | Where-Object {{ $_.TaskName -eq '{name}' -and $_.TaskPath -eq '\' }}
            if ($task) {{
                if ($task.State -eq 'Running') {{ $task | Stop-ScheduledTask }}
                $task | Unregister-ScheduledTask -Confirm:$false
                if (Get-ScheduledTask | Where-Object {{ $_.TaskName -eq '{name}' -and $_.TaskPath -eq '\' }}) {{ throw 'Scheduled task still present' }}
            }}"#
            )),
        );
        if scope == InstallScope::Machine {
            crate::platform::common::report_step(
                &mut steps,
                "Remove Windows Firewall rules".into(),
                run_powershell(
                    "Get-NetFirewallRule | Where-Object { $_.Group -eq 'Koi.Managed' -and $_.DisplayName -in 'Koi Certmesh Peer','Koi Pond HTTPS','Koi mDNS' } | Remove-NetFirewallRule -ErrorAction Stop",
                ),
            );
            crate::platform::common::report_step(
                &mut steps,
                "Remove Windows Error Reporting exclusion".into(),
                run_powershell(windows_wer_remove_script()),
            );
        }
        Ok(steps)
    }
}

pub(crate) fn task_command(
    bin: &str,
    data: &str,
    scope: InstallScope,
    opts: &super::lifecycle::Options,
) -> String {
    let data = format!("\"{data}\"");
    let args = match scope {
        InstallScope::Machine => super::common::machine_args(&data, opts),
        InstallScope::User => render_serve_args(scope, &data, false),
    }
    .join(" ");
    format!("\"{bin}\" {args}")
}
pub(crate) fn task_preview(scope: InstallScope, task_cmd: &str) -> String {
    match scope {
        InstallScope::Machine => format!(
            r#"schtasks /Create /F /RU SYSTEM /RL HIGHEST /SC ONSTART /TN "Koi" /TR "{task_cmd}""#
        ),
        InstallScope::User => {
            format!(r#"schtasks /Create /F /SC ONLOGON /TN "KoiUser" /TR "{task_cmd}""#)
        }
    }
}
pub(crate) fn verify_task(resolved: &super::lifecycle::Resolved) -> Result<(), SystemTrustError> {
    let plan = &resolved.plan;
    let executable = plan.binary_path.replace('\'', "''");
    let expected = resolved
        .task_command
        .as_ref()
        .expect("Windows task")
        .replace('\'', "''");
    let name = &plan.service_name;
    let running = format!(
        r#"
for ($i=0; $i -lt 20 -and $task.State -ne 'Running'; ++$i) {{
    Start-Sleep -Milliseconds 250
    $task = Get-ScheduledTask -TaskPath '\' -TaskName '{name}'
}}
if ($task.State -ne 'Running') {{ throw 'Koi task did not enter Running state' }}
"#
    );
    run_powershell(&format!(
        r#"$ErrorActionPreference='Stop'
$task = Get-ScheduledTask -TaskPath '\' -TaskName '{name}'
$action = $task.Actions[0]
$command = '"' + $action.Execute.Trim('"') + '" ' + $action.Arguments
if ($task.Actions.Count -ne 1 -or $action.Execute.Trim('"') -ne '{executable}' -or $command -cne '{expected}') {{ throw 'Registered command differs from installation plan' }}
{running}"#
    ))
}

pub(crate) fn check_task(scope: InstallScope) -> Result<(), SystemTrustError> {
    let (name, bin, data) = match scope {
        InstallScope::Machine => (
            "Koi",
            PathBuf::from(r"C:\Program Files\Koi\koi.exe"),
            PathBuf::from(r"C:\ProgramData\Koi"),
        ),
        InstallScope::User => {
            let base = crate::platform::common::user_directory("LOCALAPPDATA")?.join("Koi");
            ("KoiUser", base.join(r"bin\koi.exe"), base.join("data"))
        }
    };
    let commands = supported_commands(scope, &bin.to_string_lossy(), &data.to_string_lossy())
        .into_iter()
        .map(|value| format!("'{}'", value.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",");
    run_powershell(&format!(
        r#"$ErrorActionPreference='Stop'
$task=Get-ScheduledTask | Where-Object {{ $_.TaskName -eq '{name}' -and $_.TaskPath -eq '\' }}
if ($task) {{
    $action = $task.Actions[0]
    $command = '"' + $action.Execute.Trim('"') + '" ' + $action.Arguments
    if ($task.Actions.Count -ne 1 -or $command -cnotin @({commands})) {{ throw 'Preserved unrelated or modified scheduled task' }}
}}"#
    ))
}

fn supported_commands(scope: InstallScope, bin: &str, data: &str) -> Vec<String> {
    let mut commands = Vec::new();
    for token in [false, true] {
        for relaxed in [false, true] {
            if scope == InstallScope::User && (token || relaxed) {
                continue;
            }
            commands.push(task_command(
                bin,
                data,
                scope,
                &super::lifecycle::Options {
                    token,
                    relaxed,
                    ..Default::default()
                },
            ));
        }
    }
    commands
}

fn stop_task(scope: InstallScope) -> Result<(), SystemTrustError> {
    let name = if scope == InstallScope::Machine {
        "Koi"
    } else {
        "KoiUser"
    };
    run_powershell(&format!(
        r#"
$task=Get-ScheduledTask | Where-Object {{ $_.TaskName -eq '{name}' -and $_.TaskPath -eq '\' }}
if ($task -and $task.State -eq 'Running') {{
    $task | Stop-ScheduledTask
    for ($i=0; $i -lt 60; ++$i) {{
        Start-Sleep -Milliseconds 250
        if ((Get-ScheduledTask -TaskName '{name}' -TaskPath '\').State -ne 'Running') {{ return }}
    }}
    throw 'Koi task failed to stop'
}}"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn replace_conflicting_receipt_in_isolated_windows_store() {
        // Exercise real CryptoAPI add, lookup and retirement without granting
        // trust. Only the store name and receipt destination are redirected.
        let name = format!("KoiReceiptCheck{}", std::process::id());
        let suffix = crate::platform::DnsSuffix::new("check.invalid").unwrap();
        let receipt = format!(r"HKCU:\Software\{name}");
        let (_, production) = trust_paths(TrustScope::User, &suffix);
        let generate = || {
            use rcgen::{
                BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
            };
            let mut name = DistinguishedName::new();
            name.push(DnType::OrganizationName, "Receipt");
            name.push(DnType::CommonName, "Receipt Web Root CA");
            let mut params = CertificateParams::default();
            params.distinguished_name = name;
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .self_signed(&KeyPair::generate().unwrap())
                .unwrap()
                .pem()
        };
        let a = generate();
        let b = generate();
        let pin =
            |pem: &str| crate::web_pki::sha256_hex(&crate::web_pki::certificate(pem).unwrap());
        let script = |pem, replace| {
            let code = install_script(TrustScope::User, &suffix, pem, replace).unwrap();
            assert_eq!(code.matches("::new('Root',").count(), 1);
            assert_eq!(code.matches(&production).count(), 1);
            code.replace("::new('Root',", &format!("::new('{name}',"))
                .replace(&production, &receipt)
        };
        let check = format!(
            r#"
$key = 'HKCU:\Software\Microsoft\SystemCertificates\{name}'
if ((Test-Path -LiteralPath $key) -or (Test-Path -LiteralPath '{receipt}')) {{ throw 'occupied' }}
function Assert-Only([string]$expected) {{
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('{name}', 'CurrentUser')
    $hash = [Security.Cryptography.SHA256]::Create()
    try {{
        $store.Open('ReadOnly')
        if ($store.Certificates.Count -ne 1) {{ throw 'unexpected root count' }}
        $actual = [BitConverter]::ToString($hash.ComputeHash($store.Certificates[0].RawData)).Replace('-','')
        if ($actual -ne $expected -or (Get-ItemProperty -LiteralPath '{receipt}').SHA256 -ne $expected) {{ throw 'wrong pin' }}
    }} finally {{ $store.Close(); $hash.Dispose() }}
}}
try {{
    & {{ {first} }}
    Assert-Only '{old}'
    try {{ & {{ {deny} }}; throw 'accepted a conflicting receipt' }}
    catch {{ if ($_.Exception.Message -notlike 'Another CA is recorded*') {{ throw }} }}
    Assert-Only '{old}'
    & {{ {replace} }}
    Assert-Only '{new}'
}} finally {{
    foreach ($item in @($key, '{receipt}')) {{
        if (Test-Path -LiteralPath $item) {{ Remove-Item -LiteralPath $item -Recurse -Force }}
        if (Test-Path -LiteralPath $item) {{ throw 'cleanup failed' }}
    }}
}}"#,
            first = script(&a, false),
            deny = script(&b, false),
            replace = script(&b, true),
            old = pin(&a),
            new = pin(&b)
        );
        run_powershell(&check).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn sharing_violation_keeps_old_records_until_retry() {
        use crate::platform::common::{hosts_match, sync_hosts_at};
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("hosts");
        let old = [("app.peer.internal".into(), "192.0.2.3".parse().unwrap())];
        let new = [("app.peer.internal".into(), "192.0.2.7".parse().unwrap())];
        sync_hosts_at(&path, "internal", &old).unwrap();
        let apply = || {
            sync_windows_dns(
                Some(53),
                || Ok(()),
                || {
                    sync_hosts_at(&path, "internal", &new)?;
                    Ok(())
                },
            )
        };
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        assert!(matches!(apply(),Err(SystemTrustError::Io(err)) if err.raw_os_error()==Some(32)));
        assert!(hosts_match(&path, "internal", &old).unwrap());
        drop(reader);
        assert_eq!(apply().unwrap(), crate::platform::DnsMethod::Nrpt);
        assert!(hosts_match(&path, "internal", &new).unwrap());
        assert!(!sync_hosts_at(&path, "internal", &new).unwrap());
    }

    #[test]
    fn a_successful_rule_cannot_mask_a_failed_hosts_write() {
        let result = sync_windows_dns(
            Some(53),
            || Ok(()),
            || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()),
        );
        assert!(matches!(result, Err(SystemTrustError::Io(_))));
        assert_eq!(
            sync_windows_dns(Some(53), || Ok(()), || Ok(())).unwrap(),
            crate::platform::DnsMethod::Nrpt
        );
        assert_eq!(
            sync_windows_dns(
                Some(53),
                || Err(SystemTrustError::Unsupported("NRPT".into())),
                || Ok(())
            )
            .unwrap(),
            crate::platform::DnsMethod::Hosts
        );
        assert_eq!(
            sync_windows_dns(Some(5053), || panic!("unexpected NRPT"), || Ok(())).unwrap(),
            crate::platform::DnsMethod::Hosts
        );
    }

    #[test]
    fn removal_requires_exact_der_receipt_for_scope_and_suffix() {
        let suffix = crate::platform::DnsSuffix::new("lab.internal").unwrap();
        let script = removal_script(TrustScope::Machine, &suffix);
        assert!(script.contains(r"HKLM:\SOFTWARE\Koi\WebRoots\lab.internal"));
        assert!(script.contains(r"Cert:\LocalMachine\Root"));
        assert!(script.contains("ComputeHash($_.RawData)") && script.contains("-eq $pin"));
        assert!(
            !script.contains("-like")
                && script.contains("Subject -ne $_.Issuer")
                && script.contains("EndsWith(\x27 Web Root CA\x27)")
        );
        assert!(!removal_script(TrustScope::User, &suffix).contains("LocalMachine"));
    }

    #[test]
    fn missing_receipts_do_not_touch_trust_and_corrupt_receipts_fail_closed() {
        let suffix = crate::platform::DnsSuffix::new("dev.internal").unwrap();
        for (scope, hive, store, other) in [
            (TrustScope::User, "HKCU", "CurrentUser", "LocalMachine"),
            (TrustScope::Machine, "HKLM", "LocalMachine", "CurrentUser"),
        ] {
            let script = removal_script(scope, &suffix);
            let path = format!(r"{hive}:\SOFTWARE\Koi\WebRoots\dev.internal");
            assert!(script.contains(&format!(
                "if (!(Test-Path -LiteralPath '{path}')) {{ exit 0 }}"
            )));
            assert!(script.contains(&format!(r"Cert:\{store}\Root")));
            assert!(!script.contains(other));
            let check = script.find("GetValueNames() -contains 'SHA256'").unwrap();
            let invalid = script
                .find("throw 'Invalid Koi certificate receipt'")
                .unwrap();
            let scan = script.find("Get-ChildItem").unwrap();
            assert!(check < invalid && invalid < scan);
            assert!(script.contains(r"\A[0-9a-f]{64}\z") && script.contains("-isnot [string]"));
            assert!(script.contains("ValueCount -eq 0") && script.contains("SubKeyCount -eq 0"));
            let dispose = script.find("$key.Dispose()").unwrap();
            let remove = script
                .find(&format!("Remove-Item -LiteralPath '{path}'"))
                .unwrap();
            assert!(dispose < remove);
        }
    }

    #[test]
    fn wer_exclusion_scripts_target_exact_executable_name() {
        let add = windows_wer_exclude_script();
        assert!(add.contains(r"Windows Error Reporting\ExcludedApplications"));
        assert!(add.contains("-Name 'koi.exe' -Value 1 -PropertyType DWord"));
        let rem = windows_wer_remove_script();
        assert!(rem.contains("Remove-ItemProperty") && rem.contains("-Name 'koi.exe'"));
    }
}

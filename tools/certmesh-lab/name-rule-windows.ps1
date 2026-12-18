# Owner's kit for the Windows name rule (plan row 0.7, Windows half), the
# web root across a restart, and distrust on removal (row 0.2).
#
# THIS CHANGES THE MACHINE for the length of the run, and undoes it at the
# end, also on failure:
#   - one scheduled task, running as Local System, that runs the driver;
#   - a private Koi daemon run by that task, with a throwaway folder, and
#     its DNS on port 53 (where 0.0.0.0:53 is taken, as Internet Connection
#     Sharing takes it, Koi binds each address, 127.0.0.1 included);
#   - a second private daemon, B, which joins and is removed;
#   - Koi's NRPT rule for .home.internal, the web root in LocalMachine\Root
#     and B's authority in LocalMachine\Disallowed, which Koi itself adds
#     and removes.
# The installed Koi service, its folder and its rules are not touched.
#
# Run from an elevated PowerShell at the repository root, after
# `cargo build --locked -p koi-net --bin koi`:
#
#   pwsh -File tools/certmesh-lab/name-rule-windows.ps1
#
# It refuses to start when a Koi name rule or a Koi web root for the suffix
# is already there, so the cleanup removes only what this run added.
param(
  [string] $Koi = "target\debug\koi.exe",
  [string] $Python = ""
)
$ErrorActionPreference = "Stop"
$principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this from an elevated PowerShell: the name rule and Local System need an administrator."
}
$koiPath = (Resolve-Path $Koi).Path
if (-not $Python) { $Python = (& python -c "import sys; print(sys.executable)").Trim() }
$driver = (Resolve-Path (Join-Path $PSScriptRoot "name-rule-windows.py")).Path
$comment = "Koi Certmesh name rule"
$subject = "CN=Koi web root home.internal"
function Get-KoiRules { @(Get-DnsClientNrptRule | Where-Object Comment -eq $comment) }
function Get-KoiRoots { @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -eq $subject) }
function Get-KoiDistrust {
  @(Get-ChildItem Cert:\LocalMachine\Disallowed | Where-Object Subject -like "CN=Koi * authority *home.internal*")
}
if ((Get-KoiRules).Count -or (Get-KoiRoots).Count -or (Get-KoiDistrust).Count) {
  throw "A Koi name rule, web root or distrusted mesh authority for home.internal is already here; this kit removes only what it adds."
}
$id = [Guid]::NewGuid().ToString("N").Substring(0, 8)
$work = Join-Path $env:SystemRoot "Temp\koi-name-rule-$id"
New-Item -ItemType Directory $work | Out-Null
$task = "Koi name rule trial $id"
"changes: scheduled task '$task' (Local System); daemon folder $work"
$who = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
try {
  $action = New-ScheduledTaskAction -Execute $Python -Argument "-I `"$driver`" `"$koiPath`" `"$work`""
  Register-ScheduledTask -TaskName $task -Action $action -Principal $who -Settings $settings | Out-Null
  Start-ScheduledTask -TaskName $task
  $deadline = (Get-Date).AddMinutes(16)
  do {
    Start-Sleep 2
    $state = (Get-ScheduledTask -TaskName $task).State
  } while ($state -eq "Running" -and (Get-Date) -lt $deadline)
  $log = Join-Path $work "driver.log"
  if (Test-Path $log) { Get-Content $log } else { "FAILED: the driver wrote nothing (task state $state)" }
  if (Test-Path (Join-Path $work "daemon.log")) {
    "--- daemon log, name rule and web root lines ---"
    Select-String -Path (Join-Path $work "daemon.log") -Pattern "name rule|web root|DNS" |
      Select-Object -Last 15 | ForEach-Object { $_.Line }
  }
} finally {
  Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
  Get-Process koi -ErrorAction SilentlyContinue | Where-Object Path -eq $koiPath |
    Stop-Process -Force -ErrorAction SilentlyContinue
  Get-KoiRules | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
  Get-KoiRoots | Remove-Item -ErrorAction SilentlyContinue
  Get-KoiDistrust | Remove-Item -ErrorAction SilentlyContinue
  Clear-DnsClientCache
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
  if (Test-Path $work) {
    # Koi's private folders admit Local System alone (taking ownership did
    # not get past them): Local System removes what is left.
    $sweep = "$task sweep"
    Register-ScheduledTask -TaskName $sweep -Principal $who -Settings $settings `
      -Action (New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c rmdir /s /q `"$work`"") | Out-Null
    Start-ScheduledTask -TaskName $sweep
    for ($i = 0; $i -lt 30 -and (Test-Path $work); $i++) { Start-Sleep 1 }
    Unregister-ScheduledTask -TaskName $sweep -Confirm:$false -ErrorAction SilentlyContinue
  }
  $left = "task: " + $(if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { "LEFT" } else { "gone" })
  "after cleanup: $left; Koi name rules: $((Get-KoiRules).Count); Koi web roots: $((Get-KoiRoots).Count); " +
    "Koi distrust: $((Get-KoiDistrust).Count); folder: " +
    $(if (Test-Path $work) { "LEFT" } else { "gone" })
}

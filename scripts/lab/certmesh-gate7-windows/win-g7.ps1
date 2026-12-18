# Elevated, once, for Gate 7 lines 2, 7, 9 and 11 with Windows in both roles.
# Runs only the steps written here, each when $Ctl\<step>.go appears (its
# content is ignored), writing $Ctl\<step>.done; output to $Out. Ends after
# "restore", or after 180 minutes, when it runs "restore" itself.
# Work that reads Koi's private keys runs as Local System from copies made
# at start into a folder only Local System and Administrators may open.
#   -Exe      the koi.exe to install
#   -Ctl      a folder holding join.txt; steps are asked for here
#   -Pause    services to stop and disable for the run, put back at restore
#   -Names    names to sign for line 7, the first this machine's own (control)
#   -Python, -OpenSsl  the tools, if not on PATH
param([string] $Exe, [string] $Ctl, [string] $Out, [string[]] $Pause = @(),
      [string] $Names, [string] $Python = (Get-Command python).Source,
      [string] $OpenSsl = (Get-Command openssl).Source)
$ErrorActionPreference = "Continue"
$bak = "C:\ProgramData\koi-gate7-backup"
$koi = "C:\Program Files\Koi\koi.exe"
$work = "C:\ProgramData\koi-gate7-work"
$logs = "C:\ProgramData\koi-gate7-logs"
$files = "C:\ProgramData\koi-web-files"
$py = $Python
$ossl = $OpenSsl
$src = Split-Path $Ctl
function Get-KoiState {
  "  services: " + ((Get-CimInstance Win32_Service | Where-Object Name -like "koi*" |
    ForEach-Object { "$($_.Name)=$($_.State)/$($_.StartMode)/$($_.StartName)" }) -join ", ")
  "  NRPT rules: " + ((Get-DnsClientNrptRule | Where-Object Comment -like '*Koi*' | ForEach-Object { "$($_.Namespace)->$($_.NameServers)" }) -join "; ") +
    "; web roots: " + ((Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like 'CN=Koi*' | ForEach-Object { $_.Thumbprint.Substring(0, 16) }) -join ",") +
    "; distrusted: " + ((Get-ChildItem Cert:\LocalMachine\Disallowed | Where-Object Subject -like 'CN=Koi*' | ForEach-Object { $_.Subject }) -join "; ") +
    "; firewall rules: $(@(Get-NetFirewallRule -DisplayName 'Koi*' -ErrorAction SilentlyContinue).Count)"
}
function Remove-AsSystem($path) {
  if (-not (Test-Path $path)) { return }
  $t = "Koi trial sweep"
  $a = New-ScheduledTaskAction -Execute cmd.exe -Argument "/c rmdir /s /q `"$path`""
  Register-ScheduledTask $t -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null
  Start-ScheduledTask $t; Start-Sleep 5; Unregister-ScheduledTask $t -Confirm:$false
  "  removed as Local System: $path -> gone=$(-not (Test-Path $path))"
}
function Start-SystemTask($name, $exe, [string] $argline) {
  $t = "Koi gate7 $name"
  $a = New-ScheduledTaskAction -Execute $exe -Argument $argline
  $s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 4) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask $t -Action $a -User SYSTEM -RunLevel Highest -Settings $s -Force | Out-Null
  Start-ScheduledTask $t
  $t
}
function Invoke-SystemScript($name, $script, [string] $argline) {
  $t = Start-SystemTask $name powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$script`" $argline"
  Start-Sleep 2
  $until = (Get-Date).AddSeconds(120)
  while ((Get-ScheduledTask -TaskName $t).State -eq "Running" -and (Get-Date) -lt $until) { Start-Sleep 1 }
  "  $name as Local System: result $((Get-ScheduledTaskInfo -TaskName $t).LastTaskResult)"
  Unregister-ScheduledTask $t -Confirm:$false
}
function Stop-SystemTasks {
  Get-ScheduledTask -TaskName "Koi gate7 *" -ErrorAction SilentlyContinue | ForEach-Object {
    Stop-ScheduledTask -TaskName $_.TaskName; Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false
    "  stopped task $($_.TaskName)"
  }
}
function Join-Mesh {
  "join:"
  Get-Content "$Ctl\join.txt" | & $koi --json certmesh join 2>&1 | ForEach-Object { "  $_" }
  "join exit: $LASTEXITCODE"
}
function Show-Cert($path) { if (Test-Path $path) { "  $(Split-Path $path -Leaf): " + ((& $ossl x509 -in $path -noout -serial -issuer) -join " ") } }
function Show-Listen($ports) {
  Get-NetTCPConnection -State Listen -LocalPort $ports -ErrorAction SilentlyContinue |
    ForEach-Object { "  listening $($_.LocalAddress):$($_.LocalPort)" } | Sort-Object -Unique
}
$steps = [ordered]@{
  swap = {
    "before:"; Get-KoiState
    New-Item -ItemType Directory -Force $bak | Out-Null
    $old = Get-CimInstance Win32_Service -Filter "Name='koi'"
    if ($old) {
      @{ display = $old.DisplayName; description = $old.Description; path = $old.PathName } |
        ConvertTo-Json | Set-Content "$bak\old-koi-service.json"
    }
    $paused = foreach ($n in $Pause) {
      $s = Get-CimInstance Win32_Service -Filter "Name='$n'"
      if ($s) { @{ name = $n; mode = $s.StartMode; running = ($s.State -eq "Running") } }
      Stop-Service $n -Force; Set-Service $n -StartupType Disabled
    }
    ConvertTo-Json @($paused) | Set-Content "$bak\paused.json"
    if (Test-Path "C:\Program Files\Koi") {
      robocopy "C:\Program Files\Koi" "$bak\Program Files Koi" /E /B /NFL /NDL /NJH /NJS /NP | Out-Null
    }
    if (Test-Path C:\ProgramData\koi) { Rename-Item C:\ProgramData\koi koi.before-gate7 }
    if ($old) { Stop-Service koi -Force -ErrorAction SilentlyContinue; sc.exe delete koi | Out-Null }
    "old services set aside"
    Start-Sleep 2
    & $Exe install --machine 2>&1 | Select-String "Service installed|Firewall rules|healthy|Error" | ForEach-Object { "  $_" }
    "install exit: $LASTEXITCODE"
    Join-Mesh
    Get-KoiState
  }
  serve = {
    & $koi proxy add app --listen 443 --backend 127.0.0.1:8090 2>&1 | ForEach-Object { "  $_" }
    "proxy add exit: $LASTEXITCODE"
    Show-Listen 443
  }
  files = {
    & $koi certmesh web files $files --reload "type nul > $files\reload.flag" 2>&1 | Select-Object -Last 3 | ForEach-Object { "  $_" }
    "web files exit: $LASTEXITCODE"
    $until = (Get-Date).AddSeconds(60)
    while (-not (Test-Path "$files\fullchain.pem") -and (Get-Date) -lt $until) { Start-Sleep 1 }
    "  files: " + ((Get-ChildItem $files -Force | ForEach-Object Name) -join ", ")
    "  key.pem access:"; icacls "$files\key.pem" 2>&1 | ForEach-Object { "    $_" }
    "  cert.pem access:"; icacls "$files\cert.pem" 2>&1 | Select-Object -First 4 | ForEach-Object { "    $_" }
    Show-Cert "$files\cert.pem"
    Start-SystemTask "files-8443" $py "-I `"$work\tlsserve.py`" `"$files\fullchain.pem`" `"$files\key.pem`" `"$files\reload.flag`" 8443 `"$logs\files-8443.log`" WINFILES" | Out-Null
    Start-Sleep 4
    Show-Listen 8443
  }
  sign7 = {
    $names = $Names
    Invoke-SystemScript "sign7" "$work\sys-sign7.ps1" "-Work `"$work`" -Files `"$files`" -KeyDer `"C:\ProgramData\koi\state\certmesh\web\key`" -Names `"$names`" -OpenSsl `"$ossl`""
    Get-Content "$work\sign.log" | ForEach-Object { "  $_" }
    $port = 9450
    foreach ($n in $names.Split(",")) {
      Start-SystemTask "s-$port" $py "-I `"$work\tlsserve.py`" `"$work\sign\$n.chain`" `"$work\sign\$n.key`" - $port `"$logs\s-$port.log`" SIGNED7W" | Out-Null
      "  port ${port}: $n"; $port++
    }
    Start-Sleep 4
    Show-Listen (9450..9453)
  }
  keepold = {
    Invoke-SystemScript "keepold" "$work\sys-keepold.ps1" "-Work `"$work`" -Files `"$files`""
    Show-Cert "$work\old\fullchain.pem"
  }
  oldserve = {
    Start-SystemTask "old-9444" $py "-I `"$work\tlsserve.py`" `"$work\old\fullchain.pem`" `"$work\old\key.pem`" - 9444 `"$logs\old-9444.log`" OLDWIN" | Out-Null
    Start-Sleep 4
    Show-Listen 9444
  }
  observe = {
    Get-KoiState
    $s = & $koi --json certmesh status 2>&1 | Out-String
    try { $j = $s | ConvertFrom-Json; "  status: number=$($j.number) epoch=$($j.epoch) listed=$($j.listed)"
          $j.attention | ForEach-Object { "  attention: $($_.kind): $($_.text)" } } catch { "  status (raw): $s" }
    $w = & $koi --json certmesh web status 2>&1 | Out-String
    try { $v = ($w | ConvertFrom-Json).web; "  web: chain=$($v.chain) waiting=$($v.waiting) deadline=$($v.deadline) host=$($v.host) note=$($v.note)" } catch { "  web (raw): $w" }
    Show-Cert "$files\cert.pem"
    if (Test-Path "$files\chain.pem") { "  authority: " + ((& $ossl x509 -in "$files\chain.pem" -noout -subject -fingerprint -sha256) -join " ") }
    Get-ChildItem C:\ProgramData\koi\logs -File -ErrorAction SilentlyContinue | Select-String -Pattern "(?i)(warn|error|reload hook|distrust|web root|name rule)" |
      Select-Object -Last 8 | ForEach-Object { "  log: " + ($_.Line -replace '\x1b\[[0-9;]*m', '' -replace '^\S+\s+', '') }
  }
  reset = {
    Stop-SystemTasks
    & $koi proxy remove app 2>&1 | ForEach-Object { "  $_" }
    & $koi certmesh web no-files 2>&1 | Select-Object -Last 1 | ForEach-Object { "  $_" }
    & $koi certmesh leave --yes 2>&1 | Select-Object -Last 3 | ForEach-Object { "  $_" }
    "leave exit: $LASTEXITCODE"
    Start-Sleep 8
    "after leave:"; Get-KoiState
    & $koi uninstall --yes 2>&1 | ForEach-Object { "  $_" }
    "uninstall exit: $LASTEXITCODE"
    Start-Sleep 6
    "after uninstall:"; Get-KoiState
    "  C:\Program Files\Koi exists: $(Test-Path 'C:\Program Files\Koi')"
    Remove-AsSystem C:\ProgramData\koi
  }
  restore = {
    Stop-SystemTasks
    # This run's koi, if still installed: not the one set aside.
    $kept = "$bak\Program Files Koi\koi.exe"
    if ((Test-Path $koi) -and (-not (Test-Path $kept) -or
        (Get-FileHash $koi).Hash -ne (Get-FileHash $kept).Hash)) {
      & $koi uninstall --yes 2>&1 | ForEach-Object { "  $_" }; "uninstall exit: $LASTEXITCODE"; Start-Sleep 6
    }
    Get-DnsClientNrptRule | Where-Object Comment -eq "Koi Certmesh name rule" | Remove-DnsClientNrptRule -Force
    Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\Disallowed | Where-Object Subject -like "CN=Koi*" | Remove-Item
    Clear-DnsClientCache
    Remove-AsSystem C:\ProgramData\koi
    foreach ($d in $files, $work, $logs) { Remove-AsSystem $d }
    if (Test-Path C:\ProgramData\koi.before-gate7) { Rename-Item C:\ProgramData\koi.before-gate7 koi }
    if (Test-Path "$bak\Program Files Koi") {
      robocopy "$bak\Program Files Koi" "C:\Program Files\Koi" /E /B /NFL /NDL /NJH /NJS /NP | Out-Null
    }
    if (Test-Path "$bak\old-koi-service.json") {
      $o = Get-Content "$bak\old-koi-service.json" | ConvertFrom-Json
      sc.exe create koi binPath= $o.path start= demand obj= LocalSystem DisplayName= $o.display | Out-Null
      if ($o.description) { sc.exe description koi $o.description | Out-Null }
    }
    foreach ($s in @(Get-Content "$bak\paused.json" | ConvertFrom-Json)) {
      if (-not $s) { continue }
      $mode = @{ Auto = "Automatic"; Manual = "Manual"; Disabled = "Disabled" }[$s.mode]
      Set-Service $s.name -StartupType $mode
      if ($s.running) { Start-Service $s.name }
    }
    "after restore:"; Get-KoiState
    $ver = if (Test-Path $koi) { (Get-Item $koi).VersionInfo.FileVersion } else { "none" }
    "  koi.exe: $ver; old state back: $(Test-Path C:\ProgramData\koi)"
    Remove-Item -Recurse -Force $bak
    "  backup folder removed: $(-not (Test-Path $bak))"
  }
}
"started $(Get-Date -Format s)" | Out-File $Out -Append
& {
  New-Item -ItemType Directory -Force $work, $logs | Out-Null
  icacls $work /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
  "work folder protected: $LASTEXITCODE"
  Copy-Item "$src\tlsserve.py", "$src\sys-sign7.ps1", "$src\sys-keepold.ps1" $work -Force
  "copied: " + ((Get-ChildItem $work | ForEach-Object Name) -join ", ")
} *>> $Out
$deadline = (Get-Date).AddMinutes(180)
while ($true) {
  $go = Get-ChildItem $Ctl -Filter *.go -ErrorAction SilentlyContinue | Select-Object -First 1
  $name = if ($go) { $go.BaseName } elseif ((Get-Date) -gt $deadline) { "restore" } else { $null }
  if (-not $name) { Start-Sleep 2; continue }
  if ($go) { Remove-Item $go.FullName }
  if (-not $steps.Contains($name)) { "unknown step $name" | Out-File $Out -Append; continue }
  & { "== $name $(Get-Date -Format s)"; & $steps[$name] } *>> $Out
  New-Item -ItemType File -Force "$Ctl\$name.done" | Out-Null
  if ($name -eq "restore") { break }
}

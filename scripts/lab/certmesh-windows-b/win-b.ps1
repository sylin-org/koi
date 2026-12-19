# Elevated, once, for row 0.10 on Windows with option B: Koi installed for
# the whole machine runs as NT SERVICE\koi, and the Local System service
# koi-system installs, replaces and removes the web root, sets the name
# rule and the distrust. Runs only the steps written here, each when
# $Ctl\<step>.go appears (its content is ignored), writing $Ctl\<step>.done;
# output to $Out. Ends after "restore", or after 180 minutes, when it runs
# "restore" itself.
#   -Exe    the koi.exe to install
#   -Ctl    a folder holding join.txt and foreign.json (a proof of another
#           mesh: web_root's lab fixtures); steps are asked for here
#   -Pause  services to stop and disable for the run, put back at restore
param([string] $Exe, [string] $Ctl, [string] $Out, [string[]] $Pause = @())
$ErrorActionPreference = "Continue"
$bak = "C:\ProgramData\koi-row010-backup"
$koi = "C:\Program Files\Koi\koi.exe"
$sys = "C:\ProgramData\koi-system"
$src = $PSScriptRoot
function Get-Roots { @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like 'CN=Koi*' | ForEach-Object { $_.Thumbprint.Substring(0, 16) }) -join "," }
function Get-KoiState {
  "  services: " + ((Get-CimInstance Win32_Service | Where-Object Name -like "koi*" |
    ForEach-Object { "$($_.Name)=$($_.State)/$($_.StartMode)/$($_.StartName)" }) -join ", ")
  "  NRPT rules: " + ((Get-DnsClientNrptRule | Where-Object Comment -like '*Koi*' | ForEach-Object { "$($_.Namespace)->$($_.NameServers)" }) -join "; ") +
    "; web roots: $(Get-Roots)" +
    "; distrusted: " + ((Get-ChildItem Cert:\LocalMachine\Disallowed | Where-Object Subject -like 'CN=Koi*' | ForEach-Object { $_.Subject }) -join "; ")
}
function Show-Step {
  $f = "$sys\last-step.json"
  if (Test-Path $f) {
    $j = Get-Content $f -Raw | ConvertFrom-Json
    "  koi-system's last answer: ok=$($j.ok) at $([DateTimeOffset]::FromUnixTimeMilliseconds($j.at_ms).ToLocalTime().ToString('HH:mm:ss')): $($j.said)"
  } else { "  koi-system's last answer: none" }
}
function Show-Status {
  $s = & $koi status 2>&1 | Select-String -Pattern "(?i)certmesh" | Select-Object -First 2
  $s | ForEach-Object { "  koi status: " + ($_.Line.Trim()) }
}
function Remove-AsSystem($path) {
  if (-not (Test-Path $path)) { return }
  $t = "Koi trial sweep"
  $a = New-ScheduledTaskAction -Execute cmd.exe -Argument "/c rmdir /s /q `"$path`""
  Register-ScheduledTask $t -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null
  Start-ScheduledTask $t; Start-Sleep 5; Unregister-ScheduledTask $t -Confirm:$false
  "  removed as Local System: $path -> gone=$(-not (Test-Path $path))"
}
function Wait-For($what, $seconds, [scriptblock] $done) {
  $t0 = Get-Date
  while (-not (& $done)) {
    if (((Get-Date) - $t0).TotalSeconds -gt $seconds) { "  $what`: NOT within $seconds s"; return }
    Start-Sleep -Milliseconds 500
  }
  "  $what`: after $([int]((Get-Date) - $t0).TotalSeconds) s"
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
    if (Test-Path C:\ProgramData\koi) { Rename-Item C:\ProgramData\koi koi.before-row010 }
    "  $sys before: $(Test-Path $sys)"
    if ($old) { Stop-Service koi -Force -ErrorAction SilentlyContinue; sc.exe delete koi | Out-Null }
    "old services set aside"
    Start-Sleep 2
    & $Exe install --machine 2>&1 | ForEach-Object { "  $_" }
    "install exit: $LASTEXITCODE"
    "  koi: " + ((sc.exe qc koi | Select-String "BINARY_PATH_NAME|SERVICE_START_NAME|START_TYPE") -join " |")
    "  koi-system: " + ((sc.exe qc koi-system | Select-String "BINARY_PATH_NAME|SERVICE_START_NAME|START_TYPE") -join " |")
    "  koi-system's access list: $(sc.exe sdshow koi-system | Where-Object { $_ })"
    "  $sys`:"; icacls $sys | Where-Object { $_ -match '\S' } | Select-Object -SkipLast 1 | ForEach-Object { "    $_" }
    "  C:\ProgramData\koi:"; icacls C:\ProgramData\koi | Where-Object { $_ -match '\S' } | Select-Object -SkipLast 1 | ForEach-Object { "    $_" }
    "  C:\Program Files\Koi:"; icacls "C:\Program Files\Koi" | Where-Object { $_ -match '\S' } | Select-Object -SkipLast 1 | ForEach-Object { "    $_" }
    "join:"
    Get-Content "$Ctl\join.txt" | & $koi --json certmesh join 2>&1 | ForEach-Object { "  $_" }
    "join exit: $LASTEXITCODE"
    "  pin recorded: $(Test-Path "$sys\certmesh.pin")"
    Get-KoiState
  }
  observe = {
    Get-KoiState; Show-Step; Show-Status
    $s = & $koi --json certmesh status 2>&1 | Out-String
    try { $j = $s | ConvertFrom-Json; "  certmesh: account=$($j.account) number=$($j.number) epoch=$($j.epoch) listed=$($j.listed)"
          $j.attention | ForEach-Object { "  attention: $($_.kind): $($_.text)" } } catch { "  certmesh (raw): $s" }
    Get-ChildItem C:\ProgramData\koi\logs -File -ErrorAction SilentlyContinue | Select-String -Pattern "(?i)(system step|koi-system|web root|name rule|distrust|warn|error)" |
      Select-Object -Last 8 | ForEach-Object { "  log: " + ($_.Line -replace '\x1b\[[0-9;]*m', '' -replace '^\S+\s+', '') }
  }
  # Waits, with no one acting here, for the web root to differ from the
  # one marked, then for the distrust (when asked by distrust.go's step).
  mark = { $r = Get-Roots; Set-Content "$bak\roots.txt" $r; "  marked web roots: $r"; Show-Step }
  newroot = {
    $was = (Get-Content "$bak\roots.txt" -Raw).Trim()
    Wait-For "the web root changed from $was" 240 { (Get-Roots) -ne $was -and (Get-Roots) -ne "" }
    Get-KoiState; Show-Step; Show-Status
  }
  distrust = {
    Wait-For "a Koi authority in Disallowed" 240 { @(Get-ChildItem Cert:\LocalMachine\Disallowed | Where-Object Subject -like 'CN=Koi*').Count -gt 0 }
    Get-KoiState; Show-Step
  }
  serve = {
    & $koi proxy add app --listen 443 --backend 127.0.0.1:8090 2>&1 | ForEach-Object { "  $_" }
    "proxy add exit: $LASTEXITCODE"
    Get-NetTCPConnection -State Listen -LocalPort 443 -ErrorAction SilentlyContinue |
      ForEach-Object { "  listening $($_.LocalAddress):443" } | Sort-Object -Unique
  }
  # Koi's own account, for one start of the koi service, runs probe.cmd:
  # it stages another mesh's proof, starts koi-system, and tries to change
  # koi-system, its program, the pin and the record.
  hostile = {
    $probe = "C:\ProgramData\koi\row010-probe"
    New-Item -ItemType Directory -Force $probe | Out-Null
    Copy-Item "$src\probe.cmd", "$Ctl\foreign.json" $probe -Force
    Remove-Item "$probe\out.txt", "$probe\done.txt" -ErrorAction SilentlyContinue
    $pin = Get-FileHash "$sys\certmesh.pin"; $record = Get-FileHash "$sys\certmesh-web-root.json"
    $exeHash = Get-FileHash $koi
    $qc = sc.exe qc koi-system | Out-String; $sd = (sc.exe sdshow koi-system | Where-Object { $_ }) -join ""
    $roots = Get-Roots
    "before:"; Get-KoiState; Show-Step
    $svc = Get-CimInstance Win32_Service -Filter "Name='koi'"
    $path = $svc.PathName
    Stop-Service koi -Force
    $r = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{
      PathName = "C:\Windows\System32\cmd.exe /c start `"`" /b cmd.exe /c $probe\probe.cmd" }
    "  koi service pointed at the probe: $($r.ReturnValue)"
    Start-Service koi -ErrorAction SilentlyContinue
    Wait-For "the probe" 120 { Test-Path "$probe\done.txt" }
    $svc = Get-CimInstance Win32_Service -Filter "Name='koi'"
    $r = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $path }
    "  koi service's program put back: $($r.ReturnValue) ($((Get-CimInstance Win32_Service -Filter "Name='koi'").PathName -eq $path))"
    "as NT SERVICE\koi:"; Get-Content "$probe\out.txt" | ForEach-Object { "  $_" }
    "after, as the administrator:"
    "  koi-system's configuration unchanged: $((sc.exe qc koi-system | Out-String) -eq $qc)"
    "  koi-system's access list unchanged: $(((sc.exe sdshow koi-system | Where-Object { $_ }) -join '') -eq $sd)"
    "  pin unchanged: $((Get-FileHash "$sys\certmesh.pin").Hash -eq $pin.Hash); record unchanged: $((Get-FileHash "$sys\certmesh-web-root.json").Hash -eq $record.Hash)"
    "  koi.exe unchanged: $((Get-FileHash $koi).Hash -eq $exeHash.Hash); probe.txt beside it: $(Test-Path 'C:\Program Files\Koi\probe.txt'); in $sys`: $(Test-Path "$sys\probe.txt")"
    "  pwned.txt (koi-system ran Koi's command): $(Test-Path "$probe\pwned.txt")"
    "  web roots unchanged: $((Get-Roots) -eq $roots) ($(Get-Roots))"
    Remove-Item 'C:\Program Files\Koi\probe.txt', "$sys\probe.txt" -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $probe
    "Koi started again; it stages its own proof and starts the step:"
    $at = (Get-Content "$sys\last-step.json" -Raw | ConvertFrom-Json).at_ms
    Start-Service koi
    Wait-For "a new answer from koi-system" 150 { (Get-Content "$sys\last-step.json" -Raw | ConvertFrom-Json).at_ms -ne $at }
    Get-KoiState; Show-Step; Show-Status
  }
  leave = {
    & $koi certmesh leave --yes 2>&1 | ForEach-Object { "  $_" }
    "leave exit: $LASTEXITCODE"
    Start-Sleep 3
    "after leave:"; Get-KoiState; Show-Step
    "  pin: $(Test-Path "$sys\certmesh.pin"); stage: $(Test-Path C:\ProgramData\koi\web-root.proof)"
  }
  reset = {
    & $koi proxy remove app 2>&1 | ForEach-Object { "  $_" }
    & $koi uninstall --yes 2>&1 | ForEach-Object { "  $_" }
    "uninstall exit: $LASTEXITCODE"
    Start-Sleep 6
    "after uninstall:"; Get-KoiState
    "  $sys`: " + $(if (Test-Path $sys) { (Get-ChildItem $sys -Force | ForEach-Object Name) -join ", " } else { "gone" })
    Remove-AsSystem C:\ProgramData\koi
  }
  restore = {
    $kept = "$bak\Program Files Koi\koi.exe"
    if ((Test-Path $koi) -and (-not (Test-Path $kept) -or
        (Get-FileHash $koi).Hash -ne (Get-FileHash $kept).Hash)) {
      & $koi uninstall --yes 2>&1 | ForEach-Object { "  $_" }; "uninstall exit: $LASTEXITCODE"; Start-Sleep 6
    }
    foreach ($n in "koi-system", "koi") {
      if (Get-Service $n -ErrorAction SilentlyContinue) { Stop-Service $n -Force -ErrorAction SilentlyContinue; sc.exe delete $n | Out-Null; "  deleted service $n" }
    }
    # A deleted service lingers, marked for deletion, until its last handle
    # closes; creating it again before then fails (1072).
    Wait-For "koi gone from the service manager" 60 { -not (Get-CimInstance Win32_Service -Filter "Name='koi'") }
    Get-DnsClientNrptRule | Where-Object Comment -eq "Koi Certmesh name rule" | Remove-DnsClientNrptRule -Force
    Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\Disallowed | Where-Object Subject -like "CN=Koi*" | Remove-Item
    Clear-DnsClientCache
    Remove-AsSystem C:\ProgramData\koi
    Remove-AsSystem $sys
    if (Test-Path C:\ProgramData\koi.before-row010) { Rename-Item C:\ProgramData\koi.before-row010 koi }
    if (Test-Path "$bak\Program Files Koi") {
      robocopy "$bak\Program Files Koi" "C:\Program Files\Koi" /E /B /NFL /NDL /NJH /NJS /NP | Out-Null
    }
    if (Test-Path "$bak\old-koi-service.json") {
      $o = Get-Content "$bak\old-koi-service.json" | ConvertFrom-Json
      $made = New-Service -Name koi -BinaryPathName $o.path -DisplayName $o.display -StartupType Manual -ErrorAction Continue
      "  old koi service created again: $([bool]$made)"
      if ($made -and $o.description) { sc.exe description koi $o.description | Out-Null }
    }
    foreach ($s in @(Get-Content "$bak\paused.json" | ConvertFrom-Json)) {
      if (-not $s) { continue }
      $mode = @{ Auto = "Automatic"; Manual = "Manual"; Disabled = "Disabled" }[$s.mode]
      Set-Service $s.name -StartupType $mode
      if ($s.running) { Start-Service $s.name }
    }
    "after restore:"; Get-KoiState
    $ver = if (Test-Path $koi) { (Get-Item $koi).VersionInfo.FileVersion } else { "none" }
    "  koi.exe: $ver; old state back: $(Test-Path C:\ProgramData\koi); $sys left: $(Test-Path $sys)"
    Remove-Item -Recurse -Force $bak
    "  backup folder removed: $(-not (Test-Path $bak))"
  }
}
"started $(Get-Date -Format s)" | Out-File $Out -Append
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

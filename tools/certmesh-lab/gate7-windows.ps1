# Owner's kit for the Windows halves of Certmesh Gate 7 (the web branch for
# members). Written, not run: it changes the machine it runs on.
#
# Run it on a Windows matrix machine that is NOT a daily desktop, as an
# administrator, after Phase 0 rows 0.1, 0.2, 0.7 and 0.8 have their Windows
# halves (tools/certmesh-lab/web-limits-windows.ps1 and
# tools/certmesh-trials/suffix-windows.ps1). It installs Koi as the machine
# service, joins (or founds) a mesh, and checks the lines a Windows member
# can show by itself. Each check prints PASS, FAIL or OPEN with what it saw.
#
#   pwsh -File tools/certmesh-lab/gate7-windows.ps1 -Role member -Join "<join string>"
#   pwsh -File tools/certmesh-lab/gate7-windows.ps1 -Role founder
#
# Then, with a Linux member B serving https://b.<suffix>/app (see
# scripts/lab/certmesh-web.sh for its setup), the script opens it from this
# machine, and the other way round when this machine serves.
#
# What Windows does in this build:
#   - the service installs the web root the roster carries through the
#     trust domain (machine store), and removes it at uninstall;
#   - Koi's listener serves the member's certificate (`koi proxy add`);
#   - mesh names are in Koi's DNS, and the service sets one NRPT rule for
#     the suffix naming 127.0.0.1 (tools/certmesh-lab/name-rule-windows.ps1
#     checks it alone); this kit checks it is there;
#   - on removal the service puts the member's authority in
#     LocalMachine\Disallowed, which Chrome and Edge honor (row 0.2's
#     Windows half; Schannel did not refuse there).
param(
  [ValidateSet("founder", "member")] [string] $Role = "member",
  [string] $Join = "",
  [string] $Suffix = "home.internal",
  [string] $Koi = "target\release\koi.exe"
)
$ErrorActionPreference = "Stop"
function Say($line, $verdict, $saw) { "{0,-6} {1}: {2}" -f $verdict, $line, $saw }
$browsers = @{
  chrome = "${env:ProgramFiles}\Google\Chrome\Application\chrome.exe"
  edge   = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
}
function Open-Url($exe, $url) {
  $profile = Join-Path ([IO.Path]::GetTempPath()) ("koi-gate7-" + [Guid]::NewGuid())
  $dom = & $exe --headless=new --disable-gpu --no-first-run "--user-data-dir=$profile" --dump-dom $url 2>$null
  Remove-Item -Recurse -Force $profile -ErrorAction SilentlyContinue
  return ($dom -match "KOI-APP-OK")
}
try {
  & $Koi install --machine | Out-Host
  if ($Role -eq "founder") {
    "Found the mesh: type the words back when asked, keep the sheet."
    & $Koi certmesh found --name win --suffix $Suffix
  } else {
    & $Koi certmesh join $Join | Out-Host
    "Ask the operator to admit this machine, then press Enter."; [void][Console]::ReadLine()
  }
  $web = (& $Koi --json certmesh web status | ConvertFrom-Json).web
  Say "join" $(if ($web.chain) { "PASS" } else { "FAIL" }) "chain $($web.chain), deadline $($web.deadline), host $($web.host)"
  $root = Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like "*Koi*web root*"
  Say "root at join" $(if ($root) { "PASS" } else { "FAIL" }) "$($root.Thumbprint)"

  # Row 0.7 Windows: the service's name rule.
  $rule = Get-DnsClientNrptRule | Where-Object Comment -eq "Koi Certmesh name rule"
  Say "name rule" $(if ($rule.Namespace -contains ".$Suffix") { "PASS" } else { "FAIL" }) `
    "$($rule.Namespace) -> $($rule.NameServers)"

  # Line 1, this machine as A: open B's application.
  $b = "b.$Suffix"
  $got = (Resolve-DnsName $b -Type A -ErrorAction SilentlyContinue | Where-Object Type -eq A).IPAddress
  Say "line 1 (resolve)" $(if ($got) { "PASS" } else { "FAIL" }) "$b -> $got"
  foreach ($n in $browsers.Keys) {
    if (-not (Test-Path $browsers[$n])) { continue }
    $v = (Get-Item $browsers[$n]).VersionInfo.ProductVersion
    $ok = Open-Url $browsers[$n] "https://$b/app"
    Say "line 1 ($n $v on Windows)" $(if ($ok) { "PASS" } else { "FAIL" }) "https://$b/app"
  }
  $curl = & curl.exe -s --max-time 10 "https://$b/app"
  Say "line 1 (curl.exe, Schannel)" $(if ($curl -match "KOI-APP-OK") { "PASS" } else { "FAIL" }) "https://$b/app"

  # Line 1 and 2, this machine as B: an application behind Koi's listener.
  "Start an application on 127.0.0.1:8080 that answers KOI-APP-OK, then press Enter."
  [void][Console]::ReadLine()
  & $Koi proxy add app --listen 443 --backend 127.0.0.1:8080 | Out-Host
  "Open https://$($web.host)/app from the Linux member (curl, Chromium, Firefox) and note each result."
  & $Koi certmesh web files "$env:ProgramData\koi-web-files" | Out-Host
  Say "line 2 (files)" $(if (Test-Path "$env:ProgramData\koi-web-files\fullchain.pem") { "PASS" } else { "FAIL" }) `
    "point IIS or another server at $env:ProgramData\koi-web-files and repeat after the next certificate"

  # Line 8 (removal): run after the operator removes a member C.
  "After the operator removes a member C, press Enter."; [void][Console]::ReadLine()
  $refused = Get-ChildItem Cert:\LocalMachine\Disallowed | Where-Object Subject -like "CN=Koi web authority c.$Suffix*"
  Say "line 8 (C's authority distrusted)" $(if ($refused) { "PASS" } else { "FAIL" }) "$($refused.Subject)"
  # Line 11: run after the operator replaces the web root.
  "After the operator runs replace-web-root, press Enter."; [void][Console]::ReadLine()
  $after = Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like "*Koi*web root*"
  Say "line 11" $(if ($after -and $after.Thumbprint -ne $root.Thumbprint -and -not ($after | Where-Object Thumbprint -eq $root.Thumbprint)) { "PASS" } else { "FAIL" }) `
    "before $($root.Thumbprint), now $($after.Thumbprint -join ',')"
} finally {
  # Line 12: leaving, not uninstalling, takes the root and the name rule away
  # (uninstalling keeps the membership for a reinstall).
  & $Koi certmesh leave --yes | Out-Host
  Start-Sleep 5
  $left = Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like "*Koi*web root*"
  $rules = Get-DnsClientNrptRule | Where-Object Comment -eq "Koi Certmesh name rule"
  Say "line 12 (leaving)" $(if (-not $left -and -not $rules) { "PASS" } else { "FAIL" }) `
    "web roots left: $(@($left).Count), name rules left: $(@($rules).Count)"
  & $Koi uninstall | Out-Host
  "on $([Environment]::OSVersion.VersionString), $(Get-Date -Format o)"
}

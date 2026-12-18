# Owner's trial kit for the Windows half of Phase 0 row 0.7: can one suffix
# resolve through Koi without replacing the resolver?
#
# THIS ADDS ONE NAME RESOLUTION POLICY (NRPT) RULE for ".home.internal"
# pointing at 127.0.0.1 for the length of the trial, and removes it at the
# end, also on failure. Run from an elevated PowerShell on the matrix
# machine, from the repository root, after `cargo build --locked`:
#
#   pwsh -File tools/certmesh-trials/suffix-windows.ps1
#
# Koi itself runs as a private process with a throwaway state folder. NRPT
# name servers use port 53, so Koi's loopback zone listens on 127.0.0.1:53
# (no elevation is needed to bind it; the trial fails early if something
# already holds it). The browser runs headless with a fresh profile.
$ErrorActionPreference = "Stop"
$suffix = "home.internal"
$state = Join-Path ([IO.Path]::GetTempPath()) ("koi-suffix-" + [Guid]::NewGuid())
New-Item -ItemType Directory $state | Out-Null
function New-Token { -join ((1..32) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) }) }
$read = New-Token; $admin = New-Token; $publish = New-Token
$before = (Resolve-DnsName deb.debian.org -Type A -ErrorAction SilentlyContinue | Where-Object Type -eq A | Select-Object -First 1).IPAddress
"baseline: deb.debian.org -> $before; b.$suffix -> $((Resolve-DnsName "b.$suffix" -ErrorAction SilentlyContinue).IPAddress ?? 'none')"
$env:KOI_PORT = "0"; $env:KOI_READ_TOKEN = $read; $env:KOI_ADMIN_TOKEN = $admin; $env:KOI_PUBLISH_TOKEN = $publish
$env:KOI_MDNS_INTERFACE = "off"; $env:KOI_DNS_PORT = "53"; $env:KOI_DNS_ZONE = $suffix; $env:KOI_STATE_DIR = $state
$out = Join-Path $state "koi.out"
$koi = Start-Process "target\debug\koi.exe" -ArgumentList "serve" -RedirectStandardOutput $out -PassThru -WindowStyle Hidden
foreach ($v in "KOI_PORT","KOI_READ_TOKEN","KOI_ADMIN_TOKEN","KOI_PUBLISH_TOKEN","KOI_MDNS_INTERFACE","KOI_DNS_PORT","KOI_DNS_ZONE","KOI_STATE_DIR") { Remove-Item "env:$v" }
$rule = $null
$site = $null
try {
  for ($i = 0; $i -lt 50 -and -not (Get-Content $out -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 200 }
  $url = (Get-Content $out -TotalCount 1 | ConvertFrom-Json).url
  Invoke-RestMethod -Method Post "$url/v1/dns" -Headers @{ Authorization = "Bearer $admin" } -ContentType "application/json" `
    -Body '{"action":"add","ip":"127.0.0.1","ttl":60,"name":"b"}' | Out-Null
  "koi: private process, zone $suffix on 127.0.0.1:53"
  # The one privileged step.
  $rule = Add-DnsClientNrptRule -Namespace ".$suffix" -NameServers "127.0.0.1" -Comment "Koi trial 0.7" -PassThru
  Clear-DnsClientCache
  $got = (Resolve-DnsName "b.$suffix" -Type A -ErrorAction SilentlyContinue | Where-Object Type -eq A).IPAddress
  "after: b.$suffix -> $($got ?? 'none') (Resolve-DnsName, through the DNS Client)"
  $site = Start-Process python -ArgumentList "-m","http.server","8080","--bind","127.0.0.1" -WorkingDirectory $state -PassThru -WindowStyle Hidden
  Start-Sleep 1
  foreach ($b in @("${env:ProgramFiles}\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe")) {
    if (-not (Test-Path $b)) { continue }
    $dom = & $b --headless=new --disable-gpu --no-first-run "--user-data-dir=$state\profile-$([Guid]::NewGuid())" --dump-dom "http://b.${suffix}:8080/" 2>$null
    "$(Split-Path $b -Leaf) $((Get-Item $b).VersionInfo.ProductVersion): http://b.${suffix}:8080/ -> $(if ($dom -match 'Directory listing') { 'loaded' } else { 'failed' })"
  }
  $after = (Resolve-DnsName deb.debian.org -Type A -ErrorAction SilentlyContinue | Where-Object Type -eq A | Select-Object -First 1).IPAddress
  "other names: deb.debian.org -> $after ($(if ($after) { 'resolves' } else { 'FAILS' }))"
} finally {
  if ($rule) { Remove-DnsClientNrptRule -Name $rule.Name -Force; Clear-DnsClientCache; "removed the NRPT rule" }
  if ($site -and -not $site.HasExited) { Stop-Process $site.Id }
  if ($koi -and -not $koi.HasExited) { Stop-Process $koi.Id }
  "after leaving: b.$suffix -> $((Resolve-DnsName "b.$suffix" -ErrorAction SilentlyContinue).IPAddress ?? 'none')"
  "on $([Environment]::OSVersion.VersionString), $(Get-Date -Format o)"
  Remove-Item -Recurse -Force $state -ErrorAction SilentlyContinue
}

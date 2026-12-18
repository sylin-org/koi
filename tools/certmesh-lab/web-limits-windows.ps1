# Owner's trial kit for the Windows halves of Phase 0 rows 0.1, 0.2 and 0.8.
#
# THIS CHANGES THE MACHINE'S TRUST STORE for the length of the trial: it
# adds a throwaway test root to Trusted Root Certification Authorities and
# one test authority to Untrusted Certificates for row 0.2, the stores
# Koi's service uses, and removes all of them at the end, also on failure.
# Run it as yourself, not elevated, at the repository root: the browsers
# and curl run as a person does, and only the store half
# (web-limits-windows-stores.ps1) asks for elevation, once.
#
#   docker build -t koi-roster-lab:1 tools/certmesh-lab
#   pwsh -File tools/certmesh-lab/web-limits-windows.ps1
#
# -Scope CurrentUser uses the current user's stores instead (no elevation;
# Windows asks to confirm the root).
#
# Needs Docker (to generate the test PKI with OpenSSL 3.5), Python 3 on
# PATH, and Chrome and/or Edge; curl.exe (Schannel) is a client too. No
# hosts file or resolver change: the browsers map names with
# --host-resolver-rules and curl with --resolve. Servers bind 127.0.0.1.
param([ValidateSet("LocalMachine", "CurrentUser")] [string] $Scope = "LocalMachine")
$ErrorActionPreference = "Stop"
$work = Join-Path ([IO.Path]::GetTempPath()) ("koi-web-limits-" + [Guid]::NewGuid())
New-Item -ItemType Directory $work | Out-Null
$lab = (Resolve-Path (Join-Path $PSScriptRoot ".")).Path
docker run --rm -e KOI_EXPORT=/out -v "${lab}:/lab:ro" -v "${work}:/out" koi-roster-lab:1 sh /lab/web-limits.sh | Out-Host
(Get-Content "$work\serve.py") -replace '"0.0.0.0"', '"127.0.0.1"' | Set-Content "$work\serve.py"
$log = "$work\requests.log"; New-Item $log -ItemType File | Out-Null
$specs = "8441,right.chain.pem,right.key 8442,outside.chain.pem,outside.key 8443,other.chain.pem,other.key 8444,loopback.chain.pem,loopback.key 8445,pq.chain.pem,pq.key 8446,right.chain.pem,right.key 8447,right.chain.pem,right.key 8448,right.chain.pem,right.key".Split(" ")
$server = Start-Process python -ArgumentList (@("serve.py", "requests.log") + $specs) -WorkingDirectory $work -PassThru -WindowStyle Hidden
$browsers = @{
  chrome = "${env:ProgramFiles}\Google\Chrome\Application\chrome.exe"
  edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
}
$ctl = Join-Path $work "ctl"
New-Item -ItemType Directory $ctl | Out-Null
$stores = Join-Path $PSScriptRoot "web-limits-windows-stores.ps1"
$helperArgs = @("-NoProfile", "-File", "`"$stores`"", "-Control", "`"$ctl`"", "-Scope", $Scope)
if ($Scope -eq "LocalMachine") {
  Start-Process pwsh -Verb RunAs -WindowStyle Hidden -ArgumentList $helperArgs | Out-Null
} else {
  Start-Process pwsh -WindowStyle Hidden -ArgumentList $helperArgs | Out-Null
}
# Ask the store half for a step and wait for its answer (the first waits for
# the elevation prompt).
function Step($name, $seconds) {
  New-Item -ItemType File (Join-Path $ctl "$name.ask") -Force | Out-Null
  $deadline = (Get-Date).AddSeconds($seconds)
  while (-not (Test-Path (Join-Path $ctl "$name.done"))) {
    if (Test-Path (Join-Path $ctl "error.done")) { throw "store half: $(Get-Content (Join-Path $ctl 'error.done'))" }
    if ((Get-Date) -gt $deadline) { throw "store half did not answer $name" }
    Start-Sleep -Milliseconds 300
  }
  Get-Content (Join-Path $ctl "$name.done")
}
# What Windows' chain engine (CryptoAPI) says of B's chain, as the system
# sees it: the status flags, empty when the chain is good.
function Test-Chain($machine) {
  $leaf = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$work\right.pem"
  $chain = New-Object Security.Cryptography.X509Certificates.X509Chain $machine
  $chain.ChainPolicy.RevocationMode = "NoCheck"
  foreach ($f in "machine_b.pem", "suffix.pem") {
    [void]$chain.ChainPolicy.ExtraStore.Add((New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$work\$f"))
  }
  $ok = $chain.Build($leaf)
  "built=$ok status=" + (($chain.ChainStatus | ForEach-Object { $_.Status }) -join "+")
}
function Test-Client($name, $url, $port) {
  $before = (Get-Content $log | Where-Object { $_ -eq "GET $port" }).Count
  $profile = Join-Path $work "profile-$name-$([Guid]::NewGuid())"
  $p = Start-Process $browsers[$name] -ArgumentList @("--headless=new", "--disable-gpu", "--no-first-run", "--user-data-dir=$profile",
    "`"--host-resolver-rules=MAP *.home.internal 127.0.0.1, MAP evil.example.com 127.0.0.1`"", "--dump-dom", $url) -PassThru -WindowStyle Hidden
  if (-not $p.WaitForExit(40000)) { $p.Kill() }
  Start-Sleep 1
  $lines = Get-Content $log
  $after = ($lines | Where-Object { $_ -eq "GET $port" }).Count
  $alert = ($lines | Where-Object { $_ -like "ALERT $port *" } | Select-Object -Last 1)
  if ($after -gt $before) { "accepted" } else { "refused $alert" }
}
# curl.exe uses Schannel and the system's stores. The test PKI publishes no
# revocation list, so missing revocation data is not a refusal here.
function Test-Curl($url, $port, $revoke = "--ssl-revoke-best-effort") {
  $before = (Get-Content $log | Where-Object { $_ -eq "GET $port" }).Count
  $hostName = ([Uri]$url).Host
  $out = & curl.exe -s -S -o NUL --max-time 20 $revoke --resolve "${hostName}:${port}:127.0.0.1" $url 2>&1
  $code = $LASTEXITCODE
  Start-Sleep 1
  $after = (Get-Content $log | Where-Object { $_ -eq "GET $port" }).Count
  if ($after -gt $before) { "accepted" } else { "refused (curl $code) $out" }
}
try {
  $pq = Step "phase1" 300
  $rows = @()
  foreach ($b in $browsers.Keys) {
    if (-not (Test-Path $browsers[$b])) { $rows += "$b,not installed"; continue }
    $v = (Get-Item $browsers[$b]).VersionInfo.ProductVersion
    $rows += "$b $v,right name (0.1),$(Test-Client $b https://b.home.internal:8441/ 8441)"
    $rows += "$b $v,outside the suffix (0.1),$(Test-Client $b https://evil.example.com:8442/ 8442)"
    $rows += "$b $v,another machine (0.1),$(Test-Client $b https://c.home.internal:8443/ 8443)"
    $rows += "$b $v,IP address (0.1),$(Test-Client $b https://127.0.0.1:8444/ 8444)"
    $rows += "$b $v,ML-DSA-65 chain (0.8),$(Test-Client $b https://pq.home.internal:8445/ 8445)"
    $rows += "$b $v,control before distrust (0.2),$(Test-Client $b https://b.home.internal:8446/ 8446)"
  }
  $cv = "curl.exe $((& curl.exe --version | Select-Object -First 1).Split(' ')[1]) (Schannel)"
  $rows += "$cv,right name (0.1),$(Test-Curl https://b.home.internal:8441/ 8441)"
  $rows += "$cv,outside the suffix (0.1),$(Test-Curl https://evil.example.com:8442/ 8442)"
  $rows += "$cv,another machine (0.1),$(Test-Curl https://c.home.internal:8443/ 8443)"
  $rows += "$cv,IP address (0.1),$(Test-Curl https://127.0.0.1:8444/ 8444)"
  $rows += "$cv,ML-DSA-65 chain (0.8),$(Test-Curl https://pq.home.internal:8445/ 8445)"
  $rows += "$cv,control before distrust (0.2),$(Test-Curl https://b.home.internal:8446/ 8446)"
  $rows += "CryptoAPI chain (machine),control before distrust (0.2),$(Test-Chain $true)"
  $rows += "CryptoAPI chain (this user),control before distrust (0.2),$(Test-Chain $false)"
  [void](Step "phase2" 60)
  # After distrust every client asks a port none has asked before: Schannel
  # keeps TLS sessions across processes, and a resumed session is not
  # checked again (the first run's curl was accepted that way).
  $rows += "CryptoAPI chain (machine),distrusted authority (0.2),$(Test-Chain $true)"
  $rows += "CryptoAPI chain (this user),distrusted authority (0.2),$(Test-Chain $false)"
  foreach ($b in $browsers.Keys) {
    if (Test-Path $browsers[$b]) { $rows += "$b,distrusted authority (0.2),$(Test-Client $b https://b.home.internal:8447/ 8447)" }
  }
  $rows += "$cv,distrusted authority (0.2),$(Test-Curl https://b.home.internal:8447/ 8447)"
  $rows += "$cv --ssl-no-revoke,distrusted authority (0.2),$(Test-Curl https://b.home.internal:8448/ 8448 --ssl-no-revoke)"
  "stores: $pq"
  $rows
  "stores: $Scope; on $([Environment]::OSVersion.VersionString), $(Get-Date -Format o)"
} finally {
  try { Step "finish" 60 } catch { "the store half did not confirm removal: $($_.Exception.Message)" }
  if ($server -and -not $server.HasExited) { Stop-Process $server.Id }
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

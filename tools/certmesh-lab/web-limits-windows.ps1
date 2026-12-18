# Owner's trial kit for the Windows halves of Phase 0 rows 0.1, 0.2 and 0.8.
#
# THIS CHANGES THE CURRENT USER'S TRUST STORE for the length of the trial:
# it adds a throwaway test root (Windows asks for confirmation), adds one
# test authority to the user's Untrusted Certificates store for row 0.2,
# and removes all of them at the end, also on failure. Run it on the
# matrix machine, as the owner, from the repository root:
#
#   docker build -t koi-roster-lab:1 tools/certmesh-lab
#   pwsh -File tools/certmesh-lab/web-limits-windows.ps1
#
# Needs Docker (to generate the test PKI with OpenSSL 3.5), Python 3 on
# PATH, and Chrome and/or Edge. No hosts file or resolver change: the
# browsers map names with --host-resolver-rules. Servers bind 127.0.0.1.
$ErrorActionPreference = "Stop"
$work = Join-Path ([IO.Path]::GetTempPath()) ("koi-web-limits-" + [Guid]::NewGuid())
New-Item -ItemType Directory $work | Out-Null
$lab = (Resolve-Path (Join-Path $PSScriptRoot ".")).Path
docker run --rm -e KOI_EXPORT=/out -v "${lab}:/lab:ro" -v "${work}:/out" koi-roster-lab:1 sh /lab/web-limits.sh | Out-Host
(Get-Content "$work\serve.py") -replace '"0.0.0.0"', '"127.0.0.1"' | Set-Content "$work\serve.py"
$log = "$work\requests.log"; New-Item $log -ItemType File | Out-Null
$specs = "8441,right.chain.pem,right.key 8442,outside.chain.pem,outside.key 8443,other.chain.pem,other.key 8444,loopback.chain.pem,loopback.key 8445,pq.chain.pem,pq.key 8446,right.chain.pem,right.key".Split(" ")
$server = Start-Process python -ArgumentList (@("serve.py", "requests.log") + $specs) -WorkingDirectory $work -PassThru -WindowStyle Hidden
$browsers = @{
  chrome = "${env:ProgramFiles}\Google\Chrome\Application\chrome.exe"
  edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
}
$added = @()
function Add-Cert($file, $store) {
  $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $file
  $s = New-Object Security.Cryptography.X509Certificates.X509Store $store, "CurrentUser"
  $s.Open("ReadWrite"); $s.Add($cert); $s.Close()
  $script:added += ,@($store, $cert.Thumbprint)
}
function Test-Client($name, $url, $port) {
  $before = (Get-Content $log | Where-Object { $_ -eq "GET $port" }).Count
  $profile = Join-Path $work "profile-$name-$([Guid]::NewGuid())"
  $p = Start-Process $browsers[$name] -ArgumentList @("--headless=new", "--disable-gpu", "--no-first-run", "--user-data-dir=$profile",
    "--host-resolver-rules=MAP *.home.internal 127.0.0.1, MAP evil.example.com 127.0.0.1", "--dump-dom", $url) -PassThru -WindowStyle Hidden
  if (-not $p.WaitForExit(40000)) { $p.Kill() }
  Start-Sleep 1
  $lines = Get-Content $log
  $after = ($lines | Where-Object { $_ -eq "GET $port" }).Count
  $alert = ($lines | Where-Object { $_ -like "ALERT $port *" } | Select-Object -Last 1)
  if ($after -gt $before) { "accepted" } else { "refused $alert" }
}
try {
  Add-Cert "$work\root.pem" "Root"
  try { Add-Cert "$work\pqroot.pem" "Root"; $pq = "imported" } catch { $pq = "Windows refused to import the ML-DSA root: $($_.Exception.Message)" }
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
  Add-Cert "$work\machine_b.pem" "Disallowed"
  foreach ($b in $browsers.Keys) {
    if (Test-Path $browsers[$b]) { $rows += "$b,distrusted authority (0.2),$(Test-Client $b https://b.home.internal:8446/ 8446)" }
  }
  "ML-DSA root: $pq"
  $rows
  "on $([Environment]::OSVersion.VersionString), $(Get-Date -Format o)"
} finally {
  foreach ($a in $added) {
    $s = New-Object Security.Cryptography.X509Certificates.X509Store $a[0], "CurrentUser"
    $s.Open("ReadWrite")
    $s.Certificates | Where-Object { $_.Thumbprint -eq $a[1] } | ForEach-Object { $s.Remove($_) }
    $s.Close()
  }
  "removed $($added.Count) test certificate(s) from the current user's stores"
  if ($server -and -not $server.HasExited) { Stop-Process $server.Id }
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

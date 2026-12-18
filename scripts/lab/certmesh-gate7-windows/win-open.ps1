# As the person on Windows: open URL with Chrome, Edge and curl.exe, each a
# fresh run; with -Ip, the host is mapped to it (a name Koi's resolver does
# not give that address). Acceptance is read from the server's log of
# User-Agents (HitsCmd prints the count); a refusal's reason from the net log.
param([string] $Url, [string] $Ip = "", [string] $HitsCmd, [string] $Work)
$u = [Uri]$Url
function Get-Hits { [int]((Invoke-Expression $HitsCmd) | Select-Object -Last 1) }
function Get-NetErrors($log) {
  $j = Get-Content $log -Raw
  $names = @{}
  if ($j -match '"netError":\{([^}]*)\}') {
    foreach ($m in [regex]::Matches($Matches[1], '"(ERR_[A-Z_]+)":(-?\d+)')) { $names[$m.Groups[2].Value] = $m.Groups[1].Value }
  }
  $codes = [regex]::Matches($j, '"net_error":(-\d+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
  (($codes | ForEach-Object { if ($names[$_]) { $names[$_] } else { $_ } }) | Where-Object { $_ -like 'ERR_CERT*' -or $_ -like 'ERR_SSL*' -or $_ -like 'ERR_NAME*' -or $_ -like 'ERR_CONNECTION*' }) -join ","
}
$browsers = [ordered]@{
  "Chrome $((Get-Item "${env:ProgramFiles}\Google\Chrome\Application\chrome.exe").VersionInfo.ProductVersion)" = "${env:ProgramFiles}\Google\Chrome\Application\chrome.exe"
  "Edge $((Get-Item "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe").VersionInfo.ProductVersion)" = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
}
$out = @()
foreach ($b in $browsers.Keys) {
  $before = Get-Hits
  $tag = "g7-" + [Guid]::NewGuid().ToString().Substring(0, 8)
  $prof = Join-Path $Work "profile-$tag"
  $netlog = Join-Path $Work "netlog-$tag.json"
  $cargs = @("--headless=new", "--disable-gpu", "--no-first-run", "--user-data-dir=`"$prof`"", "--log-net-log=`"$netlog`"")
  if ($Ip) { $cargs += "`"--host-resolver-rules=MAP $($u.Host) $Ip`"" }
  $p = Start-Process $browsers[$b] -ArgumentList ($cargs + @("--dump-dom", $Url)) -PassThru -WindowStyle Hidden
  [void]$p.WaitForExit(45000)
  $t = (Get-Date).AddSeconds(30)
  while ((Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='msedge.exe'" | Where-Object { $_.CommandLine -like "*$tag*" }) -and (Get-Date) -lt $t) { Start-Sleep 1 }
  Start-Sleep 1
  $after = Get-Hits
  $errors = if (Test-Path $netlog) { Get-NetErrors $netlog } else { "no net log" }
  $out += "  $b : $(if ($after -gt $before) { 'ACCEPTED' } else { 'refused' })$(if ($errors) { " ($errors)" })"
  Remove-Item -Recurse -Force $prof, $netlog -ErrorAction SilentlyContinue
}
$cv = (& "$env:SystemRoot\System32\curl.exe" --version | Select-Object -First 1).Split(" ")[0..1] -join " "
foreach ($mode in @("default", "--ssl-revoke-best-effort")) {
  $before = Get-Hits
  $a = @("-sS", "--max-time", "20")
  if ($mode -ne "default") { $a += $mode }
  if ($Ip) { $a += @("--resolve", "$($u.Host):$($u.Port):$Ip") }
  $r = & "$env:SystemRoot\System32\curl.exe" @a $Url 2>&1
  $code = $LASTEXITCODE; Start-Sleep 1
  $why = ($r | Out-String).Trim(); if ($why.Length -gt 110) { $why = $why.Substring(0, 110) }
  $out += "  $cv ($mode) : $(if ((Get-Hits) -gt $before) { 'ACCEPTED' } else { 'refused' }) exit $code $why"
}
"$Url$(if ($Ip) { " (mapped to $Ip)" }):"; $out

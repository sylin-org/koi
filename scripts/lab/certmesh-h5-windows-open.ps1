# Review H5's gate line on Windows, the part that runs as the person: one
# stand-in server per case on loopback (certmesh-gate7-windows\tlsserve.py),
# then Chrome, Edge and curl.exe per case through
# certmesh-gate7-windows\win-open.ps1. Run it once after
# certmesh-h5-windows.ps1 has trusted the root, and again, with the cases
# that make sense, after it has distrusted the revoked authorities.
#
#   -Pki    the folder web::tests::h5_lab_export wrote
#   -Work   a folder for the servers' logs and the browsers' throwaway profiles
#   -Cases  only these cases (all of cases.txt when empty)
param([string] $Pki, [string] $Work, [string[]] $Cases = @())
$kit = Join-Path $PSScriptRoot "certmesh-gate7-windows"
New-Item -ItemType Directory -Force $Work | Out-Null
$port = 9630
$rows = Get-Content (Join-Path $Pki "cases.txt") | Where-Object { $_ } | ForEach-Object {
  $port++
  $case, $hostname = $_ -split " "
  [pscustomobject]@{ case = $case; host = $hostname; port = $port; log = Join-Path $Work "hits-$case.log" }
}
$servers = foreach ($r in $rows) {
  Start-Process python -PassThru -WindowStyle Hidden -ArgumentList @("-I", "`"$kit\tlsserve.py`"",
    "`"$Pki\$($r.case).chain.pem`"", "`"$Pki\$($r.case).key.pem`"", "-", $r.port, "`"$($r.log)`"", "H5")
}
Start-Sleep 3
try {
  foreach ($r in $rows) {
    if ($Cases.Count -and $Cases -notcontains $r.case) { continue }
    $hits = "@(Get-Content '$($r.log)' -ErrorAction SilentlyContinue | Where-Object { `$_ -notlike '#*' }).Count"
    "== $($r.case)"
    & "$kit\win-open.ps1" -Url "https://$($r.host):$($r.port)/" -Ip 127.0.0.1 -HitsCmd $hits -Work $Work
  }
} finally {
  $servers | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
}

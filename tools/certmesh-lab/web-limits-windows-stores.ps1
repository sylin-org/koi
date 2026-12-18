# The store half of web-limits-windows.ps1. For the machine's stores it
# runs elevated, so the browsers and curl can run as the person does. It
# adds the trial's certificates in two phases, each asked for by a file in
# the control folder, and removes every one it added at the end: when asked,
# after 15 minutes, or on failure.
#
#   phase 1: root.pem and pqroot.pem to Root      (asked by phase1.ask)
#   phase 2: machine_b.pem to Disallowed          (asked by phase2.ask)
#   finish:  remove what was added                (asked by finish.ask)
#
# Each step writes <step>.done with what happened.
param(
  [Parameter(Mandatory)] [string] $Control,
  [ValidateSet("LocalMachine", "CurrentUser")] [string] $Scope = "LocalMachine"
)
$ErrorActionPreference = "Stop"
$added = @()
$deadline = (Get-Date).AddMinutes(15)
function Wait-Ask($step) {
  while (-not (Test-Path (Join-Path $Control "$step.ask"))) {
    if ((Get-Date) -gt $deadline) { return $false }
    Start-Sleep -Milliseconds 300
  }
  return $true
}
function Add-Cert($file, $store) {
  $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (Join-Path $Control "..\$file")
  $s = New-Object Security.Cryptography.X509Certificates.X509Store $store, $Scope
  $s.Open("ReadWrite"); $s.Add($cert); $s.Close()
  $script:added += , @($store, $cert.Thumbprint)
  "$file to $Scope\$store"
}
try {
  if (Wait-Ask "phase1") {
    $said = @(Add-Cert "root.pem" "Root")
    try { $said += Add-Cert "pqroot.pem" "Root" } catch { $said += "pqroot.pem refused: $($_.Exception.Message)" }
    Set-Content (Join-Path $Control "phase1.done") ($said -join "; ")
  }
  if (Wait-Ask "phase2") {
    Set-Content (Join-Path $Control "phase2.done") (Add-Cert "machine_b.pem" "Disallowed")
  }
  [void](Wait-Ask "finish")
} catch {
  Set-Content (Join-Path $Control "error.done") $_.Exception.Message
} finally {
  foreach ($a in $added) {
    $s = New-Object Security.Cryptography.X509Certificates.X509Store $a[0], $Scope
    $s.Open("ReadWrite")
    $s.Certificates | Where-Object { $_.Thumbprint -eq $a[1] } | ForEach-Object { $s.Remove($_) }
    $s.Close()
  }
  Set-Content (Join-Path $Control "finish.done") "removed $($added.Count) test certificate(s) from the $Scope stores"
}

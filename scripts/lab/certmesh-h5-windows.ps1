# Review H5's gate line on Windows, the elevated part: trusts the H5 lab's
# test root (written by `web::tests::h5_lab_export`) in LocalMachine\Root for
# Chrome, Edge and Schannel, then, when asked, distrusts the revoked
# authorities (the old renewal and guest authorities) in
# LocalMachine\Disallowed as Koi does on a member, and removes all three at
# the end. Nothing else is changed. The browsers run as the person,
# through certmesh-gate7-windows\win-open.ps1, against servers on loopback.
#
#   -Pki  the folder h5_lab_export wrote
#   -Ctl  a folder for the flags: distrust.go, then end.go (each step writes
#         <step>.done); the log is Ctl\elevated.log
#
# Ends after end.go, or after 30 minutes, when it removes everything itself.
param([string] $Pki, [string] $Ctl)
$ErrorActionPreference = "Stop"
$log = Join-Path $Ctl "elevated.log"
function Write-Log($text) { "$(Get-Date -Format o) $text" | Add-Content $log }
function Read-Cert($path) {
  [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem((Get-Content $path -Raw))
}
function Add-Cert($cert, $store) {
  $s = [Security.Cryptography.X509Certificates.X509Store]::new($store, "LocalMachine")
  $s.Open("ReadWrite"); $s.Add($cert); $s.Close()
  Write-Log "added $($cert.Subject) $($cert.Thumbprint) to LocalMachine\$store (undo: remove by thumbprint)"
}
function Remove-Cert($cert, $store) {
  $s = [Security.Cryptography.X509Certificates.X509Store]::new($store, "LocalMachine")
  $s.Open("ReadWrite"); $s.Remove($cert); $s.Close()
  $left = @(Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object Thumbprint -eq $cert.Thumbprint).Count
  Write-Log "removed $($cert.Thumbprint) from LocalMachine\$store; left: $left"
}
function Wait-Flag($name, $until) {
  while (-not (Test-Path (Join-Path $Ctl $name)) -and (Get-Date) -lt $until) { Start-Sleep 1 }
  Test-Path (Join-Path $Ctl $name)
}
$until = (Get-Date).AddMinutes(30)
$root = Read-Cert (Join-Path $Pki "root.pem")
$old = @((Read-Cert (Join-Path $Pki "old-renewal.pem")), (Read-Cert (Join-Path $Pki "old-guest.pem")))
$distrusted = $false
Write-Log "before: Koi roots $(@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like 'CN=Koi*').Count), Koi distrusted $(@(Get-ChildItem Cert:\LocalMachine\Disallowed | Where-Object Subject -like 'CN=Koi*').Count)"
try {
  Add-Cert $root "Root"
  Set-Content (Join-Path $Ctl "root.done") ""
  if (Wait-Flag "distrust.go" $until) {
    foreach ($c in $old) { Add-Cert $c "Disallowed" }; $distrusted = $true
    Set-Content (Join-Path $Ctl "distrust.done") ""
    [void](Wait-Flag "end.go" $until)
  }
} finally {
  if ($distrusted) { foreach ($c in $old) { Remove-Cert $c "Disallowed" } }
  Remove-Cert $root "Root"
  Write-Log "after: Koi roots $(@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like 'CN=Koi*').Count), Koi distrusted $(@(Get-ChildItem Cert:\LocalMachine\Disallowed | Where-Object Subject -like 'CN=Koi*').Count)"
  Set-Content (Join-Path $Ctl "end.done") ""
}

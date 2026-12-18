# Certmesh Gate 3, Windows half: the owner's kit for ADR-048 D1.
#
# D1 names the virtual service account NT SERVICE\koi. `koi install` still
# registers the service as LocalSystem (fallback B) until this kit shows the
# virtual account can run Koi; the plan says the same. Run it on a test
# machine, in an elevated PowerShell, with Koi installed (`koi install --machine`).
# It changes the service's account, founds a mesh, checks who can reach the
# local authority, and puts the service back on LocalSystem at the end.
#
#   powershell -ExecutionPolicy Bypass -File scripts\lab\certmesh-windows-account.ps1
#
# Record each printed line in the evidence ledger, Phase 3.
$ErrorActionPreference = 'Stop'
$data = Join-Path $env:ProgramData 'koi'
function Step($text) { Write-Host "`n== $text" }

Step 'Service account before'
(Get-CimInstance Win32_Service -Filter "Name='koi'").StartName

Step 'Run the service as NT SERVICE\koi'
Stop-Service koi
sc.exe config koi obj= 'NT SERVICE\koi' | Out-Host
# The installer's first start, as Local System, made private folders only
# Local System may open: take them back and let them inherit again.
takeown /F $data /R /D Y | Out-Null
icacls $data /reset /T /C /Q | Out-Host
# Full control, not Modify: Koi rewrites its data folder's permissions at
# every start (found on 2026-12-18: with Modify the service stops at once,
# "icacls failed ... Access is denied", in logs\koi.log).
icacls $data /grant 'NT SERVICE\koi:(OI)(CI)F' | Out-Host
Start-Service koi
Start-Sleep 5
(Get-CimInstance Win32_Service -Filter "Name='koi'").StartName
Get-Service koi | Format-Table Name, Status

Step 'Status names the account (expect NT SERVICE\koi and its S-1-5-80 SID)'
koi certmesh status

Step 'Found a mesh: write the sheet down, then type back the three words asked'
koi certmesh found --manual
koi certmesh status

Step 'Machine-wide work (on 2026-12-18 both were refused for this account)'
Start-Sleep 70
'Web root in LocalMachine\Root: ' + @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like 'CN=Koi web root*').Count
'Name rule (NRPT): ' + @(Get-DnsClientNrptRule | Where-Object Comment -eq 'Koi Certmesh name rule').Count
Select-String -Path "$data\logs\*" -Pattern 'not settled' | Select-Object -Last 4 | ForEach-Object Line

Step 'A standard (non-administrator) account cannot approve'
Write-Host 'In a window started with: runas /user:<a standard account> powershell'
Write-Host 'run: koi certmesh change --mode automatic   (expect: This account may not change the mesh)'
Read-Host 'Press Enter when done'

Step 'The words are in no file under ProgramData\koi'
$typed = Read-Host 'Type three consecutive words from the sheet, separated by spaces'
$hits = Get-ChildItem $data -Recurse -File -ErrorAction SilentlyContinue |
  Select-String -SimpleMatch -Pattern $typed -List -ErrorAction SilentlyContinue
if ($hits) { $hits | ForEach-Object Path } else { 'no file holds them' }
$typed = $null

Step 'Put the service back on LocalSystem'
Stop-Service koi
sc.exe config koi obj= LocalSystem | Out-Host
Start-Service koi
(Get-CimInstance Win32_Service -Filter "Name='koi'").StartName
Write-Host 'The founded mesh stays in the state folder, sealed for NT SERVICE\koi; remove'
Write-Host "$data\state\certmesh to start over."

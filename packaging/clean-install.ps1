# Operator-run Windows clean install. Does not self-elevate or save credentials.
# This destroys the local identity. Delegate operator authority first.
[CmdletBinding()]
param(
    [string] $Binary,
    [string] $Sha256,
    [switch] $Apply
)
$ErrorActionPreference = 'Stop'
if (!$Binary) { $Binary = Join-Path $PSScriptRoot '..\target\release\koi.exe' }
trap { Write-Warning $_.Exception.Message; exit (100 + $_.InvocationInfo.ScriptLineNumber) }
$exe = (Get-Item -LiteralPath $Binary -ErrorAction Stop).FullName
$digest = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
if ($Sha256 -and $digest -ne $Sha256) { throw 'The replacement executable does not match the expected digest.' }
if ($Apply -and !$Sha256) { throw 'Supply the verified replacement binary SHA-256 with -Sha256.' }
if ($Apply -and !([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open Administrator PowerShell to apply the clean install.'
}
$base = 'http://127.0.0.1:5641/v1/certmesh'
$state = Invoke-RestMethod -Uri "$base/governance" -TimeoutSec 5
if ($state.has_operator_key -ne $false -or !$state.delegated_to) {
    throw 'Verify operator delegation before retiring this machine.'
}
$suffix = (Invoke-RestMethod -Uri "$base/https-info" -TimeoutSec 5).suffix
if (!$suffix -or $suffix -notmatch '^[a-z0-9][a-z0-9.-]*$') { throw 'Missing or invalid active DNS suffix.' }
$receipt = "HKLM:\SOFTWARE\Koi\WebRoots\$suffix"
$pin = (Get-ItemProperty -LiteralPath $receipt -Name SHA256).SHA256
if ($pin -notmatch '^[0-9a-f]{64}$') { throw 'Expected a Koi-managed certificate receipt.' }

# Only known Koi files. Reject junctions, extra files, mapped route drop-ins,
# unexpected data directories and nonstandard installation paths.
$install = 'C:\Program Files\Koi'
$data = 'C:\ProgramData\Koi'
$dirs = @("$data\certs","$data\routes.d",$data,$install)
$files = @("$install\koi.exe","$data\certmesh.journal.json","$data\jwt_svid.json",
           "$data\installed-binary.sha256","$data\koi.log","$data\routes.json","$data\certs\koi-web-root-$suffix.crt")
if ($exe -in $files) { throw 'Run from the replacement release outside the installed directory.' }
function Assert-KoiLayout {
    foreach ($dir in @($install,$data,"$data\certs","$data\routes.d")) {
        $item = Get-Item -LiteralPath $dir -Force
        if (!$item.PSIsContainer -or $item.FullName -ne $dir -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Refusing redirected directory $dir"
        }
        foreach ($child in (Get-ChildItem -LiteralPath $dir -Force)) {
            if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                ($child.PSIsContainer -and $child.FullName -notin $dirs) -or
                (!$child.PSIsContainer -and $child.FullName -notin $files)) {
                throw "Unexpected content under $dir. Inspect before proceeding."
            }
        }
    }
    $binaryReceipt = "$data\installed-binary.sha256"
    if (Test-Path -LiteralPath $binaryReceipt) {
        $digests = @(Get-Content -LiteralPath $binaryReceipt)
        if ($digests.Count -notin 1,2 -or ($digests -cnotmatch '^[0-9a-f]{64}$') -or
            (Get-FileHash -LiteralPath "$install\koi.exe" -Algorithm SHA256).Hash -notin $digests) {
            throw 'Installed executable does not match its receipt.'
        }
    }
}
Assert-KoiLayout
Write-Output "Replace the Koi machine task, remove its managed .$suffix trust and DNS, and erase its journal, tokens, routes and log."
Write-Output "Replacement SHA-256 $digest"
if (!$Apply) { return }
$task = Get-ScheduledTask -TaskPath '\' -TaskName Koi
if ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute.Trim('"') -ne "$install\koi.exe") {
    throw 'Unexpected Koi task. Stopping.'
}
$report = & $exe uninstall --machine --suffix $suffix --apply
$report
if ($LASTEXITCODE -ne 0) { throw 'Uninstall incomplete. Check the report.' }
if ((Get-ScheduledTask -TaskName Koi -ErrorAction SilentlyContinue) -or
    (Get-Process -Name koi -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $receipt)) {
    throw 'Task, process or receipt still present. No data removed.'
}
$sha = [Security.Cryptography.SHA256]::Create()
try {
    if (Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Root' | Where-Object {
        [BitConverter]::ToString($sha.ComputeHash($_.RawData)).Replace('-','') -eq $pin
    }) { throw 'Previous managed certificate still present.' }
} finally { $sha.Dispose() }
if (Get-DnsClientNrptRule | Where-Object Comment -eq "koi-managed:$suffix") { throw 'Previous DNS rule still present.' }
Assert-KoiLayout
foreach ($file in $files) {
    if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -ErrorAction Stop }
}
foreach ($dir in $dirs) {
    if (Get-ChildItem -LiteralPath $dir -Force) { throw "Directory not empty: $dir" }
    Remove-Item -LiteralPath $dir -ErrorAction Stop
}
if ((Get-FileHash -LiteralPath $exe).Hash -ne $digest) { throw 'Binary changed. Recheck before installation.' }
& $exe install --machine --apply
if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath "$install\koi.exe").Hash -ne $digest) {
    throw 'Machine install verification failed.'
}
Write-Output 'Fresh Koi installed. Join the space with a new invitation.'

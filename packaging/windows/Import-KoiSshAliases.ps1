# Import verified literal stanzas into an existing Koi SSH user integration.
# Preview by default. The operator chooses a private backup directory on apply.
[CmdletBinding()]
param(
    [string[]]$StaticAlias = @(),
    [switch]$Apply,
    [string]$BackupDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$source = Join-Path $PSScriptRoot 'Watch-KoiSshAlias.ps1'
. $source
$root = Join-Path $env:USERPROFILE '.ssh'
$dir = Join-Path $root 'koi-ssh'
$lab = Join-Path $root 'lab'
$installed = Join-Path $dir 'Watch-KoiSshAlias.ps1'
$config = Join-Path $root 'config'
$pins = Join-Path $lab 'known_hosts'
$manifest = Join-Path $dir 'binding.json'
$include = Join-Path $dir 'alias.conf'
$taskName = 'KoiSshAlias'
$original = @{}
foreach ($file in @($config, $pins, $manifest, $include, $installed)) {
    $item = Get-Item -LiteralPath $file
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected SSH file redirect' }
    $original[$file] = [IO.File]::ReadAllText($file)
}
if (Get-ChildItem -LiteralPath $dir -Filter '*.pending') { throw 'Complete the pending rename first' }
$profileData = $original[$manifest] | ConvertFrom-Json
if ($profileData.PSObject.Properties['version']) {
    $inventory = $profileData
    $names = Read-KoiNames $inventory $original[$include]
} else {
    # Upgrade the original single-member include without changing the key pair.
    $b = $profileData
    $b | Add-Member -NotePropertyName override -NotePropertyValue $null
    if ($original[$include] -cnotmatch '(?m)^Host ([a-z0-9-]+)\r?$') { throw 'Missing old alias' }
    $label = $Matches[1]
    $expected = '# Managed by Koi SSH alias tracking' + [Environment]::NewLine +
        (Format-KoiStanza $b $label ('koi-' + $b.member))
    if ($original[$include] -cne $expected) { throw 'Unrecognized old SSH include' }
    $names = @{ $b.member = $label }
    $inventory = [pscustomobject]@{version=2;local=$b.local;bindings=@($b)}
}
$client = New-KoiClient
try { $snapshot = Read-KoiSnapshot $client } finally { $client.Dispose() }
$roster = $snapshot.roster
$links = $snapshot.links
$manual = Get-KoiManualNames $original[$config]
$remaining = $original[$config]
$known = $original[$pins]
$existing = @{}
foreach ($b in $inventory.bindings) {
    $aliasName = Get-KoiAliasName $b $names[$b.member]
    if ((Get-FileHash -LiteralPath "$lab\$aliasName.verified").Hash -cne $b.marker) { throw 'Changed verified marker' }
    $existing.Add($aliasName, $true)
}
$before = @{}
$expectedOptions = @{}
$moves = @()
$unpaired = @()
$indexChanges = @{}
function Read-EffectiveAlias([string]$Name) {
    $lines = @(& "$env:SystemRoot\System32\OpenSSH\ssh.exe" -G $Name 2>$null)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect SSH configuration' }
    $lines
}
function Read-KoiSshMember([string]$Name) {
    $command = 'if command -v curl >/dev/null; then curl --noproxy 127.0.0.1 -fsS --max-time 5 http://127.0.0.1:5641/v1/peers/koi; else wget --no-proxy -q -T 5 -t 1 -O - http://127.0.0.1:5641/v1/peers/koi; fi'
    $raw = @(& "$env:SystemRoot\System32\OpenSSH\ssh.exe" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 $Name $command)
    if ($LASTEXITCODE -ne 0) { throw 'Unable to verify the member through the pinned SSH connection' }
    $response = ($raw -join '') | ConvertFrom-Json
    $self = @($response.peers | Where-Object { $_.is_local -and $_.trust_state -eq 'verified' })
    if ($response.roster_stale -or $response.coverage.state -ne 'available' -or $self.Count -ne 1) {
        throw 'No verified local member at the SSH destination'
    }
    $self[0].machine_key_id
}
foreach ($file in Get-ChildItem -LiteralPath $lab -File -Filter '*.verified' | Sort-Object Name) {
    $aliasName = $file.BaseName
    if (!(Test-KoiAliasLabel $aliasName)) { throw 'Unsupported marker name' }
    $options = @(Read-EffectiveAlias $aliasName)
    $before[$aliasName] = $options
    $expectedOptions[$aliasName] = $options
    if ($existing.ContainsKey($aliasName) -or $aliasName -in $StaticAlias) { continue }
    if (!$manual.ContainsKey($aliasName)) { throw 'Verified marker has no explicit SSH entry' }
    $opts = @{}
    foreach ($line in $options) {
        $key, $value = $line -split ' ', 2
        $opts[$key] = $value
    }
    if ($opts.hostkeyalias -cne $aliasName -or $opts.stricthostkeychecking -ne 'true' -or
        $opts.identityfile -cne ('~/.ssh/lab/' + $aliasName + '_ed25519')) { throw 'Unexpected SSH settings' }
    $dst = $opts.hostname
    $label = $aliasName
    $address = $dst
    if ($dst -cmatch '^([a-z0-9-]+)\.local$') {
        $label = $Matches[1]
        $address = '.local'
    } elseif ($dst -notmatch '^[0-9.]+$') { throw 'Unsupported SSH destination' }
    $candidate = @($roster.peers | Where-Object { $_.machine_name -ceq $label -and !$_.is_local })
    if ($candidate.Count -ne 1) { $unpaired += $aliasName; continue }
    $id = $candidate[0].machine_key_id
    $override = if ($label -cne $aliasName) { @{name=$label;alias=$aliasName} } else { $null }
    $b = [pscustomobject]@{member=$id;address=$address;account=$opts.user;override=$override;marker=(Get-FileHash -LiteralPath $file.FullName).Hash}
    $target = Get-KoiTargets @{local=$inventory.local;bindings=@($b)} $roster $links
    if (!$target.ContainsKey($id)) { $unpaired += $aliasName; continue }
    $pattern = '(?ms)^Host ' + [regex]::Escape($aliasName) + '\r?\n.*?(?=^Host |\z)'
    $block = [regex]::Match($remaining, $pattern).Value
    $standard = Format-KoiStanza $b $label $aliasName
    if (($block.TrimEnd() -replace '\r','') -cne ($standard.TrimEnd() -replace '\r','')) {
        throw 'Refusing to lose custom SSH options'
    }
    if ($address -eq '.local') {
        # A multi-homed member can advertise Wi-Fi over mDNS and prove a
        # wired Certmesh link. Compare identities through the existing SSH pin.
        $remote = Read-KoiSshMember $aliasName
        if ($remote -cne $id) { throw 'SSH peer and verified Certmesh identities differ' }
    }
    $index = 'koi-' + $id
    $pinPattern = '(?m)^' + [regex]::Escape($aliasName) + '(?= ssh-ed25519 )'
    if ([regex]::Matches($known,$pinPattern).Count -ne 1 -or $known.Contains($index)) { throw 'Host pin collision' }
    $known = [regex]::Replace($known,$pinPattern,$index)
    $remaining = $remaining.Replace($block, '')
    foreach ($suffix in @('_ed25519','_ed25519.pub')) {
        $from = Join-Path $lab ($aliasName + $suffix)
        $to = Join-Path $lab ($index + $suffix)
        if ((Test-Path -LiteralPath $to) -or ((Get-Item -LiteralPath $from).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unsafe key migration'
        }
        $moves += [pscustomobject]@{source=$from;destination=$to;hash=(Get-FileHash -LiteralPath $from).Hash}
    }
    $expectedOptions[$aliasName] = @($options | ForEach-Object {
        if ($_ -ceq "hostkeyalias $aliasName") { "hostkeyalias $index" }
        elseif ($_ -ceq ('identityfile ~/.ssh/lab/' + $aliasName + '_ed25519')) { 'identityfile ~/.ssh/lab/' + $index + '_ed25519' }
        else { $_ }
    })
    $indexChanges.Add($aliasName,$index)
    $inventory.bindings += $b
    $names.Add($id,$label)
}
$next = @{}
$next[$include] = Format-KoiInventory $inventory $names
$next[$manifest] = $inventory | ConvertTo-Json -Depth 6
$next[$config] = $remaining
$next[$pins] = $known
$next[$installed] = [IO.File]::ReadAllText($source)
$reserved = Get-KoiManualNames $remaining
foreach ($b in $inventory.bindings) {
    if ($reserved.ContainsKey((Get-KoiAliasName $b $names[$b.member]))) { throw 'Manual alias collision' }
}
[pscustomobject]@{ Verified=$before.Count; Managed=$inventory.bindings.Count; New=$indexChanges.Count; Static=$reserved.Count; Unpaired=$unpaired }
if (!$Apply) { return }
if ($unpaired.Count) { throw 'Wait for verified links or explicitly exclude static entries' }
if (!$BackupDirectory -or (Test-Path -LiteralPath $BackupDirectory)) { throw 'Specify a new private backup directory' }
$task = Get-ScheduledTask -TaskName $taskName -TaskPath '\'
if ($task.Actions.Count -ne 1 -or $task.Actions[0].Arguments -cne ('-NoProfile -NonInteractive -WindowStyle Hidden -File "' + $installed + '"') -or
    $task.Principal.RunLevel -ne 'Limited' -or $task.State -ne 'Running') { throw 'Unexpected watcher task' }
$null = New-Item -ItemType Directory -Path $BackupDirectory
foreach ($file in $original.Keys) {
    [IO.File]::Copy($file, (Join-Path $BackupDirectory (Split-Path $file -Leaf)))
}
$done = @()
$written = @()
try {
    Stop-ScheduledTask -InputObject $task
    for ($i=0; $i -lt 30; $i++) {
        if ((Get-ScheduledTask -TaskName $taskName -TaskPath '\').State -ne 'Running') { break }
        Start-Sleep -Milliseconds 100
    }
    if ($i -eq 30) { throw 'Watcher did not stop' }
    foreach ($file in $original.Keys) {
        if ([IO.File]::ReadAllText($file) -cne $original[$file]) { throw 'SSH settings changed since preview' }
    }
    foreach ($b in $inventory.bindings) {
        $aliasName = Get-KoiAliasName $b $names[$b.member]
        if ((Get-FileHash -LiteralPath "$lab\$aliasName.verified").Hash -cne $b.marker) { throw 'Marker changed during import' }
    }
    foreach ($move in $moves) {
        [IO.File]::Move($move.source, $move.destination)
        $done += $move
        if ((Get-FileHash -LiteralPath $move.destination).Hash -cne $move.hash) { throw 'Key hash mismatch' }
    }
    foreach ($file in @($pins, $include, $config, $manifest, $installed)) {
        Set-KoiFile $file $original[$file] $next[$file]
        $written += $file
    }
    foreach ($aliasName in $before.Keys) {
        $actual = @(Read-EffectiveAlias $aliasName)
        if (($actual -join "`n") -cne ($expectedOptions[$aliasName] -join "`n")) { throw 'Unexpected change to effective SSH options' }
    }
} catch {
    foreach ($file in $written) { Set-KoiFile $file $next[$file] $original[$file] }
    foreach ($move in $done) { [IO.File]::Move($move.destination,$move.source) }
    throw
} finally { Start-ScheduledTask -InputObject $task }
'Verified effective OpenSSH options for all aliases and preserved the key hashes.'

# Offline fixture. Uses only a new directory below the ignored repo-local path.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Watch-KoiSshAlias.ps1"
function Assert-KoiAlias([bool]$Ok) { if (!$Ok) { throw "Check failed at $((Get-PSCallStack)[1].ScriptLineNumber)" } }
$root = Join-Path (Resolve-Path "$PSScriptRoot\..\..") ('local\ssh-tests-' + [guid]::NewGuid().ToString('N'))
$dir = Join-Path $root 'koi-ssh'
$lab = Join-Path $root 'lab'
$null = New-Item -ItemType Directory -Path $dir, $lab -Force
try {
    $cover = @{ state = 'available' }
    $local = @{ machine_key_id = '1' * 64; is_local = $true; trust_state = 'verified'; machine_name = 'self' }
    $roster = @{ roster_stale = $false; coverage = $cover; peers = @($local) }
    $links = @{ coverage = $cover; value = @() }
    $inv = @{ version = 2; local = $local.machine_key_id; bindings = @() }
    $names = @{}
    foreach ($i in 1..20) {
        $id = '{0:x64}' -f $i
        $name = "node-$i"
        $names[$id] = $name
        $roster.peers += @{ machine_key_id=$id; is_local=$false; trust_state='verified'; machine_name=$name }
        $links.value += @{ peer_key_id=$id; peer_name=$name; state='joined'; address_proven=$true; address=("192.0.2.$i" + ':5642') }
        $override = if ($i -eq 3) { @{name=$name;alias='custom'} } else { $null }
        $aliasName = if ($override) { 'custom' } else { $name }
        [IO.File]::WriteAllText("$lab\$aliasName.verified", "fixture $i")
        $address = if ($i -in 2,3) { '.local' } else { "192.0.2.$i" }
        $inv.bindings += @{member=$id;address=$address;account="user$i";override=$override;marker=(Get-FileHash -LiteralPath "$lab\$aliasName.verified").Hash}
    }
    $peer = $roster.peers[1]
    $link = $links.value[0]
    $first = $inv.bindings[0].member
    $second = $inv.bindings[1].member
    $third = $inv.bindings[2].member
    Assert-KoiAlias ((Get-KoiTargets $inv $roster $links).Count -eq 20)
    foreach ($invalid in @('name*', 'nul', 'local.test', '../peer', '-host', "ok`nHost bad", ('a' * 64))) {
        Assert-KoiAlias (!(Test-KoiAliasLabel $invalid))
    }
    foreach ($case in @(
        @{ row=$peer; field='machine_key_id'; bad=('3' * 64) },
        @{ row=$local; field='machine_key_id'; bad=('4' * 64) },
        @{ row=$peer; field='trust_state'; bad='revoked' },
        @{ row=$roster; field='roster_stale'; bad=$true },
        @{ row=$link; field='address_proven'; bad=$false },
        @{ row=$link; field='peer_name'; bad='different' },
        @{ row=$link; field='address'; bad='192.0.2.2:5642' }
    )) {
        $was = $case.row[$case.field]
        $case.row[$case.field] = $case.bad
        Assert-KoiAlias (!(Get-KoiTargets $inv $roster $links).ContainsKey($first))
        $case.row[$case.field] = $was
    }

    [IO.File]::WriteAllLines("$root\config", @('Include ~/.ssh/koi-ssh/alias.conf', 'Host taken'))
    [IO.File]::WriteAllText("$lab\occupied.verified", 'unrelated')
    $file = "$dir\alias.conf"
    $initial = Format-KoiInventory $inv $names
    [IO.File]::WriteAllText($file, $initial)
    $targets = Get-KoiTargets $inv $roster $links
    $targets[$first] = 'taken'
    $targets[$second] = 'occupied'
    $targets[$third] = 'node-1'
    $targets[$inv.bindings[3].member] = 'safe'
    Update-KoiInventory $dir $inv $targets 3>$null
    Assert-KoiAlias ([IO.File]::Exists("$lab\node-1.verified") -and [IO.File]::Exists("$lab\custom.verified"))
    Assert-KoiAlias ([IO.File]::Exists("$lab\safe.verified"))
    Assert-KoiAlias ([IO.File]::ReadAllText("$lab\occupied.verified") -ceq 'unrelated')
    $targets = $names.Clone()
    $targets[$first] = 'alpha'
    $targets[$second] = 'beta'
    $targets[$third] = 'gamma'
    Update-KoiInventory $dir $inv $targets
    $text = [IO.File]::ReadAllText($file)
    Assert-KoiAlias ($text.Contains('HostName beta.local') -and $text.Contains('HostName gamma.local'))
    Assert-KoiAlias ($text.Contains('HostName 192.0.2.1') -and !$text.Contains('Host custom'))
    Assert-KoiAlias ((Get-FileHash "$lab\gamma.verified").Hash -ceq $inv.bindings[2].marker)
    $before = [IO.File]::GetLastWriteTimeUtc($file)
    Update-KoiInventory $dir $inv $targets
    Assert-KoiAlias ($before -eq [IO.File]::GetLastWriteTimeUtc($file))
    [IO.File]::Move("$lab\alpha.verified", "$dir\$first.pending")
    [IO.File]::Move("$lab\beta.verified", "$dir\$second.pending")
    Update-KoiInventory $dir $inv @{}
    Assert-KoiAlias ((Get-FileHash -LiteralPath "$lab\alpha.verified").Hash -ceq $inv.bindings[0].marker)
    Update-KoiInventory $dir $inv $names
    Assert-KoiAlias ([IO.File]::ReadAllText($file) -ceq $initial)
    Assert-KoiAlias (@(Get-ChildItem -LiteralPath $lab -Filter '*.verified').Count -eq 21)
    [IO.File]::WriteAllText("$lab\node-1.verified",'modified')
    Update-KoiInventory $dir $inv $targets 3>$null
    Assert-KoiAlias (![IO.File]::Exists("$lab\alpha.verified"))
    Assert-KoiAlias ([IO.File]::Exists("$lab\beta.verified"))
    [IO.File]::AppendAllText($file, '# manual')
    $denied = $false
    try { Update-KoiInventory $dir $inv $names } catch { $denied = $true }
    Assert-KoiAlias $denied
    'Fleet SSH alias tests passed'
} finally {
    if ((Resolve-Path -LiteralPath $root).Path -eq $root -and (Split-Path -Leaf $root) -match '^ssh-tests-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}

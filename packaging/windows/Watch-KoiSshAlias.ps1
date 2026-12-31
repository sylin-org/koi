# One user-level OpenSSH projection for explicitly paired, verified Koi members.
# Compatible with Windows PowerShell 5.1. Never acquires or replaces trust.
param([switch]$Once)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http

function Test-KoiAliasLabel([string]$Name) {
    $Name -cmatch '\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z' -and
        $Name -notmatch '^(con|prn|aux|nul|com[0-9]|lpt[0-9]|localhost)$' -and
        $Name -notmatch '^[0-9]+$'
}

function Get-KoiAliasName($Binding, [string]$Name) {
    if (!(Test-KoiAliasLabel $Name)) { throw 'Invalid member name' }
    # A pre-existing custom alias is restored when the original name returns.
    if ($Binding.override -and $Binding.override.name -ceq $Name) {
        if (!(Test-KoiAliasLabel $Binding.override.alias)) { throw 'Invalid alias override' }
        return $Binding.override.alias
    }
    $Name
}

function Format-KoiStanza($Binding, [string]$Name, [string]$Index) {
    $aliasName = Get-KoiAliasName $Binding $Name
    $destination = $Binding.address
    if ($destination -ceq '.local') { $destination = "$Name.local" }
    elseif ($destination -cnotmatch '\A[0-9]+(?:\.[0-9]+){3}\z' -or
            ([IPAddress]$destination).ToString() -cne $destination) { throw 'Invalid SSH address' }
    if ($Binding.account -cnotmatch '\A[a-zA-Z0-9_.-]{1,64}\z' -or !(Test-KoiAliasLabel $Index) -and
        $Index -cnotmatch '\Akoi-[a-f0-9]{64}\z') { throw 'Invalid SSH settings' }
    @(
        "Host $aliasName"
        "    HostName $destination"
        "    User $($Binding.account)"
        "    IdentityFile ~/.ssh/lab/$($Index)_ed25519"
        '    IdentitiesOnly yes'
        "    HostKeyAlias $Index"
        '    HostKeyAlgorithms ssh-ed25519'
        '    UserKnownHostsFile ~/.ssh/lab/known_hosts'
        '    GlobalKnownHostsFile none'
        '    StrictHostKeyChecking yes'
        '    UpdateHostKeys no'
        '    CheckHostIP no'
        ''
    ) -join [Environment]::NewLine
}

function Format-KoiInventory($Inventory, $Names) {
    if ($Inventory.version -ne 2 -or $Inventory.local -cnotmatch '\A[a-f0-9]{64}\z' -or
        !$Inventory.bindings.Count) { throw 'Invalid SSH inventory' }
    $ids = @{}
    $aliases = @{}
    $markers = @{}
    $lines = foreach ($b in $Inventory.bindings) {
        $id = $b.member
        if ($id -cnotmatch '\A[a-f0-9]{64}\z' -or $id -eq $Inventory.local -or $ids.ContainsKey($id) -or
            $b.marker -notmatch '\A[a-f0-9]{64}\z' -or $markers.ContainsKey($b.marker)) { throw 'Invalid or duplicate SSH identity' }
        $name = $Names[$id]
        $aliasName = Get-KoiAliasName $b $name
        if ($aliases.ContainsKey($aliasName)) { throw 'Duplicate SSH alias' }
        $ids[$id] = $aliases[$aliasName] = $markers[$b.marker] = $true
        "# koi-member $id $name"
        Format-KoiStanza $b $name "koi-$id"
    }
    $lines -join [Environment]::NewLine
}

function Read-KoiNames($Inventory, [string]$Text) {
    $names = @{}
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -cmatch '^# koi-member ([a-f0-9]{64}) ([a-z0-9-]+)$') { $names.Add($Matches[1], $Matches[2]) }
    }
    if ($Text -cne (Format-KoiInventory $Inventory $names)) { throw 'Modified SSH include' }
    $names
}

function Get-KoiTargets($Inventory, $Roster, $Links) {
    $targets = @{}
    if ($Roster.coverage.state -ne 'available' -or $Roster.roster_stale -ne $false -or
        $Links.coverage.state -ne 'available') { return $targets }
    $me = @($Roster.peers | Where-Object { $_.is_local -and $_.trust_state -eq 'verified' })
    if ($me.Count -ne 1 -or $me[0].machine_key_id -cne $Inventory.local) { return $targets }
    $members = @{}
    $names = @{}
    $routes = @{}
    foreach ($peer in $Roster.peers) {
        $names[$peer.machine_name]++
        $members[$peer.machine_key_id] += @($peer)
    }
    foreach ($link in $Links.value) {
        if ($link.state -eq 'joined' -and $link.address_proven -eq $true) {
            $routes[$link.peer_key_id] += @($link)
        }
    }
    foreach ($b in $Inventory.bindings) {
        $id = $b.member
        if (!$members.ContainsKey($id) -or $members[$id].Count -ne 1 -or
            !$routes.ContainsKey($id) -or $routes[$id].Count -ne 1) { continue }
        $peer = $members[$id][0]
        $link = $routes[$id][0]
        $name = $peer.machine_name
        if ($peer.is_local -or $peer.trust_state -ne 'verified' -or $names[$name] -ne 1 -or
            !(Test-KoiAliasLabel $name) -or $link.peer_name -cne $name -or
            $link.address -notmatch '\A([0-9.]+):([0-9]{1,5})\z' -or
            [int]$Matches[2] -lt 1 -or [int]$Matches[2] -gt 65535) { continue }
        if ($b.address -ne '.local' -and $Matches[1] -cne $b.address) { continue }
        $targets[$id] = $name
    }
    $targets
}

function Get-KoiManualNames([string]$Config) {
    if (!$Config.StartsWith('Include ~/.ssh/koi-ssh/alias.conf' + [Environment]::NewLine)) { throw 'Include not first' }
    $reserved = @{}
    foreach ($line in ($Config -split '\r?\n' | Select-Object -Skip 1)) {
        if ($line -match '^\s*(?:Match|Include)\b') { throw 'Review SSH includes' }
        if ($line -match '^\s*Host\b') {
            if ($line -notmatch '^\s*Host\s+([a-z0-9_.-]+)\s*$') { throw 'Review SSH host patterns' }
            $reserved.Add($Matches[1], $true)
        }
    }
    $reserved
}

function Set-KoiFile([string]$File, [string]$Previous, [string]$Next) {
    if ($Previous -ceq $Next) { return }
    $tmp = $File + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($tmp, $Next, [Text.UTF8Encoding]::new($false))
        if ([IO.File]::ReadAllText($File) -cne $Previous) { throw 'Concurrent SSH edit' }
        [IO.File]::Replace($tmp, $File, [System.Management.Automation.Language.NullString]::Value)
    } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
}

# The include is the commit point. On either side of a crash its labels tell
# us where to put each pending marker. A marker never grants SSH trust.
function Restore-KoiMarkers([string]$Directory, $Inventory, $Names) {
    $lab = Join-Path (Split-Path -Parent $Directory) 'lab'
    foreach ($b in $Inventory.bindings) {
        $pending = Join-Path $Directory "$($b.member).pending"
        if (![IO.File]::Exists($pending)) { continue }
        if ((Get-FileHash -LiteralPath $pending).Hash -cne $b.marker) { throw 'Modified pending marker' }
        $name = Get-KoiAliasName $b $Names[$b.member]
        [IO.File]::Move($pending, (Join-Path $lab "$name.verified"))
    }
}

function Update-KoiInventory([string]$Directory, $Inventory, $Targets) {
    $root = Split-Path -Parent $Directory
    $lab = Join-Path $root 'lab'
    $file = Join-Path $Directory 'alias.conf'
    $previous = [IO.File]::ReadAllText($file)
    $current = Read-KoiNames $Inventory $previous
    Restore-KoiMarkers $Directory $Inventory $current
    $next = $current.Clone()
    $reserved = Get-KoiManualNames ([IO.File]::ReadAllText((Join-Path $root 'config')))
    $owners = @{}
    $counts = @{}
    foreach ($b in $Inventory.bindings) {
        $owners[(Get-KoiAliasName $b $current[$b.member])] = $b.member
        if ($Targets.ContainsKey($b.member)) { $counts[(Get-KoiAliasName $b $Targets[$b.member])]++ }
    }
    $moves = @()
    foreach ($b in $Inventory.bindings) {
        $id = $b.member
        if (!$Targets.ContainsKey($id) -or $Targets[$id] -ceq $current[$id]) { continue }
        $old = Get-KoiAliasName $b $current[$id]
        $new = Get-KoiAliasName $b $Targets[$id]
        $source = Join-Path $lab "$old.verified"
        # A conflicting member cannot claim a manual name or another member's
        # current alias. Independent safe renames still proceed.
        if ($counts[$new] -ne 1 -or $reserved.ContainsKey($new) -or
            ($new -ne $old -and ($owners.ContainsKey($new) -or (Test-Path -LiteralPath "$lab\$new.verified"))) -or
            ![IO.File]::Exists($source) -or (Get-FileHash -LiteralPath $source).Hash -cne $b.marker) {
            Write-Warning 'Skipped conflicting alias or missing/changed inventory marker'
            continue
        }
        $next[$id] = $Targets[$id]
        if ($old -ne $new) { $moves += @{ source = $source; pending = "$Directory\$id.pending" } }
    }
    $text = Format-KoiInventory $Inventory $next
    if ($text -ceq $previous) { return }
    try {
        foreach ($move in $moves) { [IO.File]::Move($move.source, $move.pending) }
        Set-KoiFile $file $previous $text
    } finally {
        $published = Read-KoiNames $Inventory ([IO.File]::ReadAllText($file))
        Restore-KoiMarkers $Directory $Inventory $published
    }
}


function Read-KoiSnapshot($Client) {
    $peers = $Client.GetStringAsync('v1/peers/koi').GetAwaiter().GetResult() | ConvertFrom-Json
    $body = [Net.Http.StringContent]::new('{"source":"links"}', [Text.Encoding]::UTF8, 'application/json')
    try {
        $reply = $Client.PostAsync('v1/query', $body).GetAwaiter().GetResult()
        try {
            $null = $reply.EnsureSuccessStatusCode()
            $links = $reply.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
        } finally { $reply.Dispose() }
    } finally { $body.Dispose() }
    @{ roster=$peers; links=$links }
}

function Sync-KoiInventory($Client, $Inventory, [string]$Directory) {
    $snapshot = Read-KoiSnapshot $Client
    $targets = Get-KoiTargets $Inventory $snapshot.roster $snapshot.links
    Update-KoiInventory $Directory $Inventory $targets
}

function Watch-KoiAlias($Client, $Inventory, [string]$Directory) {
    # Subscribe before the initial snapshot. SSE is only a wake-up signal.
    $feed = $Client.GetAsync('v1/watch/ui', [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
    try {
        $null = $feed.EnsureSuccessStatusCode()
        if ($feed.Content.Headers.ContentType.MediaType -ne 'text/event-stream') { throw 'Unexpected stream' }
        $stream = $feed.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $reader = [IO.StreamReader]::new($stream)
        $refresh = $true
        while ($true) {
            if ($refresh) {
                Sync-KoiInventory $Client $Inventory $Directory
                $refresh = $false
            }
            $read = $reader.ReadLineAsync()
            if (!$read.Wait(45000) -or $null -eq $read.Result) { throw 'Koi stream disconnected' }
            if ($read.Result -match '^event:\s*error') { throw 'Koi stream error' }
            $refresh = $read.Result -match '^data:\s*\{.*?"source"\s*:\s*"(machines|links)"'
        }
    } finally { $feed.Dispose() }
}

function New-KoiClient {
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $client.BaseAddress = [Uri]'http://127.0.0.1:5641/'
    $client.Timeout = [TimeSpan]::FromSeconds(12)
    $client
}

function Start-KoiAlias([string]$Directory, [bool]$Single) {
    $inventory = [IO.File]::ReadAllText((Join-Path $Directory 'binding.json')) | ConvertFrom-Json
    $client = New-KoiClient
    try {
        if ($Single) {
            Sync-KoiInventory $client $inventory $Directory
            return
        }
        while ($true) {
            try { Watch-KoiAlias $client $inventory $Directory }
            catch { Start-Sleep -Seconds 5 }
        }
    } finally { $client.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') { Start-KoiAlias $PSScriptRoot $Once.IsPresent }

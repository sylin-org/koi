# Verified OpenSSH aliases on Windows

One per-user watcher follows the verified Certmesh identities in an existing OpenSSH inventory. The Windows logon task `KoiSshAlias` runs without elevation. It subscribes to the local Koi event stream before reconciling the initial snapshot, and takes a new snapshot on machine or link changes and on reconnect. Ordinary activity and unchanged snapshots leave the files untouched.

## Import verified hosts

[Import-KoiSshAliases.ps1](Import-KoiSshAliases.ps1) upgrades the original one-member profile or adds further verified entries to a fleet profile. It reads the active user's SSH configuration. The local Koi operator endpoint at `127.0.0.1:5641` must allow reading the roster, links and event stream.

1. Start with the existing watcher running and the managed include first in the SSH configuration. Arrange a quiet interval for SSH clients. Use an access-controlled directory outside version control for configuration backups.
2. Preview the import. Every new entry must already have a verified marker, a matching explicit stanza, an existing Ed25519 pin, and a verified remote on a joined, proven Koi link. The importer inspects the effective configuration with `ssh -G`. It confirms a fixed IPv4 address against the proven link. For a `.local` destination, it uses the existing strict SSH connection to read that host's local Koi machine ID with curl or wget. A dual-interface host may use different interfaces for SSH and Certmesh.
3. Use `-StaticAlias` to preserve deliberately unmanaged entries. Supply the same exclusions whenever importing more hosts. Any other unpaired entry blocks application. The importer never enrolls a newly discovered peer on its own.
4. Apply the reviewed migration. The importer pauses only the watcher, saves the configuration and trust records in the specified new directory, moves each identity pair under a stable file name and verifies both hashes. It replaces host pin labels while preserving the keys, checks the effective options of every original alias and resumes the watcher. Errors during activation trigger rollback. Keep the backup until the result is verified. The backup contains no private keys.

Example from Windows PowerShell in this directory, for a private backup parent supplied by the operator.

```powershell
$static = @('retired-example')
.\Import-KoiSshAliases.ps1 -StaticAlias $static
.\Import-KoiSshAliases.ps1 -StaticAlias $static -Apply -BackupDirectory $newBackupPath
```

The migration expects the strict inventory layout rendered in [Watch-KoiSshAlias.ps1](Watch-KoiSshAlias.ps1). It rejects unrecognized settings before they can be lost. Other host patterns, wildcards and additional includes require manual review. For an already paired profile without a scheduled task, [Register-KoiSshAlias.ps1](Register-KoiSshAlias.ps1) starts the installed, reviewed watcher and registers it at logon.

## What changes after a rename

The first directive in the main configuration is `Include ~/.ssh/koi-ssh/alias.conf`. One generated include contains the active bindings. The version 2 manifest `koi-ssh/binding.json` pins the local machine ID and a list of remote IDs, accounts, destination policies, marker digests and optional alias overrides. Keep this private. Each entry uses `koi-<full-machine-id>` for the host-key index in `lab/known_hosts` and the identity pair under `lab`. Keys stay in place across subsequent renames.

- Only a unique, verified member name with a matching joined, address-proven link can trigger a change. Fixed addresses remain fixed. A `.local` destination follows the verified member name. A custom alias is preserved at its original member name and restored if that name returns.
- Offline, unverified or stale entries retain their last pinned configuration. A name conflict, changed marker or manual alias blocks the affected rename. A modified managed include blocks replacement. SSH access control and host key verification remain independent of Koi membership.
- Affected inventory markers move temporarily out of `lab/*.verified` while the watcher atomically replaces the include. After an interruption, the committed include and marker hashes tell the watcher how to finish each move. The watcher never overwrites another marker.

## Verify or retire

Run [Test-KoiSshAlias.ps1](Test-KoiSshAlias.ps1) for offline multi-member fixtures. For a live check, inspect `Get-ScheduledTask KoiSshAlias`, `ssh -G <alias>` and the corresponding marker. A read-only SSH command over the existing pin confirms login. To reconcile manually, stop the watcher, run the installed `Watch-KoiSshAlias.ps1 -Once`, then restart the task.

To retire tracking, stop and unregister the user task. The last verified include remains usable as a static configuration. Keep it referenced until equivalent verified stanzas are in place.

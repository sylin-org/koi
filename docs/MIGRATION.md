# Moving to Koi 2.0

Identify the installed CLI with `koi --version` and the running daemon with `koi status`. For older tools which lack these commands, inspect the service executable. Check for more than one CLI using `type -a koi` or `Get-Command koi -All`. Record the executable, service arguments, data path, CA fingerprint and managed suffix before making changes.

## Legacy 0.x through 1.0 release candidates

The old public releases and the later four-crate development series used overlapping version ranges. Check the source revision and data layout. If in doubt, treat the installation as legacy.

1. Keep the old executable, its installer and a restorable host snapshot. Inventory services, labels, routes, trust anchors, firewall rules, DNS and consuming applications. Save private material offline with restricted access.
2. Try 2.0 on clean hosts with a distinct test suffix first. Recreate the space, access policy, service mappings and consumers. There is no supported automatic import of legacy journals, CA keys or embedded client state. Keep the old service isolated when switching over.
3. Retire legacy services with their matching removal tools. Verify old trust by fingerprint before removal. Never remove a CA on the basis of its display name alone. Re-enroll clients that trusted the old CA. Preserve the original system until the replacement passes acceptance.
4. The legacy `koi-embedded`, `koi-client` and per-feature crates have no drop-in replacements. Use the standalone service, `koi-wire` or HTTP/SSE contracts at the same tested revision. Recheck paths and projection permissions. Use the KOI/2 local handoff when a consumer needs an authenticated machine. Plain HTTPS alone does not grant that identity.

## Rebuilt four-crate development spaces

Upgrade all keepers and members in one planned window. Peer protocol v2 requires TLS 1.3 and `koi-peer/2`. Older plaintext nodes cannot sync. Keep a working keeper, freeze admissions and authority changes, and preserve the private data directory. Compare the roster revision, local identity, duties and joined peer links separately. Do not rejoin a machine just because a link is temporarily unavailable. Test a peer's HTTPS route in both directions before resuming changes.

## Choose one executable owner

- On Linux with systemd (including OSTree), OpenRC or runit, a native package can provide `/usr/bin/koi`. Run that exact executable for the machine install. The generated service runs the package directly. After a package upgrade, restart it using the native manager (`sudo systemctl restart koi`, `sudo rc-service koi restart` or `sudo sv restart /var/service/koi`) and compare CLI and daemon revisions. Removing the package alone leaves service and trust configuration behind.
- The standalone installer copies to `/usr/local/bin/koi` on standard Linux. Run the new executable from a separate verified staging directory with the original flags. Windows uses `C:\Program Files\Koi\koi.exe`. Replacing a portable CLI or Scoop shim alone does not replace the Windows task executable.
- If both Linux paths exist, stop and review which one the unit uses. Back up state, stop the old service, preserve the verified standalone binary outside PATH or remove the package with its manager as appropriate, then install from the chosen source. Never overwrite an unrelated executable. On OSTree, use the active layered RPM after activation and verify the effective systemd command, including any local overrides. Declaratively managed hosts need their own deployment procedure.

### Existing installations without receipts

Koi refuses to replace an unrecorded standalone destination or file registration. A modified recorded file also blocks ordinary removal. Confirm the service name, arguments, publisher or digest, data path and native owner independently. Stop and disable the verified old service with the native manager. Move only verified legacy Koi files out of the registration and standalone paths before installing again. Leave package files under package control. Preserve state, keys, credentials, trust receipts and any operator customizations. Do not manufacture digest files or clear a mismatched receipt to force an upgrade.

Review the new preview with elevation and the original options, then apply. Verify the native service and daemon status. The Windows task must have a recognized Koi command. Check older firewall allowances manually if they predate managed labels or zone receipts. A failed uninstall can leave resources behind. Resolve the reported conflict and retry with the same scope and suffix.

## Rollback

Quiesce writes before taking a private snapshot. Save the old binary, unit or task, wrapping credentials and state together. Do not enable sealing and upgrade a production fleet in the same step. A pre-sealing binary cannot read a sealed journal. On failure stop the new service, restore the previous compatible installation and verify identity, routes and TLS. Restoring old authority state can undo revocations or approvals. Keep a stale keeper isolated until its authority is reconciled. Do not restore an earlier journal over newer membership changes. Use **OPERATIONS.md** for lost authority.

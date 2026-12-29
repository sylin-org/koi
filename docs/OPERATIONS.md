# Operating Koi 2.0

## Verify before installation

For a signed distribution, put `CHECKSUMS.txt`, its detached `CHECKSUMS.txt.sig` and only the assets you need in a new directory. Obtain the verifier and signers file independently. Confirm the release key fingerprint with the operator over a separate trusted channel. A key supplied only by the download is insufficient. Rehearsals have no production signature.

With Python 3.11+ and OpenSSH supporting `ssh-keygen -Y`:

```sh
python3 -B packaging/verify.py /media/release /trusted/koi-allowed-signers
```

The verifier checks the exact manifest bytes, requires the `koi-release` identity and `koi-release-v1` namespace, and hashes each supplied asset. Check the intended version and platform too. An authentic older version can still be replayed. Tagged releases also publish GitHub SLSA Build Level 3 provenance attestations (`gh attestation verify <asset> --owner sylin-org`), and release archives are built deterministically from `SOURCE_DATE_EPOCH`. Windows Authenticode and macOS Developer ID are separate checks. Skip installation if required signatures or verification inputs are missing.

## Standard and hardened machine services

| Choice | Result |
| --- | --- |
| `install --machine` | Local Operator access by default. Only for a host where all such callers are trusted. |
| `install --machine --require-token` | Require a rotating bearer for the Operator API. |
| `install --machine --seal-keys` | Protect the journal at rest with an OS credential. |
| `install --machine --hardened` | Both protections, without relaxed onboarding. Enroll an authenticator separately. |

These protection flags are for the Windows task and systemd machine installers. Check systemd credential support before opting in. Unsupported sealing fails rather than writing an unprotected journal. The service profile is independent of OS user accounts. It grants no application Mesh privileges.

Preview the exact options first. Run the apply step from a staged binary or the package executable as Administrator or root.

```sh
./koi install --machine --hardened
sudo ./koi install --machine --hardened --apply
sudo env KOI_DATA_DIR=/var/lib/koi /usr/local/bin/koi status
```

For native packages substitute `/usr/bin/koi`. Windows administrators can set `$env:KOI_DATA_DIR = 'C:\ProgramData\Koi'` in their elevated shell. The CLI uses the matching numeric loopback listener. For the Operator UI open `http://127.0.0.1:5641/ui` locally and unlock with the contents of `operator-127.0.0.1-5641.token` from the private data directory. Never put that value in a URL, ticket or command argument. Every daemon start rotates it. Review integration access before enabling this profile. An existing client using the unauthenticated Operator API needs a trusted way to read the current token.

Service registration can finish before the listener is ready. Allow a short startup interval and retry a refused connection. After a restart, check that unauthenticated `GET /v1/status` fails and the authorized CLI succeeds. Inspect the key sealing field and filesystem permissions. The `require-operator-token` marker persists on reinstall. Omitting flags does not remove a marker or an existing sealing credential. Never discard the OS key to switch modes. For a deliberate token reset, stop the service, back up the directory privately and review the unit or task. Remove only that marker and the stale Operator token, reinstall with your intended flags and verify the effective access policy. Keep OS-backed sealing intact.

## Operator and application policy

Keep the recovery sheet offline. On a signing machine select **Settings → Trust & recovery → Set up authenticator**. Scan and confirm privately. Verify a reviewed action requires a fresh code. Enrollment remains optional and belongs to the operator. Koi supplies machine identity on the authenticated member path. Applications decide permissions. Ordinary HTTPS callers can reach a mapped service without a machine proof. Read **SECURITY.md** before exposing an upstream or running untrusted containers.

## Recovery and removal

1. Before a change record the running revision, service settings, existing trust fingerprints, DNS and firewall state. Quiesce changes. While the service is stopped, make a restricted backup of the entire data directory and retain the matching binary and original OS credential context. A sealed journal alone is not a portable backup. Store recovery words separately.
2. If the keeper is lost, isolate it. On a remaining trusted machine use Trust & recovery with the saved words. Check the new epoch and keeper/operator duties, restart and confirm they persist. Compare `koi ask machines` and `koi ask links` independently. Recovery cannot recreate a lost Web Root private key. Keep the former keeper offline until its authority is reconciled. If the sheet leaked, start a clean space and replace trust.
3. For a planned retirement remove the member on a remaining operator first. On the retiring machine preview `koi uninstall --machine`, then run `koi uninstall --machine --apply` elevated. The stopped service needs no API connection. Koi reads `certs/managed-dns` and staged `certs/koi-web-root-*.crt` under the machine data directory. Supply `--suffix` only to select an explicit suffix. Check the exit status, retained resources, failures, listeners, service registration, firewall, trust fingerprint, resolver and managed hosts entries against your baseline. Review private retained state before disposal. Remove a native package with its manager only after removing the service. Delete a standalone executable only after verifying its identity and path. Uninstallation cannot revoke CA trust on other devices.

## Declarative drop-in routes, observability, and systemd integration

- **Declarative static drop-ins:** Place regular (non-symlink, `<= 64 KiB`) `.json`, `.conf`, or `.toml` files under `<data_dir>/routes.d/` (for example `name = "grafana"`, `port = 3000`, `exposure = "lan"`, optional `scheme = "h2"` for per-SNI HTTP/2 ALPN passthrough). Koi watches up to 128 matching files under owner `dropin`. Invalid or unreadable declarations lose their offers. Valid entries from a partial scan remain visible with unavailable coverage. A failed directory scan withdraws the inventory with unavailable coverage. Koi retries after 15 seconds or on a new notification.
- **Observability & supervisor heartbeats:** Scrape `GET /metrics` for OpenMetrics counters alongside `GET /v1/status` JSON counters. On Unix systems with `$NOTIFY_SOCKET` / `$WATCHDOG_USEC`, Koi emits `READY=1`, periodic `WATCHDOG=1`, and `STOPPING=1` notifications and shares a 12-second shutdown deadline across listeners, watchers, membership and networking. Check logs for timed-out owners. Generated systemd and NixOS units set `MALLOC_ARENA_MAX=2` and `TimeoutStopSec=15`.
- Authenticated `koi-peer/2` links carry route announcements and withdrawals across subnets without mDNS. The daemon requires mutual roster membership and hybrid post-quantum key exchange on `koi-mesh/2` for `koi call` and `koi tunnel`. Signed tag ACL evaluation (`MeshAclPolicy`) and M-of-N keeper quorum signatures are library primitives in `koi-roster`. Daemon connections and governance do not enforce these policies.
- Delegation and reclaim authenticate the expected keeper. The recipient stages a fresh local ML-DSA-65 key and co-signs the next roster. The holder commits that roster and clears its old key in one journal update before distributing the proof. A lost reply can delay activation until sync. Check both machines before retrying and use the offline recovery sheet if the new holder is unreachable.
- Keep a keeper reachable for automatic 24-hour renewal of 48-hour machine authorities. Signed roster removal closes authenticated `koi-peer/2` and `koi-mesh/2` connections as soon as a node adopts the removal. Browsers do not verify the roster. A removed member can still use its name-constrained machine authority until expiry, at most 48 hours from issuance. Older certificates retain their original expiry. A compromised keeper with the suffix signing key requires replacement of the trusted CA.
- Use `koi recover --words-file sheet.txt --rotate-recovery` only when replacing recovery material. Save the returned 24 words offline. Peers adopting the checkpoint reject the previous sheet.
- **Post-quantum transport & compliance visibility:** Koi-to-Koi links (`koi-peer/2`, `koi-mesh/2`) enforce hybrid ML-KEM key exchange (`X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`) with zero classical downgrade, while local HTTPS rotates certificates atomically in memory without dropping connections and prefers hybrid ML-KEM with graceful classical fallback for older clients. Inspect live posture via **Network → Quantum & CBOM**, `koi explain --check`, `GET /metrics` (`koi_tls_handshakes_total{kx=...}`), `GET /v1/crypto/posture`, or export a CycloneDX 1.6 CBOM from `GET /v1/crypto/cbom`.

## Phase 3 DNS verification checklist

Use disposable enrolled members running the candidate build. Record `koi --version`, the installed arguments and the initial DNS, hosts and trust state. Use one daemon per data directory, under its original OS identity. The foreground examples assume default, unsealed lab installs with a loopback Operator API. For a sealed service retain its service account, runtime directory and protection flags and vary only the indicated arguments. Stop the normal instance cleanly before each foreground test. Keep a second terminal open for probes. Replace sample names with verified peer routes.

### 1. Windows NRPT and browser secure DNS

In elevated PowerShell on a test member, launch the candidate with NRPT alone. Repeat with `auto` as a control. Use an already enrolled directory accessible to this account.

```powershell
koi serve --data-dir "$env:ProgramData\Koi" --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:53 --auto-system-trust --os-dns native
```

In the second terminal choose a verified remote HTTPS route and check the three independent resolution paths.

```powershell
$i = Invoke-RestMethod http://127.0.0.1:5641/v1/certmesh/https-info
$i.system_trust
$i.mesh_routes | Format-Table fqdn,address,port
$Name = Read-Host 'Remote FQDN from the table'
Get-DnsClientNrptRule | Where-Object Comment -eq "koi-managed:$($i.suffix)"
Select-String -LiteralPath "$env:SystemRoot\System32\drivers\etc\hosts" -SimpleMatch "# BEGIN KOI-MANAGED ($($i.suffix))"
Resolve-DnsName $Name -Server 127.0.0.1 -Type A -DnsOnly -NoHostsFile
Resolve-DnsName $Name -Type A -DnsOnly -NoHostsFile
[System.Net.Dns]::GetHostAddresses($Name)
koi explain --check $Name
curl.exe --head "https://$Name/"
```

Expect `nrpt` and no fence in native mode, then `nrpt+hosts` and a fence in auto. Confirm a successful certificate check without a curl bypass. In fresh disposable browser profiles, test both Chrome and Edge with Secure DNS disabled, automatic, and a specific provider permitted by lab policy. Use synthetic names when a third-party provider could see the query. Repeat the commands below for each setting, configure it inside the new profile, then open the target URL in that profile.

```powershell
$Trial = Join-Path $env:TEMP ("koi-browser-" + [guid]::NewGuid())
Start-Process chrome.exe -ArgumentList "--user-data-dir=`"$Trial-chrome`"","chrome://settings/security"
Start-Process msedge.exe -ArgumentList "--user-data-dir=`"$Trial-edge`"","edge://settings/privacy"
"https://$Name/"
```

Record browser version, effective policy, remote address from DevTools, TLS status and exact failure for each combination. Repeat after a rename with a fresh profile. Verify the new name works and the old one stops resolving after cache expiry. Close the test profiles and remove only those trial directories. Retain Windows auto fallback until the matrix supports a change.

### 2. FreeBSD local_unbound

On a FreeBSD test machine with local_unbound active and used by libc, start the candidate as root. The default Unix machine bind is `127.0.0.1:5354`.

```sh
koi serve --data-dir /var/db/koi --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --dns-bind 127.0.0.1:5354 --auto-system-trust --os-dns auto
```

```sh
suffix=internal
name=koi.peer.internal
service local_unbound onestatus
service local_unbound configtest
sockstat -46l | grep -E ':(53|5354)[[:space:]]'
cat "/var/unbound/conf.d/koi-$suffix.conf"
drill -p 5354 @127.0.0.1 "$name" A
drill @127.0.0.1 "$name" A
getent hosts "$name"
grep -F "# BEGIN KOI-MANAGED ($suffix)" /etc/hosts
koi doctor --json
```

Expect `local_unbound`, a `stub-zone` at `127.0.0.1@5354`, `do-not-query-localhost: no`, and suffix-scoped `domain-insecure` and `private-domain` entries. Both queries and libc should return the verified private IP. The fence search should return no matches. Check an unrelated known-good name through the normal resolver as a control.

### 3. Linux global server competition

Select a test host with active systemd-resolved and an existing non-Koi global `DNS=` server. Avoid modifying administrator DNS settings just to trigger this case. Start the installed candidate with its default machine arguments.

```sh
suffix=internal
name=koi.peer.internal
systemctl is-active systemd-resolved
systemd-analyze cat-config systemd/resolved.conf
resolvectl status
dig +short @127.0.0.1 -p 5354 "$name" A
getent ahostsv4 "$name"
grep -F "# BEGIN KOI-MANAGED ($suffix)" /etc/hosts
curl -fsS http://127.0.0.1:5641/v1/certmesh/https-info | jq .system_trust
koi doctor --json
```

Expect an explicit competing-server warning, an ephemeral hosts fence and the proven IP. Check that any previous Koi drop-in has been removed and the administrator's upstream file is intact. Compare with a clean resolved host. It should report `systemd-resolved`, show `DNS=127.0.0.1:5354` and `Domains=~internal` in `/etc/systemd/resolved.conf.d/koi-internal.conf` and have no fence. Map and withdraw a disposable route. Verify the drop-in modification time and resolver service start time stay fixed.

```sh
stat "/etc/systemd/resolved.conf.d/koi-$suffix.conf"
systemctl show systemd-resolved -p ActiveEnterTimestamp
koi ask dns_records
```

### 4. Headless Ring 0 and offline catch-up

On an enrolled Linux test member with a known peer address and a compatible remote S² member endpoint, use an elevated foreground instance with its usual IPC runtime. Omit `--dns-bind`. Start with no legacy Koi fence. Record `sha256sum /etc/hosts` before and after.

```sh
koi serve --data-dir /var/lib/koi --peer-bind 0.0.0.0:5642 --pond-bind 0.0.0.0:5643 --tls-bind 0.0.0.0:443 --no-mdns --os-dns off --auto-system-trust
```

```sh
koi ask machines
koi ask links
koi ask dns_records
koi doctor --json
ss -lntu | grep -E ':(53|5354)[[:space:]]'
sha256sum /etc/hosts
curl -fsS http://127.0.0.1:5641/v1/certmesh/https-info | jq '{system_trust,mesh_routes}'
```

Expect a joined, address-proven link, no Koi DNS socket and method `off`. Separate any Web Root warning from OS DNS. Copy the remote S² FQDN from `mesh_routes` and record the corresponding public machine key ID from `koi ask machines`. Use Koi's [member transport](design/automatic-member-routes.md) for a read-only request. Replace `/` with a known read-only endpoint if the application does not handle HEAD on its root.

```sh
printf 'Remote S² FQDN: '
read -r fqdn
koi explain --check "$fqdn"
koi call "$fqdn" / -X HEAD
```

`koi explain --check` should explicitly skip system DNS. `koi call` selects a verified callable remote member through the local daemon and opens its authenticated channel. A successful browser request alone cannot establish that this path works.

Verify the receiver identifies the expected calling member. Record application authorization separately from transport success. Stop the caller, rename the target on a keeper, then restart the caller. Repeat the inventory and probe with the same public key and new FQDN. Expect proof catch-up, no stale old name and successful routing only after current link proof. With no reachable current peer, record the pending state. On stale or skewed roster evidence expect no remote DNS publication.

### 5. Lifecycle and restoration

On the disposable hosts-backed member, check the fence before and after a graceful stop. Expect no fence after exit, with the Web Root and any native rule intact. In a separate crash drill disconnect the peer, terminate the disposable daemon abruptly and restart it with automatic trust. Check the old IP disappears before any new proof arrives. Do not assume cleanup can run while the process is dead. On the designated retirement fixture only, stop the service, run `koi uninstall --machine --apply` without a suffix and verify removal from both receipt types. Compare unrelated lines, CA fingerprints and rules against the baseline. Restore original service arguments and start the usual instance on each remaining fixture. Record all differences before drawing conclusions.

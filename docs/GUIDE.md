# Koi CLI, installation, and troubleshooting guide

Start with `koi --help`. Use **Expose & Run** to publish an app, **Find & Connect** to reach one and **Diagnose** to check a failure. **Trust, Credentials & Service** includes `koi trust`, `koi cert`, `koi ssh`, `koi auth`, `koi mcp` and service management. Existing scripts can use the earlier command names.

For a server that reads PEM files, [keep its certificate current](#keep-a-certificate-current). If HTTPS names stop working after an OS update, [check system trust and DNS](#repair-system-trust-and-dns).

For task-focused walkthroughs, see [docs/LOCAL-DEV.md](LOCAL-DEV.md) (single-machine dev and MCP), [docs/HOMELAB.md](HOMELAB.md) (multi-machine LAN, phones, Pi-hole/Caddy/Tailscale), [docs/SECURITY-FEATURES.md](SECURITY-FEATURES.md) (post-quantum transport, CycloneDX 1.6 CBOM, local ACME v2/ARI, OpenSSH CA, DoH, and L4 mesh), and [docs/API.md](API.md) (HTTP/SSE, `linqr`, and MCP wire schemas).

Before tagging a release, run the [disconnected two-machine drill](analysis/disconnected-release-drill.md). Its automated counterpart needs only cached dependencies and loopback networking.

## Testing a client offline

Use [the v1 specification and fixture guide](spec/README.md) with the matching Koi revision. Run `cargo test -p koi-daemon --locked --test contract_conformance` for the reference behavior. The runner creates temporary listeners and state. Run mutation fixtures only in a disposable test environment.

## Upgrading to peer protocol v2

Plan a coordinated upgrade of all joined machines, including keepers. Keep state directories intact. Stop membership changes until both ends support TLS 1.3 and `koi-peer/2` on the existing peer port. Older plaintext nodes cannot exchange invites, rosters or keys with updated nodes. Check both link status and the adopted roster after restarting. Rejoining or regenerating identities is unnecessary. Ordinary HTTPS, member application routes and local HTTP APIs retain their own protocols.

## Machine installation profiles

See the [operator guide](OPERATIONS.md) for standard, token-only and hardened installations and the [migration guide](MIGRATION.md) for native package ownership. On mutable Linux with systemd, OpenRC or runit, installing from `/usr/bin/koi` pins that package path in the service definition. The standalone paths below refer to archive installs. Guix requires a declarative system package and Shepherd service. The generic Linux installer does not provision Guix.

## Optional Operator token

To restrict local API access, set `KOI_DATA_DIR` to a private directory in the daemon and CLI environments. Start `koi serve --require-token`. Alternatively pass `--data-dir <private-dir>` to the daemon and set `KOI_DATA_DIR` for CLI calls. The default mode needs neither a token nor a login.

1. Use `koi status` or `koi routes`. The CLI reads the matching token file automatically for a numeric loopback HTTP URL with an explicit port. For a custom port, use `koi --url http://127.0.0.1:8765 status`. A hostname, remote IP or URL with a path gets no automatic credential.
2. Open `http://127.0.0.1:5641/ui` locally. Paste the contents of `operator-127.0.0.1-5641.token` in the unlock dialog. The filename uses the bound socket address with each colon replaced by a hyphen. Use a private directory with restricted permissions, especially on Windows. Keep the token out of URLs, scripts and logs.
3. Reload and unlock after a restart. The UI keeps the token in tab memory only. Existing integrations using the Operator API will need the fresh token too. The scoped Workload listener and read-only Pond retain their roles. Pond shows public route updates without internal sockets or operator activity.

Check the uninstall exit status. Review `[kept]` entries. A `[failed]` operation leaves a partial installation and returns a nonzero exit status. Windows records the exact DER certificate SHA-256 under `SOFTWARE\Koi\WebRoots\<suffix>` in HKLM or HKCU. For an older install without a receipt, compare the trusted certificate fingerprint manually before removing it. Per-user installation needs an absolute `HOME` on Unix or `LOCALAPPDATA` on Windows.

## 1. Installation scopes (ADR-049)

Koi runs as a single binary in three scopes:

| Mode | Command | Privileges | Listeners & capabilities |
| :--- | :--- | :--- | :--- |
| Foreground | `koi serve` | None (or elevated) | Loopback HTTP/SSE (`127.0.0.1:5641`), mDNS, OCI discovery. Ephemeral unless `--data-dir` is passed. Certmesh is disabled when unprivileged per ADR-049. Interactive runs open the existing UI if Koi already owns `--bind`. |
| Per-user service | `koi install --apply` | None | Background logon service (`KoiUser` on Windows; `systemd --user` on Linux; manual command on OpenRC/runit/FreeBSD) with `--no-certmesh` and per-user `--data-dir`: local discovery, OCI watcher, `koi explain`, MCP, and Operator UI on `127.0.0.1:5641` only. No Certmesh, TLS front-door, port-53 DNS, firewall edits, or OS trust-store changes. |
| Whole-machine service | `koi install --machine --apply` | Admin / `sudo` | OS boot service passing `--bind 127.0.0.1:5641`, `--peer-bind 0.0.0.0:5642`, `--pond-bind 0.0.0.0:5643`, `--tls-bind 0.0.0.0:443`, `--dns-bind 127.0.0.1:5354` (Windows `127.0.0.1:53`), `--data-dir <machine-dir>`, `--auto-system-trust`, and (if `--relaxed`) `--onboarding relaxed`. Opens `5642/tcp`, `443/tcp`, `5353/udp` in supported firewalls. |

### Platform support and maturity matrix

Koi isolates OS behavior behind `PlatformAdapter` implementations:

| Adapter | Status | Machine service & account | Binary & machine `--data-dir` | Per-user `--data-dir` | Web Root CA | Split-DNS | Firewall automation | Daemon logs |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `windows` | Supported (live-verified: Windows 11) | Task Scheduler `Koi` (`SYSTEM`) | `C:\Program Files\Koi\koi.exe`, `C:\ProgramData\Koi` | `%LOCALAPPDATA%\Koi\data` (Task `KoiUser`) | `LocalMachine\Root` (Windows certificate store API) | NRPT + fenced `hosts` | Windows Firewall (Private profile: `5642/tcp`, `443/tcp`, `5353/udp`) | `koi logs` in the service data directory |
| `linux-default` | Supported (live-verified: Debian, Ubuntu 24.04.5 LTS, Pop!_OS 24.04, CachyOS/Arch) | `systemd` `/etc/systemd/system/koi.service` (`root`, `CAP_NET_BIND_SERVICE`) | `/usr/local/bin/koi`, `/var/lib/koi` | `~/.local/share/koi` (`systemd --user`) | Debian/Arch/RHEL CA stores | `systemd-resolved` drop-in or ephemeral hosts | Global `ufw`, `firewalld`, or `nftables` (`5642/tcp`, `443/tcp`, `5353/udp`); interface/zone-scoped `5641/tcp` on container bridges | `journalctl -u koi.service` |
| `linux-immutable` | Supported (live-verified: Bluefin 44 OSTree/SELinux) | `systemd` (`root`) + `restorecon -F` | First writable of `/usr/local/bin/koi`, `/opt/koi/bin/koi`, `/var/lib/koi/bin/koi`; `/var/lib/koi` | `~/.local/share/koi` (`systemd --user`) | Inherited + SELinux relabel | `systemd-resolved` or ephemeral hosts | Inherited (`ufw`/`firewalld`/`nftables`) | `journalctl -u koi.service` |
| `linux-openrc` | Experimental (live-verified: Alpine 3.21 musl) | `/etc/init.d/koi` (`supervise-daemon`, `root`) | `/usr/local/bin/koi`, `/var/lib/koi` | `~/.local/share/koi` (manual start) | `update-ca-certificates` | Fenced `/etc/hosts` | Inherited (`ufw`/`firewalld`/`nftables`) | `/var/log/koi.log` |
| `linux-runit` | Experimental (live-verified: Void Linux musl) | `/etc/sv/koi/run` (`/var/service/koi`, `root`) | `/usr/local/bin/koi`, `/var/lib/koi` | `~/.local/share/koi` (manual start) | `update-ca-certificates` | Fenced `/etc/hosts` | Inherited (`ufw`/`firewalld`/`nftables`) | Supervisor stdout/stderr (`exec 2>&1`) |
| `linux-nixos` | Experimental ([NixOS 26.11 pilot](analysis/2026-12-23/nixos-hosts.md#nixos-2611-pilot)) | Declarative `/etc/nixos/koi.nix` (`systemd`, `root`) | `/var/lib/koi/bin/koi`, `/var/lib/koi` | `~/.local/share/koi` (`systemd --user`) | System CA bundle plus a managed runtime root | [Declarative resolved integration](#nixos-hosts-activation) | Declarative global `networking.firewall` | `journalctl -u koi.service` |
| `freebsd` | Experimental (live-verified: FreeBSD 15.2-RELEASE) | `/usr/local/etc/rc.d/koi` (`daemon(8)`, `root`) | `/usr/local/bin/koi`, `/var/db/koi` | `~/.local/share/koi` (manual start) | `/usr/local/share/certs` + `certctl rehash` | `local_unbound` stub zone or ephemeral hosts | Detection only (`pf`/`ipfw`); manual rules required | `/var/log/koi.log` |
| `macos` | Physical drill pending | launchd LaunchDaemon as root | `/Library/Application Support/koi/bin/koi` under `/Library/Application Support/koi` | `~/Library/Application Support/koi` | System or login Keychain | `/etc/resolver/<suffix>` | Manual | `launchctl print` |

### macOS launchd

Run `koi install --user` for a preview and `koi install --user --apply` as the logged-in desktop user for a LaunchAgent. This is the default scope. Use `sudo koi install --machine --apply` for a LaunchDaemon. Run one scope at a time. Koi installs its service copy under the corresponding Application Support directory and keeps the original CLI in place.

- Inspect `launchctl print gui/$(id -u)/org.sylin.koi.user` or `sudo launchctl print system/org.sylin.koi`. The plists live under `~/Library/LaunchAgents` and `/Library/LaunchDaemons` respectively.
- Run `koi uninstall --user --apply` or `sudo koi uninstall --machine --apply` with the actual space suffix. State and identities remain. Use `--suffix` in the matching scope to remove the tracked Keychain trust. Login Keychain operations may require user interaction.
- Koi preserves a modified service file or executable. It leaves pre-existing DNS files and certificates without an ownership receipt alone. Review any warning, including an old unmarked resolver file, before manual cleanup or switching roots.

With Certmesh disabled, `--pond-bind 127.0.0.1:0` explicitly requests a
local read-only preview on an OS-assigned port. Koi prints the URL. This
mode never opens a non-loopback Pond or arms the TLS front door.

Firewall note: whole-machine install opens `5642/tcp`, `443/tcp`, and `5353/udp`. It does not open `5643/tcp` (Pond) or the loopback DNS listener (5354 on Unix, 53 on Windows). On Linux hosts with no active firewall, `0.0.0.0:5643` is reachable on the LAN; see [SECURITY.md](../SECURITY.md).

### Durable state, ephemeral mode, and transactional routes

- Durable mode (`--data-dir <DIR>`): Persists `certmesh.journal.json`, `dns_records.json`, `views.json`, and `routes.json` as versioned, SHA-256 checksummed JSON envelopes written via temp file, `sync_all()`, and atomic replace. Schema zero, future versions, corrupt files and envelopes above 16 MiB fail closed. A missing file with a legacy `.<filename>.<nonce>.bak` also stops startup. Preserve all copies and restore the last verified backup while Koi is stopped.
- The daemon also persists JWT signing state in `jwt_svid.json`, ACME account and order state in `acme_state.json` and scoped token metadata and digests in `workload_tokens.json`. Protect the whole directory.
- Ephemeral mode (no `--data-dir`): Keeps all state in memory and resets on restart (used for tests and disposable foreground runs).
- Transactional mutations: When `--data-dir` is configured, operator route mutations (`PUT /v1/routes`, `DELETE /v1/routes/{prefix}`), durable DNS mutations (`PUT /v1/dns/records`), and saved views (`PUT/DELETE /v1/views`) serialize and persist to disk before updating in-memory state or advancing revisions. Validation failures return `400 Bad Request`; persistence I/O failures return `500 Internal Server Error` and leave authoritative state unchanged.
- Route generation invalidation: Updating a mapped route's upstream, `--path`, or `--loopback-only` flag advances its projected `operator-route` offer generation, immediately invalidating prior readiness evidence until a fresh health check passes.

### Uninstalling

```bash
# Dry-run preview
koi uninstall --machine

# Remove service, firewall rules, Web Root CA, and split-DNS/hosts entries
koi uninstall --machine --apply
```

### Clean Windows reinstall after operator handoff

For a complete reset of a standard machine install, first delegate operator authority to another keeper and verify it there. From the repository root run `packaging\clean-install.ps1 -Binary <release-exe>` for a preview. Use a separately verified release outside the installed directory. The script stops on unexpected contents, redirected directories or missing delegation.

In Administrator PowerShell repeat the preview command with `-Apply -Sha256 <verified-executable-digest>`. This removes the managed task, DNS rule and root, erases local identity, routes and logs, then installs the new executable. An ordinary upgrade does not require a reset. Retire the old member through the active operator. Join with a new invitation, check the pairing code and machine key, then verify trust and restore the intended duties before returning operator authority.

## 2. CLI reference

All client commands accept the global flag `--url <URL>` (or `KOI_URL` env var), defaulting to `http://127.0.0.1:5641`. Running `koi` with no subcommand runs `koi status`. The CLI validates web URLs, including browser destinations returned by the daemon. Use HTTP for direct API commands. Avoid credentials, spaces and shell metacharacters. Certificate import uses the daemon data directory when configured or a private temporary directory for an ephemeral import.

### Daemon and service commands

- `koi serve [OPTIONS]`: Run Koi in the foreground:
  - `--bind <ADDR>` (default `127.0.0.1:5641`): Loopback HTTP/SSE API and Operator UI (`Role::Operator`). Never bind to `0.0.0.0`.
  - `--workload-bind <ADDR>`: Optional explicit `Role::Workload` HTTP/SSE listener for containers or bridges (on Linux, `docker0`, `podman0`, and `cni-podman0` are also auto-bound on `--bind`'s port unless `--no-oci` is set).
  - `--strict-workload-tokens` requires scoped bearers on Workload API listeners. `--require-token` protects the Operator API separately.
  - `--no-log-file` disables the rotating file when a data directory is configured.
  - `--peer-bind <ADDR>` (default `127.0.0.1:5642`; whole-machine install passes `0.0.0.0:5642`): Certmesh peer TCP listener.
  - `--pond-bind <ADDR>` (default off; whole-machine install passes `0.0.0.0:5643`): Read-only LAN Pond HTTP listener (`Role::PondReadOnly`).
  - `--tls-bind <ADDR>` (default off; whole-machine install passes `0.0.0.0:443`): TLS 1.3 SNI front-door (binds lazily after a space is founded/joined; degrades gracefully if already in use).
  - `--lan-interface <NAME>` pins [LAN discovery](#choose-the-discovery-interface) to an OS interface and waits when it is unavailable.
  - `--dns-bind <ADDR>` enables UDP and TCP DNS. Direct `serve` has no listener by default. Machine installs pass `127.0.0.1:5354` on Unix and `127.0.0.1:53` on Windows.
  - `--os-dns <auto|native|hosts|off>` selects OS resolution independently of the listener. See [resolver policies](#repair-system-trust-and-dns).
  - `--dns-zone <SUFFIX>` (default `internal`): Local DNS suffix.
  - `--data-dir <DIR>`: Durable state directory (omit for ephemeral in-memory mode).
  - `--no-mdns`, `--no-oci`, `--no-certmesh`: Disable ambient mDNS, Docker/Podman OCI watcher, or Certmesh/TLS.
  - `--auto-system-trust` / `--no-auto-system-trust`: Enable or disable automatic OS Web Root CA and split-DNS when elevated (defaults to enabled when elevated unless `--no-certmesh` is set).
  - `--onboarding <ask|timed|relaxed>`: LAN onboarding posture while outside a space (defaults to `timed` on Linux/FreeBSD, `ask` on Windows/macOS).
- `koi install [--user|--machine] [--apply] [--relaxed] [--require-token] [--seal-keys] [--hardened] [--service-user <USER>]`: Preview or apply ADR-049 service installation (`--service-user` is preview-only for systemd machine installs and renders a least-privilege non-root Linux unit with `CAP_NET_BIND_SERVICE` and `--no-auto-system-trust`).
- `koi uninstall [--user|--machine] [--apply] [--suffix <SUFFIX>]`: Preview or remove service, firewall rules, Web Root CA, and split-DNS/hosts entries.
  - Koi verifies copied executables and file registrations separately. Uninstall keeps private data, package binaries and the executable on Windows and systemd. Review older or edited installations using the [migration instructions](MIGRATION.md#choose-one-executable-owner).
- `koi trust install [--user] [--replace] [--expect-sha256 <DER_SHA256>]`: Fetch the Web Root CA from `--url` and install it into the OS trust store. `--user` installs into `CurrentUser\Root` (Windows) or `login.keychain-db` (macOS) without elevation against an elevated/whole-machine daemon (unsupported on Linux, NixOS and FreeBSD).
- `koi launch`: Open the web console in your default browser (`https://koi.<machine>.<suffix>` once trusted, otherwise `http://127.0.0.1:5641/ui`).

### App companion commands

Use the local HTTP endpoint for companion commands. See the [environment contract](spec/app-env-contract.md) for the variables and [local examples](LOCAL-DEV.md) for shell setup.

| Task | Command |
| --- | --- |
| Start a server that reads `HOST` and `PORT` | `koi run api --auto-port --health /healthz --loopback-only -- node server.js` |
| Export settings and resolve one service | `koi env --format json --resolve api=API_URL` |
| Export system and Koi trust together | `koi trust bundle --out ./ca-bundle.pem` |
| Request a JWT-SVID | `koi auth mint worker --aud api --ttl 300 --json` |
| Keep a server certificate current | `koi cert sync api --out ./certs` |
| Request a local ACME key and chain once | `koi cert issue api --out ./certs --short-lived` |
| Sign a user public key | `koi ssh cert --user deploy --ttl 8h --pubkey ./id_ed25519.pub --out ./id_ed25519-cert.pub` |
| Send one verified member request | `koi call api.box /healthz -X GET -H 'Accept: application/json'` |
| Forward loopback TCP connections | `koi tunnel api.box.internal --listen 127.0.0.1:8081` |

For a fixed port, replace `--auto-port` with `--port 8080` and configure the child to bind that port. The wrapper returns the child’s exit status. `--no-koi-fallback` requires a reachable daemon. `--workload-token` supplies a temporary private token file and requests revocation on exit. The wrapper owns the full offer set for its name.

`call` accepts `-d BODY` and repeated `-H HEADER`. Both member commands resolve a prefix, `prefix.machine` or exact FQDN through verified inventory. The target must support [member IPC](design/automatic-member-routes.md). A plain HTTPS mapping alone is insufficient.

### Workload credentials

Give each publisher its own owner. To create a bearer with a one-hour lifetime, run the following as the local Operator in a private directory. Use a new file and give only the intended process access.

```sh
(umask 077 && set -C && koi auth token create --owner worker --ttl 3600 > worker.token)
koi auth token list
```

`--owner` prints the raw token once. The positional form `koi auth token create worker` prints JSON with grant metadata and the token. `--network-scope lan` further narrows the grant. Choose either `--ttl` in seconds or `--expires-at-ms` in Unix milliseconds. Omitting both creates a grant without an expiry. Revoke it with `koi auth token revoke <id>` using the ID from the list. A token file path is an app input. The app must read the bearer and send it to the intended Koi API.

### Keep a certificate current

Use `koi cert issue api --out ./certs` to issue a fresh key and chain on demand. Use `sync` under a process supervisor for unattended renewal. For example, on a systemd host with a service named `api`, grant the hook permission to reload that service.

```sh
koi cert sync api --out ./certs --reload-cmd "systemctl reload api"
```

Koi resolves a short name under the local machine and space. Configure the server to read `./certs/api.key` and `./certs/api.crt`. Keep the directory private and use one writer per name. Each file is replaced atomically, key first. The hook runs through the local shell only after both writes succeed, including the first issuance. Use a trusted command. A nonzero exit or a 60-second timeout fails the check. A pending receipt records the need to retry even when the pair is still current. Keep the same reload command on retries and make it safe to repeat.

Koi writes `api.pair.json` after checking the exported files. A reader requiring a consistent pair should read the manifest, load both files and check the SHA-256 digests against `certificate_sha256` and `key_sha256` before use. Retry if either differs. Reading two paths independently can span a rotation.

The default lifetime is 48 hours. Add `--short-lived` for up to 24 hours. The client checks the name, trust chain, validity and key. It rotates a missing or invalid pair and renews at the start of the local ACME renewal window. If renewal information is unavailable, it uses two-thirds of the certificate lifetime. Waits range from one minute to six hours. Stop the loop with Ctrl+C or SIGTERM on Unix.

For a scheduler, run `koi cert sync api --out ./certs --once`. One successful check exits with status zero, including when the pair is current. A failed check returns an error. In continuous mode a failed check retries after a minute.

### Repair system trust and DNS

Machine integration uses the actual bound loopback port. Existing service definitions keep their original arguments until updated. Check the service command line when upgrading.

| `koi serve --os-dns` | What Koi manages |
| --- | --- |
| `auto` (default) | Unix prefers systemd-resolved, macOS `/etc/resolver/<suffix>` or FreeBSD `local_unbound`. Without an available provider or compatible listener, Koi uses ephemeral hosts. Competing global `DNS=` entries on Linux trigger a warning and hosts fallback. Windows keeps NRPT plus ephemeral hosts pending the browser DoH drill. |
| `native` | Require a native provider and loopback listener. Windows requires port 53. Verify the rule before removing an old fence. Failure reports `retrying` and leaves the prior fence intact. |
| `hosts` | Remove Koi's native rule and use only an ephemeral hosts fence. |
| `off` | Disable OS DNS integration, remove prior Koi native rules and never inspect, write or watch hosts. Web Root trust, the in-memory zone and DoH remain independent. |

Only a hosts-backed method watches the file. A 60-second audit covers missed events. A failed write retries after 15 seconds. Koi preserves lines outside its exact markers. A clean shutdown strips the fence and retains machine trust and native delegation. After a crash the file can still contain old addresses until the next elevated automatic startup processes its receipts. Start the upgraded daemon in `auto` or `hosts` and stop it cleanly before switching an old hosts-based installation to `off`.

`koi uninstall --machine --apply` works offline. Without `--suffix` it uses `certs/managed-dns` and `certs/koi-web-root-*.crt` under the machine state directory to remove recorded resolver rules, hosts fences and Web Roots. Use `--suffix` for an explicit target.

Run `koi doctor` to inspect the active space. If `https_trust` warns about the Web Root or name resolution, run `sudo koi doctor --fix` on Unix or `koi doctor --fix` in Administrator PowerShell. Add `--json` for the checked status. Without elevation the CLI prints the command to run when the daemon reports drift.

Use a numeric loopback HTTP URL. The elevated daemon uses its own Web Root and current DNS records. With automatic trust off, manual repair requires a token-protected Operator listener. Set `KOI_DATA_DIR` for that listener in the elevated environment. A per-user installation has no space to repair.

If a different managed root already owns the suffix, verify the **new** certificate’s SHA-256 digest independently with a keeper. Hash its DER bytes, not the PEM file. Compare that digest with the repair hint before running the following command with machine administrator privileges.

```text
koi trust install --replace --expect-sha256 <verified-DER-SHA256>
koi doctor
```

A mismatch stops before the store changes. On Windows the installer verifies the new root in the selected store before removing the previously recorded Koi root. Test the machine’s HTTPS URL with the default system trust. A successful peer handshake alone does not verify browser trust.

### Declarative routes

With `--data-dir` set, save a JSON object or array in `routes.d` under that directory. `linqr-fs` triggers reconciliation on file changes. Set `"exposure":"local_only"` to restrict the route to loopback. Removing the declaration withdraws it. See the [drop-in example](spec/app-env-contract.md#tier-1--declarative).

### Local HTTPS route mapping

- `koi map <PREFIX> <UPSTREAM> [auto|secure|as-is] [--path <PATH>] [--loopback-only]` registers a publication. Use `koi routes` for the actual URLs and pending reasons.
  - **auto** (default, including existing mappings) proxies plaintext HTTP on the local network and also HTTPS through Certmesh when available. For example, `koi map photos 3000` on `studio` publishes `http://photos-studio.local/` and, with an active space, `https://photos.studio.internal/`. A port targets loopback. An explicit socket address can target a LAN service. HTTP offers no confidentiality or authentication. Use `secure` for sensitive apps.
  - **secure** requires HTTPS and waits for Certmesh. Koi never opens a plaintext route for this mapping.
  - **as-is** advertises an existing HTTP listener as an mDNS/DNS-SD `_http._tcp` service at `http://studio.local:3000/`. It requires a bare port, an app listening on the selected LAN interface, and a firewall that permits clients. Koi checks local TCP reachability periodically, withdraws unavailable services and leaves app bindings, access controls and TLS untouched. Unmapping removes discovery only.
  - Proxied HTTP uses port 80 (8080 for unprivileged operation) and tries the next port if occupied. `koi serve --http-bind 0.0.0.0:81` pins the listener. Include any nonstandard port in the browser URL. `--loopback-only` uses `<prefix>.localhost` and suppresses LAN advertisement. An mDNS-capable client on the same link can use a .local URL without joining a space. DNS-SD browsers discover ports, while ordinary browsers need the full URL.
- `koi unmap <PREFIX>` accepts one DNS label, up to 63 ASCII letters, digits and interior hyphens.
- `koi routes`: List all active `https://<prefix>.<machine>.<suffix>` routes (built-in `koi`, operator-mapped, and discovered HTTP offers).

### Query, watch, diagnose, and tools

- `koi status` reports the running daemon's version, source commit, build target, architecture and process instance alongside the API version, state revision, uptime, attention count and fact-table counts. The Status footer shows a short commit and About shows the full ID. Compare with `koi --version` for the CLI on your path. A local edit can produce different binaries from the same commit. Keep using release hashes to verify executable bytes.
- `koi doctor [--json] [--fix]`: Runs a built-in local and fleet diagnostic across daemon health, OS Web Root trust, split-DNS, post-quantum posture, joined vs. unreachable peer links, and attention items (exits non-zero if any critical check fails).
- `koi find [QUERY] [--kind all|https|mcp|ai|lan] [--limit N] [--json]`: Unified search across local/mesh HTTPS routes, containers, LAN endpoints, and AI/MCP services (backed directly by MCP `koi_find`).
- `koi cert posture [--cbom]`: Prints live post-quantum cryptographic posture JSON (`GET /v1/crypto/posture`) or exports a live CycloneDX 1.6 CBOM (`GET /v1/crypto/cbom`).
- `koi ssh config [--user <USER>] [--known-hosts-ca]`: Generates zero-TOFU OpenSSH host stanzas for all enrolled roster peers (with live proven IPs) or prints the `@cert-authority` known_hosts line for Koi's OpenSSH CA.
- The optional [Windows SSH alias watcher](../packaging/windows/README.md) follows verified Certmesh renames for a pre-paired OpenSSH inventory while retaining the existing host pins and client keys.
- `koi peer add <IP[:PORT]>`: Dials and authenticates a direct unicast PQ-only `koi-peer/2` link (default port `5642`) for routed VLAN, WireGuard, or Tailscale peers without L2 mDNS.
- `koi mcp config [--client generic|claude|cursor] [--http]`: Prints copy-paste MCP client configuration snippets for connecting AI coding agents to Koi (see [docs/MCP.md](MCP.md)).

#### Query examples

Use `koi ask <SOURCE> [QUERY...]` for a snapshot and `koi watch <SOURCE> [QUERY...]` for updates. CLI names use kebab case (`mdns-records`), while the [HTTP API](API.md) uses snake case (`mdns_records`).

```sh
koi ask endpoints where ready = false orderby service_name select service_name, port take 20
koi ask services groupby kind aggregate count
koi ask --mesh services count
koi watch endpoints where ready = true --format ndjson
```

By default, both commands retain coverage and revision. `ask --format` accepts `json`, `ndjson`, `cbor` or `cbor-seq`. `watch --format` accepts `ndjson` or `cbor-seq`. Explicit formats encode the result without the Koi coverage envelope. For simple filtered totals use `--output count`, `--output exists` or `--output count-services`. The last counts distinct service IDs on services or endpoints.

`--mesh` is available on `ask` only. It queries the local daemon and joined, callable peers over verified HTTPS. Check `failures` before treating a partial result as a fleet total. With an explicit output format the CLI writes failures to stderr. For incremental changes use [keyed HTTP watches](API.md#keyed-change-streams).

#### Diagnostics

- `koi explain <TARGET>` explains what Koi currently knows about a service, endpoint or HTTPS route. It sends no requests to the target.
  - An exact `endpoint_id` (such as `ep:docker:api:127.0.0.1:8081`) derives its verdict and next action from that endpoint alone, never substituting a healthy sibling.
  - An exact `service_id` (such as `svc:operator-route:route%3Agrafana`) aggregates all caller-visible endpoints of that service.
  - Display names matching multiple visible services return an explicit ambiguous diagnostic listing every candidate (noting `operator-route` HTTPS routing precedence if present).
  - A hostname such as `grafana.lab.internal` selects the exact local or remote HTTPS route and its endpoint. A bare hostname uses the configured port. An HTTPS URL defaults to 443 and any explicit port must match. For remote routes, compare the selected address with the recorded Koi DNS answers.
  - **Readiness unknown** means Koi lacks a fresh check. Discovery alone cannot establish reachability. Look for stale evidence or an explicit failed check in the steps.
  - Use `--json` for endpoint IDs and measured evidence timestamps. Check the resolver step for pending hosts or split DNS repairs. Failed updates retry after 15 seconds. Native settings are checked separately on link changes, on request and every six hours. Unscoped explanations include a Schannel warning when strict revocation checks cannot be satisfied.
- `koi explain --check https://demo.lab.internal`, the Operator UI **Check route** button and MCP `koi_explain` with `active_check: true` use one daemon check. Use a local daemon at a loopback IP such as `http://127.0.0.1:5641`. The selected route must use the local loopback front door or port 443 on the proven address of a joined peer. Each daemon starts at most one check per ten seconds and permits only one outstanding check. The CLI exits unsuccessfully on a failed diagnostic, including with `--json`.
  1. With `--os-dns off`, report the intentional skip and use the verified route directly. Otherwise compare the system resolver's answers with the address Koi selected. An empty answer or any mismatch stops the check before a connection to the target. Check the managed hosts block and local DNS overrides first.
  2. Connect to the selected address, verify the hostname against the Koi Web Root, and report the negotiated TLS 1.3 key-exchange group (for example, `post-quantum X25519MLKEM768`). Browser trust and Certmesh caller authentication remain untested.
  3. Send an unauthenticated `HEAD /` over HTTPS without following redirects. A 4xx shows that the server responded. A 5xx fails the check. Each network step has a two-second timeout. If the OS resolver remains blocked, further checks wait for the slot to free and return a busy error in the meantime.

  Prefer a bare hostname when copying from a browser. The CLI rejects credentials in HTTPS URLs and strips paths, queries and fragments before forwarding the target. Your shell may still record the original argument.
- `koi dns set <NAME> <RTYPE> <VALUE> [--ttl 60]`: Upsert an operator-owned durable DNS record (`A`, `AAAA`, or `TXT`) in Koi's local zone.
- `koi udp listen <PORT> [--bind 127.0.0.1] [--from <FILTER>]`: Print incoming UDP packets as JSON lines.
- `koi mcp serve [--scope <SCOPE>]`: Run the read-only MCP JSON-RPC 2.0 stdio proxy forwarding to `--url` / `KOI_URL` (`POST /v1/mcp`; optional `--scope` is sent as `x-koi-scope`).

Note: Certmesh ceremonies (founding a space, inviting, admitting, promoting co-keepers, renaming, removing, and recovery) are operated via the web UI (`koi launch`) or HTTP API (`POST /v1/certmesh/*` in [docs/API.md](API.md)); there are no Certmesh CLI subcommands.

### Keeping a space connected

Keep at least one keeper online. With the default 24-hour window a keeper signs a renewal every eight hours, even if the roster stays unchanged. A member that missed those renewals can catch up from a fresh peer during reconnect. A stale member cannot authorize member calls. Check the keeper, connectivity and system clocks before changing membership. A space with no keepers reports a warning and has no freshness deadline.

Keep the space pin separately from any staged Web Root CA. For new spaces the signed roster commits to the exact CA file. Preserve its line endings. The privileged stage verifier rejects a different CA even if its accompanying checksum matches. Older rosters remain readable. For an unsigned legacy CA, verify the existing local root independently before using the offline recovery ceremony to bind that root to the next epoch. Recovery changes operator authority. No standalone root rotation command is provided.

Koi pauses LAN invitation advertising and acceptance until it identifies the selected network. On Linux, FreeBSD and macOS, confirm the selected interface and gateway hardware address before choosing **Trust this network** on a known LAN. A private IP alone is insufficient. On Windows an initial Private or Domain profile permits onboarding. A saved gateway MAC can authorize the same network later, even with a Public profile. A missing gateway MAC cannot be saved.

Save the recovery sheet offline. Use a long, unique passphrase of at least eight characters for a new encrypted recovery card. Older cards remain readable. Upgrade recovery devices before relying on a new card. A blank passphrase exports an unencrypted token. After a burst of joins, wait a minute and retry any invitation that expired or left the queue. The creation dialog asks for three words or confirmation that the recovery card is saved. Invalid words stop creation. An invitation expires after 15 minutes or one successful batch. If two names would produce the same DNS label, change one before admitting the batch. Restoring a removed key during recovery lets the machine rejoin through admission.

If a machine disappears without closing its socket, allow up to three 30-second keepalive periods for its idle link to leave the joined state. Koi retries each peer independently. The wait starts at one second and doubles on unanswered calls or protocol violations up to one minute. A connection that lasts its current wait resets the delay. Discovery updates can supply a new address after a failed call. Persistent listener errors are retried with a 50 ms delay.

Delegation and reclaim authenticate the expected keeper. The recipient stages a fresh local ML-DSA-65 key and co-signs the next roster. The holder commits that roster and clears its old key in one journal update before distributing the proof. A lost reply can delay activation until sync. Check both machines before retrying and use the offline recovery sheet if the new holder is unreachable.

### Tear down a disposable space

Use `koi space teardown` only when retiring the whole space. It erases one
machine's Certmesh journal, even on the last operator or keeper. This includes
its identity, approvals, roster, history and signing keys. It removes Koi's
managed DNS and Web Root while keeping service registration and route files.
It cannot erase copies on other hosts, external trust stores or recovery sheets.

1. Inventory members and roles. Stop Koi on every member. Use an elevated
   shell with access to each local journal and its sealing credential.
2. Preview `koi space teardown --data-dir /var/lib/koi` on each machine.
   Substitute its actual service directory. Compare the full space pins.
3. On each machine run `koi space teardown --data-dir /var/lib/koi --expect-pin <full-pin> --apply`.
   Finish members before keepers. Verify trust removal, including any manual imports.
4. Start the founder, create a fresh space and save the new recovery sheet.
   Start the other members and trust the verified LAN if required. Use
   `koi space eligible` and `koi space admit <peer-address> ...` for the intended
   machines. Timed enrollment requires an open window. Ask-mode members
   require acceptance. Restore keeper duties and check links and web trust.

### Leave a space and rejoin

Use the operator to preview `koi space remove <name-or-key-id>`, check the
identity and remaining keepers, then repeat with `--apply`. Keep the member
online for this step if possible. Connected peers try to deliver the signed
removal before closing their links. A machine that accepts the removal stops
projecting mesh routes. With automatic machine trust enabled it also removes
its managed hosts block, resolver rule and machine Web Root. A missing
network, an ordinary restart or an expired renewal does not authorize removal.

An offline member might never receive that last update. To leave locally or
prepare for a fresh enrollment, stop its Koi service and use an elevated
shell on the member. Use the actual `--data-dir` from the service definition.
For example, on a systemd machine with the standard Linux install, preview
the local change before applying it.

```sh
sudo systemctl stop koi
sudo koi space leave --data-dir /var/lib/koi
sudo koi space leave --data-dir /var/lib/koi --apply
sudo systemctl start koi
```

The local action forgets the old machine identity. Remove its old key on the
operator too. Transfer keeper and operator duties first. A sealed installation
requires access to its journal credential. Leave preserves application mappings
and unrelated system settings. Check `koi space status` and `koi routes` before
joining with a new invitation. Verify the new identity on the operator and
check a peer's HTTPS address using normal system trust.

Koi retries incomplete automatic cleanup and reports it in
`system_trust.detail`. It does not delete other users' certificate imports or
rewrite an administrator's declarative system profile. With the current
NixOS machine module or Guix Shepherd service, signed removal and local
departure withdraw Koi's root from the active CA bundle automatically.
Check separately exported bundles and browsers with independent stores.

### Choose the discovery interface

By default Koi uses one operational IPv4 LAN. It prefers the source the OS would use for a route to a documentation address. The check sends no packets. Ties resolve by interface name, address and index. Private 172.x networks are eligible. Automatic discovery skips known container bridges, virtual Ethernet pairs, internal WSL switches and point-to-point links.

Use `koi serve --lan-interface br0` to pin an intentional bridge or an isolated LAN. Use the exact OS interface name. A specific non-loopback IPv4 `--tls-bind` also pins the address. If both are set, both must match. Explicit pins can select internal links, so use them only when publication on that link is intentional. Loopback and link-local addresses remain ineligible.

While waiting for a link, local services remain available. Check `lan_ip` in `/v1/certmesh/https-info` and coverage in `mdns_records`. Koi retries a failed multicast join on the selected link. It advertises HTTPS only through a matching live listener. A discovery pin controls publication. Listener access and firewall rules remain separate. Keep the separate Workload bridge listener for containers.

## 3. Troubleshooting and logs

### Network limits and fallback

- The resolver returns a truncated reply with the TC flag when a UDP answer exceeds 512 bytes or the negotiated EDNS0 size, capped at 1,232 bytes. Retry over TCP with a specific record type. Local Certmesh names use the matching IPv4 or IPv6 loopback address for local queries.
- Discovery evicts the soonest-expiring records when full and limits repeated multicast replies to the same service. A goodbye or changed announcement can still update a service immediately.
- Health checks run at most 64 probes concurrently. Under sustained load the next due targets run before repeats, so evidence can expire before a new result arrives. A removed target cancels its in-flight connection.

### Sharing mDNS on FreeBSD

If another discovery service cannot see peers, run `sockstat -4 -l -P udp -p 5353` with permission to see both processes. Each participating daemon should have its own socket. Koi sets `SO_REUSEADDR` and `SO_REUSEPORT` before binding. Other wildcard listeners need to opt into sharing too.

FreeBSD can still deny a user process a second bind when a root daemon owns the port. Check native discovery from another machine with the application’s inventory fallback disabled. If an explicit advertisement is [still missing](analysis/2026-12-23/freebsd-mdns-sharing.md), restart its publisher once after the port becomes available.

### Checking daemon logs

```sh
koi logs --tail 50
koi logs --data-dir /var/lib/koi --follow
```

`koi logs` reads the local file and defaults to 100 lines. Supply `--data-dir` or `KOI_DATA_DIR` to choose a daemon. Otherwise it looks for the most recently modified `koi.log` in the machine and user data directories. `--follow` watches for new records across rotation.

A persistent daemon writes redacted NDJSON to `<data_dir>/koi.log` and keeps one previous file, `koi.log.1`, rotating at 5 MiB. `--no-log-file` disables that output. Console settings are independent. For systemd use `journalctl -u koi.service -f` or `journalctl --user -u koi.service -f`. A Windows scheduled task does not redirect the console, so use the data-directory log.

### DNS or HTTPS port already in use

- If the configured DNS port is busy, the zone and DoH remain available. `auto` can use ephemeral hosts. `native` reports the missing listener. On Unix, pick another free loopback port with `--dns-bind`.
- Port `:443` (`--tls-bind`): Koi binds `:443` only after a space is founded or joined. If another process owns `:443`, Koi logs `failed to bind TLS 1.3 SNI front-door` and keeps running without `:443`. Change `--tls-bind` in your service unit to coexist with Caddy or Traefik.
- Hard startup bind failures: `--bind` (`:5641`), `--peer-bind` (`:5642` when Certmesh is active), `--pond-bind` (`:5643`), and `--workload-bind` abort startup if already in use. (If another live Koi instance owns `--bind`, an interactive `koi serve` opens the existing UI and exits `0`.)

### `.internal` names do not resolve or fail TLS checks

- Check `koi routes` and `koi ask dns-records` to confirm Koi projected the route and DNS record.
- Check `system_trust.split_dns_method` first. For hosts-based methods check the fenced `# BEGIN KOI-MANAGED (internal)` block in `/etc/hosts` or `C:\Windows\System32\drivers\etc\hosts`, and on Windows check `Get-DnsClientNrptRule`.
- For Windows curl error `0x80092012`, see [Windows certificate checks](#windows-certificate-checks).
- In Firefox, enable `security.enterprise_roots.enabled` in `about:config` or import the CA PEM from `/v1/certmesh/web-root`.
- On iOS, confirm you turned on "Enable Full Trust for Root Certificates" under Settings, General, About, Certificate Trust Settings after installing the `.mobileconfig` profile.

On Windows, compare the address a client gets with the answer from Koi's loopback DNS server. Choose a remote name from `mesh_routes` below. The final command requires Koi listening on port 53.

```powershell
$info = Invoke-RestMethod http://127.0.0.1:5641/v1/certmesh/https-info
$info.mesh_routes | Select-Object fqdn, address
$name = "app.peer.internal"  # Replace with the affected name
[System.Net.Dns]::GetHostAddresses($name)
Resolve-DnsName $name -Type A -Server 127.0.0.1 -DnsOnly -NoHostsFile
```

If only the first answer is stale, check the managed hosts block and any separate entries for that name. A valid Windows name resolution policy (NRPT) rule can coexist with an obsolete hosts entry.

With automatic system trust enabled, the elevated daemon checks the Web Root, native DNS settings and managed hosts block on link changes and every six hours. A failed update sets `system_trust.split_dns_configured` to `false` and `split_dns_method` to `retrying` in `/v1/certmesh/https-info`. Koi retries after 15 seconds using current routes. If retries persist, check file permissions, other writers, UTF-8 encoding and matching block markers. Koi leaves unreadable or malformed input alone. Entries outside the block remain under the administrator's control.

### Windows certificate checks

Windows curl with Schannel checks the web chain for revocation. Older Koi spaces have no distribution points. Windows can return `CRYPT_E_NO_REVOCATION_CHECK` during TLS before sending any HTTP request. The status is unknown. Changing the website certificate alone cannot fix the intermediate certificates.

Found a new space with HTTPS and a stable, non-loopback Pond address and port to enable signed certificate revocation lists (CRLs). Use current daemons on every member. Clients must resolve and reach the founding keeper and each issuing keeper at `http://koi.<keeper>.<suffix>:<pond-port>`. Standard machine installs use TCP 5643. Retain those names and ports for the lifetime of their certificates. Loopback-only, ephemeral and disabled Pond configurations do not enable publication at founding.

From a Windows client that trusts the Web Root, test a real route using Schannel.

```powershell
curl.exe --noproxy '*' --fail --show-error --output NUL --write-out '%{http_code}' https://grafana.lab.internal/
```

Inspect the certificate chain with online revocation checks enabled. Each non-root certificate should carry a CRL distribution point. If retrieval fails, check DNS, Pond access and roster freshness at the issuing keeper. A successful request from a different TLS client may use a different revocation policy. Keep client policy in force.

The Web Root key was destroyed at founding. To migrate a disposable space, retire its old trust on all clients, found a new space, secure the new recovery sheet, re-enroll members and verify the new Web Root fingerprint before installing it. This replaces the old space identity and history. Do not clear a space whose history or recovery authority must be retained.

### Linux resolver reloads

The resolved drop-in sets `DNS=127.0.0.1:5354` and `Domains=~<suffix>` by default. Adding or withdrawing a service updates only the in-memory zone. If another global DNS server competes, inspect `/etc/systemd/resolved.conf` and its drop-ins before choosing native mode. A changed rule is installed once. If the reload fails, Koi keeps a pending marker, reports `split_dns_method` as `retrying`, and retries after 15 seconds even without new discovery traffic. A pending marker survives daemon restarts. A healthy steady state has no Koi-triggered resolver reloads for host changes alone.

### NixOS hosts activation

The machine module enables systemd-resolved by default and leaves the NixOS hosts symlink alone. For a fixed suffix, set `networking.koiSuffix = "internal";` in the importing configuration. This declares `services.resolved.settings.Resolve` with `127.0.0.1:5354` and `~internal`. Keep that declaration aligned with the active space and remove it before switching modes or suffixes. With the default null setting Koi manages the suffix dynamically.

**Machine trust on NixOS and Guix.** Activate the current machine module once. On NixOS use `koi install --machine` to preview and `koi install --machine --apply` to install. On Guix follow the [Shepherd instructions](HOMELAB.md#gnu-guix). When migrating, remove any old Koi root import from your system configuration. A root that an administrator separately pins stays trusted until that pin is removed. Review old generations before rolling back, since they may still include the previous root.

At boot and system activation the module runs `koi trust refresh` as root. It reads the native CA bundle from the system store and atomically publishes a public copy under `/run/koi-trust/certs`. NixOS keeps its configured `security.pki.caBundle` as the baseline. Guix keeps the system profile's CA files and hash links available. The machine service adds the space's public Web Root on admission and removes its own exact certificate on departure. Changing membership requires no rebuild or separate trust command. No service key or membership state belongs in a system generation.

Check `koi explain --check` and open a peer's HTTPS address with the system defaults. Clients that cache CA certificates may need to reconnect or restart. A client pinned to a store path bypasses the runtime bundle.

When upgrading, remove any old Koi `hosts-extra` import and Koi-specific copy override after a clean migration. Preserve administrative entries in the system configuration. Only explicit hosts use or fallback requires a writable copy, which you can request with `environment.etc."hosts".mode = "0644";`. Preview and activate the generation normally. Koi refuses to modify the Nix store through a symlink.

### Docker or Podman containers are not appearing

- Confirm the container has `koi.announce` set and at least one published port (`PublicPort`). Containers running with `network_mode: host` expose no `PublicPort` and must be mapped manually with `koi map`.
- Koi checks `DOCKER_HOST` first, then `/var/run/docker.sock`, `/run/podman/podman.sock`, `$XDG_RUNTIME_DIR/podman/podman.sock`, `$XDG_RUNTIME_DIR/docker.sock`, and on Windows `\\.\pipe\docker_engine` and `\\.\pipe\podman-machine-default`. User runtime sockets are only discovered for a non-root process and must be owned by its effective UID. Without `XDG_RUNTIME_DIR`, Koi checks `/run/user/<effective-uid>`. To select an additional trusted socket explicitly, set `DOCKER_HOST=unix:///absolute/path/to/socket`. OCI lifecycle changes are grouped into 150 ms windows. A failed inventory refresh retains prior inventory and marks coverage unavailable. A successful list resets reconnect delay.
- Check `koi ask offers` and `koi explain <service>` to verify whether the OCI observer reported `unavailable` coverage.

## 5. Container & Kubernetes how-to

### Docker and Podman labels reference (`workloads::oci`)

| Label | Example | Meaning |
| :--- | :--- | :--- |
| `koi.announce` | `"true"` or `"grafana"` | Opt container into Koi (`true`/`1`/`yes` uses container name; custom string sets service name) |
| `koi.port` | `"3000"` | Select one private container port when multiple ports are published |
| `koi.type` | `"_http._tcp"` | DNS-SD service type (default `_http._tcp`; `._udp` selects UDP port bindings) |
| `koi.route` | `"https"` or `"port"` | Default auto-maps `https://<app>.<host>.<suffix>`; `"port"` or `"direct"` (or `koi.https=false`) keeps direct `<host>.<suffix>:<port>` without a `:443` route |
| `koi.scheme` | `"http"` | Optional URL scheme override (`"direct"` also skips `:443` subdomain proxying) |
| `koi.scope` | `"lan"` | Network scope tag (default `lan`) |
| `koi.health` | `"/api/health"`, `"tcp"`, `"declared"`, `"reported"` | Readiness probe mode (default `declared`) |
| `koi.exposure` | `"local_only"`, `"lan_discoverable"`, `"mesh_https"` | Override automatic exposure inference (`127.0.0.1` bindings infer `local_only`; `0.0.0.0`/LAN bindings infer `lan_discoverable`) |

For full Compose walkthroughs, `host.docker.internal:5641` setup, and `network_mode: host` / NAS recipes, see [docs/LOCAL-DEV.md](LOCAL-DEV.md) and [docs/HOMELAB.md](HOMELAB.md). For raw `PUT /v1/offers` and UDP SSE payloads, see [docs/API.md](API.md).

### Container integration test suite

```bash
# Deterministic E2E tests (no Docker daemon required)
cargo test -p koi-daemon --test container_integration

# Full live Docker test against your running host Koi on 127.0.0.1:5641
cargo test -p koi-daemon --test container_integration -- --ignored --nocapture
```

### Kubernetes (`koi-k8s`)

| Annotation | Example | Meaning |
| :--- | :--- | :--- |
| `koi.sylin.org/announce` | `"true"` or `"api"` | Opt Kubernetes `Service` into Koi |
| `koi.sylin.org/type` | `"_http._tcp"` | DNS-SD service type (default `_http._tcp`; `._udp` selects first UDP port) |
| `koi.sylin.org/exposure` | `"lan_discoverable"` | Exposure policy (`local_only`, `lan_discoverable`, `mesh_https`) |
| `koi.sylin.org/scope` | `"lan"` | Network scope tag (default `lan`) |
| `koi.sylin.org/scheme` | `"http"` | Optional URL scheme |
| `koi.sylin.org/node-ip` | `"192.168.1.50"` | Explicit node IP used with `NodePort` when no `LoadBalancer` ingress is present |

See [crates/koi-k8s/README.md](../crates/koi-k8s/README.md) for CLI flags, environment variables, service-account and kubeconfig discovery, local `kubectl proxy` usage, and minimal RBAC YAML. Use separate `KOI_TOKEN` and `KOI_K8S_TOKEN` credentials. The reserved bridge owner requires the Operator listener. During maintenance send Ctrl+C or SIGTERM and allow at least three seconds for withdrawal.

The CLI uses the same HTTP budgets as the Rust client. Keep each MCP stdio input line within 1 MiB including its newline.

### Calling Koi over HTTPS from Rust

Enable the `tls` feature of `koi-wire` and use `with_ca_pem` with a previously verified Web Root PEM. Use the HTTPS machine name matching the certificate. Listener roles still apply. HTTPS Pond access does not grant Operator privileges.

### Route and OS status

The HTTPS coordinator applies route edits while an OS command is running. A single worker reconciles the latest desired hosts, trust and LAN posture. A newly selected interface starts untrusted while the worker checks it. Verify `system_trust` and native resolution before relying on a new route from a browser. Windows services can keep up to eight pending member accepts per prefix.

### Service arguments and offer renewal

Service templates take the same argument list across platforms. User scope keeps Certmesh disabled. Machine scope enables system trust and adds relaxed onboarding only on request. User installation stages a complete executable before replacement. Systemd quotes data paths containing spaces and escapes specifier and environment expansions.

Rust clients can use `OfferSession::run_until` from [koi-wire](../crates/koi-wire/README.md). Applications should replay their entire offer set whenever the daemon instance changes, even for declarations labelled `lease` or `durable`. Send an empty set to withdraw. Use a heartbeat shorter than the evidence TTL. `OfferSession` commits reports with the inventory and requires a daemon supporting `/v1/offers/observation`. If a standing internal query fails, providers retain their last successful demand until a valid result arrives. Check daemon warnings for delayed changes.

### Browser controls

Open `/ui` in a browser with ES modules and native dialogs. The daemon serves all assets locally. Network forms keep typed values across table refreshes. Hidden tabs pause live updates until visible again. On narrow screens the navigation wraps and settings stack vertically. Operator confirmation dialogs accept Escape to cancel and restore the previous focus. Save a recovery card before leaving the page. Its preview and download link are temporary.

## Authenticator approval

Keep the 24-word recovery sheet offline before starting. On the signing
machine open **Settings → Trust & recovery → Set up authenticator**, or use
the same button in **Machines**. Scan the private QR and confirm within
five minutes. Use a fresh code for the next operation. Review the machine
keys and names before approving. **Disable authenticator approval** also
requires a fresh code. If you lose your device, Calm Recovery starts a new
epoch and clears approval on that machine.

For the CLI, use a private terminal without recording or scrollback sharing.
Use `koi auth totp status`, `koi auth totp begin` (prints a secret enrollment URI),
`koi auth totp confirm`, `koi auth totp approve change.json` or `koi auth totp disable`.
Codes come from stdin and may echo in a terminal. Use the masked browser
dialog on a shared screen. The CLI requires a literal loopback HTTP address
with port. Use the same `KOI_DATA_DIR` as for the optional operator token.
For example, a proposal file can contain
`{"action":"rename","machine_key_id":"<full member key ID>","new_name":"desk"}`.
Check the printed review, then enter one code or cancel with Ctrl+C.
Delegation moves authority. Enroll on the recipient separately.

## Journal sealing

Back up the private state securely while Koi is stopped and check the recovery
sheet first. Older binaries cannot open the new format. Keep earlier backups
protected even after migration. For an elevated machine service on Windows or
the `linux-default` and `linux-immutable` systemd adapters, preview with
`koi install --machine --seal-keys`. To opt in, append `--apply`. This is
a machine installation including the usual service and firewall steps.
After startup, check `koi status` for `"key_sealing": "sealed"`. Other
installers reject this option. Ordinary updates retain the key files.

* **Windows.** The installer leaves `koi-seal.request`. The SYSTEM task creates
  `koi-journal.dpapi` on first start under its own profile. Do not run an
  interactive daemon against the service directory. For a separate private
  directory `koi serve --seal-keys --data-dir <dir>` uses the current elevated
  account. Future starts must use the same account and DPAPI profile.
* **Linux.** The installer runs `systemd-creds encrypt --with-key=host` with
  the name `koi-journal.key` and stores only the wrapped `koi-journal.cred`.
  The unit loads it with `LoadCredentialEncrypted=`. For a manually managed
  service use the same credential name and exactly 32 random binary bytes.
  Koi automatically reads `$CREDENTIALS_DIRECTORY/koi-journal.key`. Require
  its presence with `serve --seal-keys`. A credential must be private to
  the service. A raw key never belongs in a unit, environment variable or
  command line. Preserve the systemd host secret separately from the backup.
* **Restore.** Keep the matching wrapped key and OS protection material.
  Copying the journal and wrapped file alone to a new host is insufficient.
  On failure stop Koi, preserve all files, restore the original key material
  and retry. The recovery sheet can establish new authority on a clean
  installation. It cannot decrypt a lost journal. Koi offers no automatic
  rollback or plaintext export.

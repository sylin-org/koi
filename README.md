# Koi

[First five minutes](docs/GETTING-STARTED.md) · [AI agents & MCP](docs/MCP.md) · [Security features](docs/SECURITY-FEATURES.md) · [Migration](docs/MIGRATION.md) · [Operation and recovery](docs/OPERATIONS.md) · [Changes](CHANGELOG.md)

[Release packaging and verification](packaging/README.md) · [HTTP and IPC contracts](docs/spec/README.md)

> Release `2.2.0`: Read [SECURITY.md](SECURITY.md) for current trust boundaries before installing on a production host, and [docs/SECURITY-FEATURES.md](docs/SECURITY-FEATURES.md) for Koi's post-quantum transport, CycloneDX 1.6 CBOM, ACME v2/ARI, OpenSSH CA, and DoH overview.

**Private names, machine identity and trusted HTTPS for your own network.**

Koi gives local services names like `https://grafana.workstation.internal`. It discovers services, routes traffic and explains what failed when a name stops working. Enrolled machines can prove their identity to applications, which decide what to allow.

It runs locally with no cloud account, hosted control plane, public domain, or telemetry. Every crate forbids unsafe Rust (`#![forbid(unsafe_code)]`), peer links enforce post-quantum `ML-DSA-65` identity and zero-downgrade hybrid ML-KEM (`X25519MLKEM768`) TLS 1.3, local HTTPS wraps legacy apps with hybrid post-quantum TLS and zero-drop certificate rotation, and Koi's local certificate authority uses X.509 Name Constraints scoped to your private suffix (default `.internal`), so it cannot validly sign certificates for public internet domains.

```bash
# Require HTTPS for this dashboard
koi map grafana 3000 secure
# -> https://grafana.<machine>.internal (trusted on this machine, LAN peers, and enrolled phones)
```

Or opt a Docker/Podman container in with one label:

```yaml
services:
  grafana:
    image: grafana/grafana
    ports:
      - "3000:3000"
    labels:
      koi.announce: "grafana"
      koi.health: "/api/health"
```

```text
  Local ports / Docker / Podman / K8s
                  |
                  v
  Koi daemon (TLS 1.3 SNI :443, split-DNS :53, mDNS, health probes, in-memory fact tables)
        |                     |                     |                     |
        v                     v                     v                     v
  Local browser        Other LAN machines    Phones & tablets        AI agents & tools
  (admin UI + HTTPS)   (peer trust + HTTPS)  (QR CA + router DNS)    (read-only MCP / HTTP)
```

## Run an app with Koi

If your HTTP server reads `HOST` and `PORT`, let Koi choose a port and register the service for the life of the process. This example keeps the route private.

```sh
koi run api --auto-port --loopback-only --health /healthz -- node server.js
```

The wrapper replays the offer after a daemon restart and withdraws it when the app exits. If Koi is offline at startup the app still runs. Add `--no-koi-fallback` when registration is required.

For an existing process manager, use `koi env --format json`. With an active Web Root, `koi trust bundle --out ca-bundle.pem` exports both system and space roots so clients can reach public and private HTTPS sites. See [local development](docs/LOCAL-DEV.md) and the [app environment contract](docs/spec/app-env-contract.md) for drop-ins, identity, member calls and native integration.

## Commands by task

Run `koi --help` for the four groups and `koi <command> --help` for options. Existing scripts can keep their old command names.

| Task | Start here |
| --- | --- |
| Expose & Run | `koi run` starts an app. `koi map` publishes LAN HTTP and available HTTPS, requires HTTPS with `secure`, or advertises an existing LAN listener with `as-is`. |
| Find & Connect | Find a service with `koi find`, then use `koi call` or `koi tunnel` on a trusted peer. |
| Diagnose | Check `koi status` and `koi doctor`. Use [`koi doctor --fix`](docs/GUIDE.md#repair-system-trust-and-dns) for missing trust or DNS settings. |
| Trust, Credentials & Service | Use `koi trust bundle` for clients, [`koi cert sync`](docs/GUIDE.md#keep-a-certificate-current) for servers and `koi ssh config` for SSH. Manage tokens with `koi auth` and connect tools with `koi mcp config`. |

## Choose your path

| What you want to do | Start here |
| :--- | :--- |
| Run local HTTPS on one dev laptop or label Docker/Podman Compose apps | [Local developer & MCP guide](docs/LOCAL-DEV.md) |
| Connect Claude Code, Cursor, or AI coding agents via MCP `2025-03-26` (9 tools, 5 `koi://` resources, 3 prompts) & JSON CLI | [AI agents & MCP guide](docs/MCP.md) |
| Set up multiple LAN machines (including headless Linux servers), phones, Pi-hole, Caddy, or Tailscale | [Homelab & multi-machine guide](docs/HOMELAB.md) |
| Look up CLI commands, install flags, OS support status, host footprint, or troubleshooting | [CLI, install & troubleshooting guide](docs/GUIDE.md) |
| Query Koi over HTTP/SSE, write `linqr` filters, bridge container UDP, or connect Kubernetes | [HTTP/SSE, linqr & MCP API reference](docs/API.md) |
| Explore post-quantum transport, CycloneDX 1.6 CBOM, local ACME v2/ARI, OpenSSH CA, DoH, and L4 mesh | [Security & cryptography features](docs/SECURITY-FEATURES.md) |
| Review authentication, key custody, firewall rules, and PKI limits before granting Admin/`sudo` | [Security policy](SECURITY.md) |
| Understand the crate layout, bounded contexts, or contribute to the codebase | [Architecture blueprint](docs/ARCHITECTURE.md) and [Contributing guide](CONTRIBUTING.md) |

## Quick start

These steps use a checkout. Review archives include `GETTING-STARTED.md`, `MIGRATION.md`, `OPERATIONS.md`, `SECURITY.md` and `CHANGELOG.md` at the archive root.

**Before installation** read the [migration guide](docs/MIGRATION.md) if you ran an older version. Default local Operator access trusts local processes. See the [hardened installation profile](docs/OPERATIONS.md) before using a shared machine.

### 1. Install or build

**SteamOS machine service.** Use the standard Linux musl archive for
the machine architecture. SteamOS-aware installation requires a build
newer than the 2.3.3 release. Extract the verified archive and check for
`/opt/koi/bin/koi` in the preview before applying.

```sh
./koi install --machine
sudo ./koi install --machine --apply
/opt/koi/bin/koi space status
```

The service waits for SteamOS's persistent `/opt` mount. Existing
machine identity remains under `/var/lib/koi`. A new login shell picks
up the command through `/etc/profile.d/sylin-koi.sh`. Non-login SSH
commands can use the absolute path. The SteamOS keep list retains that
file, Koi trust anchors and resolver drop-ins, and the stock public
firewalld zone file. Review the full zone file after OS updates,
especially on machines with a custom firewall. Recheck trust and split
DNS with `koi space status`. Admission is a separate keeper operation.
Public network classification can pause onboarding. The installer
does not reclassify networks or admit peers.

Install the prebuilt native `koi` and `koi-k8s` binaries via npm (Node.js 18+):

```bash
npm install -g @sylin-org/koi
# or run directly: npx @sylin-org/koi doctor
```

Or install from crates.io (requires Rust `1.92+`, C/C++ compiler, and CMake for `aws-lc-rs`):

```bash
cargo install koi-daemon --locked
# Optional Kubernetes bridge:
cargo install koi-k8s --locked
```

Or build from a git checkout:

```bash
cargo build --release -p koi-daemon
```

The binary is written to `./target/release/koi` (or `.\target\release\koi.exe` on Windows). Optional Kubernetes bridge: `cargo build --release -p koi-k8s`. Prebuilt archives, `.deb`, `.rpm`, Homebrew, Scoop, and WinGet manifests are published on [GitHub Releases](https://github.com/sylin-org/koi/releases).

Compare `koi --version` (local CLI) with `koi status` (running daemon). Git checkouts and `git archive HEAD` builds embed their source commit offline. When building from a plain source copy, supply its full commit ID in `KOI_BUILD_REVISION` or leave it unset to report an unknown revision.

### 2. Choose your install scope

Koi supports two starting points. Per-user mode needs no administrator rights and never touches trust stores, firewalls, or DNS, while whole-machine mode enables trusted local HTTPS and multi-machine peer trust.

#### Path A: Try in 30 seconds (no admin, no local HTTPS)

Run in the foreground to watch local mDNS services, Docker/Podman containers, `koi explain`, and read-only MCP on `127.0.0.1:5641`:

```bash
./target/release/koi serve
```

Or install as an unprivileged logon service (`--no-certmesh`, loopback `:5641` only):

```bash
./target/release/koi install          # dry-run preview
./target/release/koi install --apply  # install per-user service
```

#### Path B: Whole-machine install (trusted local HTTPS and LAN mesh)

Run as Administrator on Windows or with `sudo` on Linux. Whole-machine install copies `koi` onto system `PATH`, sets up the OS boot service, opens LAN firewall ports (`5642/tcp`, `443/tcp`, `5353/udp`), binds TLS `:443` and loopback DNS `:53`, and installs the `.internal` Web Root CA and split-DNS automatically once you create or join a space.

```bash
# Preview every file, service, and firewall change first
./target/release/koi install --machine

# Apply whole-machine install (add --relaxed on a dedicated homelab server)
sudo ./target/release/koi install --machine --apply
```

### 3. Create your private space

Open the local web console:

```bash
koi launch
```

In the web UI, open Certmesh and select "Create space" to pick a space name (such as `home`) and DNS suffix (default `internal`). Koi shows a 24-word recovery sheet once and runs a 3-word spot check. That offline sheet replaces a cloud account or central CA server: it lets you add or replace operator machines and recover your space if a host dies.

Once the space is created, Koi mints a name-constrained `.internal` CA, installs it in your OS trust store, configures split-DNS, and serves the admin console at `https://koi.<machine>.internal`.

For headless Linux servers with no browser, see [the homelab guide](docs/HOMELAB.md#bootstrapping-a-headless-linux-server).

### 4. Map apps, query state, and diagnose failures

```bash
# Plaintext LAN HTTP plus available Certmesh HTTPS
koi map photos 3000
# Require HTTPS for an admin service
koi map grafana 3001 secure
# Announce an existing LAN HTTP listener without proxying
koi map radio 8090 as-is

# Restrict a mapped route to local loopback browsers only
koi map admin 8080 --loopback-only

# Inspect active routes, services, fleet health, or causal diagnostics
koi routes
koi find --kind mcp
koi doctor
koi ssh config
koi cert posture
koi ask services
koi ask endpoints where ready = false orderby service_name take 10
koi ask --mesh services groupby kind aggregate count
koi logs --tail 20
koi explain grafana

# Replace lab with the machine name. Add --check to test the route from here.
koi explain grafana.lab.internal
koi explain --check https://grafana.lab.internal
```

Example `koi explain` output when an upstream is failing:

```text
ep:operator-route:route%3Agrafana:127.0.0.1:3000 — Not ready at http://127.0.0.1:3000
  [Ok] discovery: Announced by operator-route on desktop (by intent-ledger)
  [Ok] endpoint: Listening target 127.0.0.1:3000 (local probe only; remote client reachability not independently verified) (by intent-ledger)
  [Failed] readiness: HTTP 503 Service Unavailable on /api/health (by http-probe)
  Next: Check the application serving http://127.0.0.1:3000/api/health
```

### 5. Clean removal

```bash
# Dry-run preview, then remove service, firewall rules, Web Root CA, and split-DNS/hosts entries
koi uninstall --machine --suffix internal
sudo koi uninstall --machine --apply --suffix internal
```

## How Koi compares and coexists

| Tool | What it does well | How Koi differs or fits alongside it |
| :--- | :--- | :--- |
| Tailscale | Encrypted overlay VPN across networks with MagicDNS and cloud-coordinated HTTPS | Koi is pure LAN with no cloud control plane, no VPN tunnel, and offline recovery authority. |
| Caddy / Traefik | Full-featured HTTP reverse proxies with public ACME / Let's Encrypt certificates | Koi needs no public domain, DNS-01 API keys, or proxy config files for `.internal` LAN HTTPS, and also tracks service discovery and readiness. |
| Pi-hole / AdGuard | Network-wide ad-blocking DNS on port `:53` | Koi serves only your private suffix (default `.internal`) on loopback `127.0.0.1:53` and provides copy-paste conditional forwarding snippets for Pi-hole, AdGuard, and Unbound. |
| Avahi / Bonjour | Ambient `.local` mDNS advertisement and browsing | Koi reads mDNS alongside Docker/Podman/K8s, adds trusted HTTPS, split-DNS, and endpoint-exact readiness diagnostics, and never replaces system mDNS daemons. |
| mkcert | Local dev root CA for one machine | Koi distributes 48-hour per-machine authorities constrained to `<machine>.<suffix>` across your LAN machines and provides QR-based phone CA installation. |

Port `:53` and `:443` coexistence: if another process already owns `:53` (such as Pi-hole or `systemd-resolved`) or `:443` (such as Caddy or Traefik), Koi logs a warning and degrades gracefully without crashing (`:53` falls back to fenced hosts entries; `:443` stays inactive until free or rebound via `--tls-bind`). See [coexistence recipes in the homelab guide](docs/HOMELAB.md#coexisting-with-pi-hole-adguard-caddy-traefik-and-tailscale).

## Platform support

- Supported (live-verified): Windows 11, standard Linux (`systemd`: Debian, Ubuntu, Pop!_OS, CachyOS/Arch), immutable Linux (Bluefin OSTree/SELinux).
- Experimental (live-verified): Alpine Linux (OpenRC), Void Linux (`runit`), NixOS (declarative `/etc/nixos/koi.nix`), FreeBSD (`rc.d`).
- macOS supports per-user and machine launchd services. [Review the installation steps](docs/GUIDE.md#macos-launchd). Physical Mac acceptance is pending.

See the full adapter matrix (service accounts, paths, firewall rules, and split-DNS mechanisms) in [docs/GUIDE.md](docs/GUIDE.md#platform-support-and-maturity-matrix).

## Plain-English glossary

| Term | Meaning in Koi |
| :--- | :--- |
| Space | Your private LAN trust group with a shared DNS suffix (default `.internal`) and one offline 24-word recovery sheet. |
| Certmesh | Koi's operator-signed machine roster and local certificate mesh ([ADR-048](docs/adr/048-certmesh-signed-roster.md)). |
| Keeper | An always-on machine in a space that stamps roster freshness, handles join requests, and issues 48-hour per-machine web authorities. |
| Night-Garden / Pond | Koi's built-in web UI: loopback browsers get the full Operator console (Night-Garden); LAN browsers get the read-only status view (Pond). |
| `linqr` | LinqR v0.3 (revision `63866c2`) evaluates queries and watches over 12 in-memory tables under each caller’s permit. |
| Offer / Evidence | An `offer` is a declared service binding (from Docker, Podman, `koi map`, or `koi-k8s`); `evidence` is an attributed health or discovery observation tied to one exact instance generation. |

## Workspace layout

| Crate | Role |
| :--- | :--- |
| [`crates/koi`](crates/koi) | Modular monolith daemon and CLI (`kernel`, `network`, `certmesh`, `workloads`, `platform`, `surfaces`) |
| [`crates/koi-wire`](crates/koi-wire/README.md) | Runtime-free wire types with optional client, offer sessions, member IPC, TLS and JWT verification |
| [`crates/koi-roster`](crates/koi-roster) | Pure sans-I/O ADR-048 cryptography (`aws-lc-rs` ML-DSA-65), 24-word recovery, and 4-state peer link machine |
| [`crates/koi-k8s`](crates/koi-k8s/README.md) | Optional stateless Kubernetes `Service` and `EndpointSlice` bridge calling Koi's Offer API |

## Documentation

- [Local developer & MCP guide](docs/LOCAL-DEV.md): single-machine workflows, Compose labels, browser/runtime CA trust, and MCP client configs.
- [Homelab & multi-machine guide](docs/HOMELAB.md): headless servers, fleet onboarding, phones and routers, NAS/WebSocket caveats, and Pi-hole/Caddy/Tailscale coexistence.
- [CLI, install & troubleshooting guide](docs/GUIDE.md): full CLI reference, OS adapter matrix, durable state, and logs/debugging.
- [HTTP/SSE, `linqr` & MCP API reference](docs/API.md): auth matrix, query syntax, SSE framing, endpoint schemas, and MCP tool definitions.
- [AI agents & MCP guide](docs/MCP.md): read-only MCP `2025-03-26` server (9 annotated tools, 5 `koi://` resources, 3 guided prompts), `koi mcp config`, and JSON-ready CLI workflows.
- [Security & cryptography features](docs/SECURITY-FEATURES.md): post-quantum `ML-DSA-65` + hybrid ML-KEM transport, zero-drop cert rotation, live CycloneDX 1.6 CBOM, ACME v2/ARI, OpenSSH CA, DoH, and L4 mesh security.
- [Security policy](SECURITY.md): trust boundaries, PKI lifetimes, key storage, and vulnerability reporting.
- [Architecture blueprint](docs/ARCHITECTURE.md) and [Contributing guide](CONTRIBUTING.md): bounded contexts, build prerequisites, and test suites.
- Architecture decisions and formal specs: [ADR-048 (Certmesh signed roster)](docs/adr/048-certmesh-signed-roster.md), [ADR-049 (Progressive service model)](docs/adr/049-koi-runs-only-as-a-service.md), [STACK-0001 (Sylin stack canon)](docs/adr/STACK-0001-sylin-stack-canon.md), [Certmesh format spec](docs/spec/certmesh-format.md), [Certmesh security target spec](docs/spec/certmesh-security.md), and [Visual dictionary](docs/design/visual-dictionary.md).

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) OR [MIT](LICENSE-MIT).

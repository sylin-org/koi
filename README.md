# Koi

**Let everything local find, trust, and talk — quietly.**

Koi is an open-source, cross-platform local-network daemon (live-verified across **3 OS kernels and 10 operating systems**: Windows 11, Debian, Ubuntu, Pop!_OS, CachyOS/Arch, Bluefin OSTree/SELinux, Alpine/OpenRC, Void Linux/runit, declarative NixOS, and FreeBSD — plus an experimental macOS adapter) that turns ephemeral LAN reality—mDNS advertisements, Docker/Podman containers, Kubernetes services, local DNS names, readiness probes, shared host UDP sockets, and private-space machine identity—into **live, trustworthy, queryable facts and browser-trusted local HTTPS**.

No cloud account. No hosted control plane. No telemetry. Zero `unsafe` Rust (`#![forbid(unsafe_code)]`). Works alongside Docker, Podman, Kubernetes, Pi-hole/AdGuard, Caddy/Traefik, and Tailscale.

---

## What Koi Does Today

- **Reactive Fact & Intent Core (`linqr`)** — Warm in-memory fact tables (`services`, `endpoints`, `evidence`, `offers`, `mdns_records`, `dns_records`, `machines`, `links`, `knocks`, `udp_bindings`, `attention`, `views`) answered directly from memory with explicit coverage metadata and coalescing live watches.
- **Operator-Signed Post-Quantum Certmesh ([ADR-048](docs/adr/048-certmesh-signed-roster.md))** — Offline 24-word recovery sheet **and passphrase-encrypted screenshot-safe Recovery QR Card** (`PBKDF2 210k + AES-256-GCM`), ML-DSA-65 machine identities, 4-state/9-event peer links, durable member proof chains with boot-time keeper reconnect, one-click fleet onboarding (`Detected N eligible machines → Add all`), co-keeper promotion with Web Root streaming, atomic Operator delegation & graceful reclaim, and Calm Recovery epoch reclaim.
- **Portless, Browser-Trusted Local HTTPS (`https://<prefix>.<machine>.<suffix>`) + mDNS Mesh Directory** — Founding a space mints a **name-constrained Web Root CA** scoped strictly to your chosen suffix (default: `internal`), distributes per-machine authorities over joined ML-DSA-65 links, installs the Web Root CA machine-wide, and wires OS split-DNS. Non-loopback routes (`_koi-route._tcp`) and infra MCP servers (`_mcp._tcp`) are announced over mDNS and verified against the signed roster before projecting into local DNS/hosts across every machine in the space. Koi dogfoods its own SNI TLS 1.3 router on `:443`:
  - `https://koi.<machine>.internal` — full Operator Night-Garden UI from loopback, strictly read-only Pond UI from the LAN.
  - `koi map grafana 3000` — map any local app or container to `https://grafana.<machine>.internal` in one command and make it discoverable mesh-wide.
- **Phone, Tablet & Router Onboarding** — Built-in **Connect Phone / Router** drawer with inline SVG QR codes for two-tap iOS/macOS `.mobileconfig` installation, Android `.crt` installation, and copy-paste Pi-hole/dnsmasq, AdGuard Home, and Unbound split-DNS forwarding snippets.
- **Home/Away Network Posture & Safe Onboarding** — Detects Windows network profiles (`Public`/`Private`/`Domain`) and router gateway MACs on Windows & Linux. Pauses LAN onboarding automatically on untrusted/public networks, defaults workstations to `ask` (local confirmation), supports `timed` windows, and offers `--relaxed` homelab mode for unattended LAN fleets.
- **Progressive Whole-Machine Install ([ADR-049](docs/adr/049-koi-runs-only-as-a-service.md))** — Run by hand (`koi serve`, ephemeral unless `--data-dir` is given), install per-user (`koi install --apply` with `--no-certmesh` — zero admin, loopback `:5641` only), or install whole-machine (`koi install --machine --apply`) to set up the OS boot service (`SYSTEM` task on Windows; `systemd`, OpenRC, `runit`, or declarative `/etc/nixos/koi.nix` on Linux; `rc.d` on FreeBSD), automatic OS Web Root trust, scoped split-DNS (Windows NRPT / Linux `systemd-resolved` / NixOS `extraHosts` / fenced hosts fallback), and automatic firewall rules (Windows Firewall, Linux `ufw`/`firewalld`/`nftables`, or declarative NixOS firewall).
- **Universal Container & Orchestrator Integration** — Built-in Docker & Podman OCI socket watcher (`koi.announce` labels) plus a thin external Kubernetes bridge (`koi-k8s`) projecting `Service` and `EndpointSlice` readiness into Koi's Offer API.
- **Night-Garden Web UI, Causal `koi explain`, and Read-Only MCP** — Built-in web console (`koi launch`) over a single multiplexed SSE stream (`/v1/watch/ui`), plain-language causal diagnostics (`koi explain`), and a strictly read-only JSON-RPC 2.0 MCP server (stdio + Streamable HTTP `/v1/mcp`) for AI agents.

---

## Quick Start

### 1. Build from source

```bash
cargo build --release -p koi
```

Optional Kubernetes bridge:

```bash
cargo build --release -p koi-k8s
```

### 2. Install & start Koi (ADR-049 progressive model)

```bash
# Dry-run preview (per-user by default — zero admin required)
koi install

# Whole-machine service (Administrator on Windows / sudo on Linux):
# installs boot service, opens LAN firewall (Windows Firewall / ufw / firewalld / nftables),
# binds TLS :443 & DNS :53, and enables automatic Web Root CA + split-DNS.
koi install --machine --apply

# Dedicated homelab server (always accepts invites from your trusted LAN while outside a space)
sudo koi install --machine --apply --relaxed
```

### 3. Open the Night-Garden UI

```bash
koi launch
```

`koi launch` opens `https://koi.<machine>.<suffix>` automatically once trusted, or falls back to `http://127.0.0.1:5641/ui`.

### 4. Map local apps to trusted HTTPS names

```bash
# Expose localhost:3000 at https://grafana.<machine>.internal
koi map grafana 3000

# Restrict a mapped route to local loopback browsers only
koi map admin 8080 --loopback-only

# Inspect or remove active routes
koi routes
koi unmap grafana
```

### 5. Query, watch, and diagnose

```bash
koi status
koi ask services
koi watch machines
koi explain grafana
koi dns-put nas.internal A 192.168.1.50
koi listen-udp 5353 --bind 0.0.0.0
```

### 6. Clean removal

```bash
# Removes the service, firewall rules, Web Root CA, and split-DNS/hosts entries for `.internal`
koi uninstall --machine --apply --suffix internal
```

---

## Container & Kubernetes Integration

### Docker / Podman Compose

Add `koi.announce` labels to any container with published ports—Koi's built-in OCI adapter reconciles lifecycle and health events automatically and projects **`https://<app>.<host>.<suffix>`** across your whole mesh (or add `koi.route: "port"` to keep direct `<host>.<suffix>:<port>` access without a `:443` route):

```yaml
services:
  grafana:
    image: grafana/grafana
    ports:
      - "3000:3000"
    labels:
      koi.announce: "grafana"
      koi.type: "_http._tcp"
      koi.health: "/api/health"
```

Containers that want to query services, stream host UDP (`/v1/udp/listen`, `/v1/udp/send`), or self-register offers can talk to **`http://host.docker.internal:5641`** identically across Windows, macOS, and Linux (on Linux, Koi automatically binds a scoped `Role::Workload` listener on `docker0`/`podman0` with zero LAN exposure). See the full copy-paste walkthrough in [docs/GUIDE.md — Container & Kubernetes How-To](docs/GUIDE.md#5-container--kubernetes-how-to).

### Kubernetes (`koi-k8s`)

Annotate a Kubernetes `Service` with `koi.sylin.org/announce: "true"` and run `koi-k8s` to project `Service` addresses and `EndpointSlice` readiness into Koi's Offer API without embedding Kubernetes dependencies in the core daemon.

---

## AI Agents (MCP)

Koi ships a strictly read-only MCP JSON-RPC 2.0 server (`Role::AgentRead`—agents can query, inspect attention, and run causal explanations, never mutate state or approve trust):

- **Stdio:** `koi mcp-serve` (proxies to the running daemon's `/v1/mcp`; supports `--url` and optional `--scope lan`)
- **Streamable HTTP:** `POST http://127.0.0.1:5641/v1/mcp`
- **Tools:** `koi_status`, `koi_query`, `koi_explain`, `koi_attention`, `koi_recent_activity`

---

## Workspace Layout

| Crate | Role |
| :--- | :--- |
| [`crates/koi`](crates/koi) | DDD monolith daemon & CLI (`kernel`, `network`, `certmesh`, `workloads`, `platform`, `surfaces`) |
| [`crates/koi-wire`](crates/koi-wire) | Versioned wire DTOs, `linqr-wire` query contracts, and thin Rust `KoiClient` (zero server deps) |
| [`crates/koi-roster`](crates/koi-roster) | Pure sans-I/O ADR-048 cryptography, ML-DSA-65 roster validation, 24-word recovery, and 4-state link machine |
| [`crates/koi-k8s`](crates/koi-k8s) | Optional stateless Kubernetes `Service`/`EndpointSlice` bridge calling Koi's Offer API |

---

## Documentation

- [Operator & Developer Guide](docs/GUIDE.md) — full CLI reference, HTTP/SSE & MCP endpoints, onboarding modes, HTTPS routing, container labels, and OS trust/firewall details.
- [Architecture Blueprint](docs/ARCHITECTURE.md) — bounded contexts, boundary laws, `linqr` fact tables, and testing strategy.
- [Security Policy](SECURITY.md) — trust boundaries, grant enforcement, and vulnerability reporting.
- [ADR-048: Certmesh Signed Roster](docs/adr/048-certmesh-signed-roster.md) and [Certmesh Specs](docs/spec/certmesh-format.md).
- [ADR-049: Koi Runs Only as a Service](docs/adr/049-koi-runs-only-as-a-service.md).
- [Sylin Stack Canon](docs/adr/STACK-0001-sylin-stack-canon.md) and [Visual Dictionary](docs/design/visual-dictionary.md).
- [Koi assessment · 21 December 2026](docs/analysis/2026-12-21/README.md) — product findings, release priorities and reproducible readiness benchmarks.
- [Harvest Index](docs/HARVEST.md) — archived PoC branches and reference tags.

---

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) OR [MIT](LICENSE-MIT).

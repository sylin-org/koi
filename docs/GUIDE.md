# Koi Operator & Developer Guide

This guide covers every CLI command, HTTP/SSE and MCP endpoint, onboarding mode, local HTTPS routing pattern, and container/Kubernetes integration shipped in Koi today.

---

## 1. Installation & Lifecycle (ADR-049)

Koi runs as a single binary in three progressive scopes:

| Mode | Command | Privileges | What It Enables |
| :--- | :--- | :--- | :--- |
| **Foreground** | `koi serve` | None | Local HTTP/SSE (`127.0.0.1:5641`), mDNS, OCI discovery, manual testing |
| **Per-user service** | `koi install --apply` | None | Background logon service (`KoiUser` / `systemd --user`), local discovery, UI on `:5641`, TLS on `:5644` |
| **Whole-machine service** | `koi install --machine --apply` | Admin / `sudo` | Boot service (`Koi` / `koi.service`), Certmesh `:5642`, Pond `:5643`, portless TLS `:443`, local DNS `:53`, automatic machine-wide Web Root CA, scoped split-DNS, and automatic host firewall rules |

### Firewall & OS Trust Automation

During `koi install --machine --apply`:

- **Windows:**
  - Installs to `C:\Program Files\Koi\koi.exe` (added to machine `PATH`), stores state in `C:\ProgramData\Koi`, registers the `SYSTEM` boot task `Koi`.
  - Adds Private-network Windows Firewall inbound rules for `TCP 5642` (Certmesh), `TCP 443` (HTTPS), and `UDP 5353` (mDNS).
  - Once a space is founded or joined, automatically installs the name-constrained Web Root CA into `LocalMachine\Root` and configures NRPT + fenced `# BEGIN KOI-MANAGED (<suffix>)` hosts reconciliation (ensuring Chromium browsers with DoH resolve `*.<suffix>` locally).
- **Linux:**
  - Installs to `/usr/local/bin/koi`, stores state in `/var/lib/koi`, writes and enables `/etc/systemd/system/koi.service` with `AmbientCapabilities=CAP_NET_BIND_SERVICE`.
  - Auto-detects the active firewall manager and opens `5642/tcp`, `443/tcp`, and `5353/udp`:
    - **UFW** (detected via `ufw status` returning `Status: active`)
    - **firewalld** (`systemctl is-active firewalld`)
    - **nftables** (`systemctl is-active nftables` with an `inet filter input` chain)
    - **None** (reports ports reachable on LAN)
  - Once a space is founded or joined, automatically installs the Web Root CA machine-wide (Debian/Ubuntu `update-ca-certificates`, Arch/CachyOS `trust extract-compat`, RHEL/Fedora `update-ca-trust extract`) and configures `systemd-resolved` split-DNS (`Domains=~<suffix>`) + fenced `/etc/hosts`.

### Uninstalling Cleanly

```bash
# Dry-run preview
koi uninstall --machine --suffix internal

# Remove service, firewall rules, Web Root CA, and split-DNS/hosts entries
koi uninstall --machine --apply --suffix internal
```

---

## 2. CLI Reference

All client commands default to `KOI_URL=http://127.0.0.1:5641` (override with `--url`).

### Daemon & Service Commands

- `koi serve [OPTIONS]` — Run Koi in the foreground:
  - `--bind <ADDR>` (default `127.0.0.1:5641`): Loopback HTTP/SSE API & Operator UI.
  - `--peer-bind <ADDR>` (default `127.0.0.1:5642`): ML-DSA-65 Certmesh peer & door TCP listener.
  - `--pond-bind <ADDR>`: Optional LAN read-only Pond listener (e.g., `0.0.0.0:5643`).
  - `--tls-bind <ADDR>`: Optional TLS 1.3 SNI front-door (e.g., `0.0.0.0:443` or `0.0.0.0:5644`).
  - `--dns-bind <ADDR>`: Optional cooperative local DNS listener (e.g., `127.0.0.1:53`).
  - `--dns-zone <SUFFIX>`: Local DNS suffix (default `internal`).
  - `--data-dir <DIR>`: Durable state directory for DNS records, saved views, and `certmesh.journal.json`.
  - `--no-mdns`, `--no-oci`: Disable ambient mDNS or Docker/Podman OCI watcher.
  - `--auto-system-trust` / `--no-auto-system-trust`: Control automatic OS Web Root CA + split-DNS when elevated (defaults to enabled when elevated).
  - `--onboarding <ask|timed|relaxed>`: LAN onboarding posture while outside a space.
- `koi install [--machine] [--apply] [--relaxed]` — Preview or apply ADR-049 service installation.
- `koi uninstall [--machine] [--apply] [--suffix <SUFFIX>]` — Preview or remove service, firewall rules, and OS trust/DNS entries.
- `koi trust-web-root [--user]` — Fetch the daemon's Web Root CA and install it into the OS trust store (`--user` uses `CurrentUser\Root` on Windows without admin).
- `koi launch` — Open the Night-Garden Web UI in your default browser (`https://koi.<machine>.<suffix>` when trusted, else `http://127.0.0.1:5641/ui`).

### Local HTTPS Route Mapping

- `koi map <PREFIX> <UPSTREAM> [--path <PATH>] [--loopback-only]` — Map a local port (e.g., `3000`) or socket address (`127.0.0.1:3000`) under `https://<prefix>.<machine>.<suffix>`.
- `koi unmap <PREFIX>` — Remove a mapped route.
- `koi routes` — List all active `https://<prefix>.<machine>.<suffix>` routes (built-in `koi`, operator-mapped, and discovered HTTP offers).

### Query, Watch, Diagnose & Tools

- `koi status` — Daemon version, revision, uptime, attention count, and all 12 fact-table row counts.
- `koi ask <SOURCE> [--output rows|exists|count|count-services]` — One-shot `linqr` query against any fact table (`services`, `endpoints`, `evidence`, `offers`, `mdns-records`, `dns-records`, `machines`, `links`, `knocks`, `udp-bindings`, `attention`, `views`).
- `koi watch <SOURCE> [--output ...]` — Live NDJSON stream of meaningful changes.
- `koi explain <TARGET>` — Plain-language causal chain explaining why a service, endpoint, or host is ready, degraded, or unreachable.
- `koi dns-put <NAME> <RTYPE> <VALUE> [--ttl 60]` — Upsert an operator-owned durable record in Koi's local DNS zone.
- `koi listen-udp <PORT> [--bind 127.0.0.1] [--from <FILTER>]` — Subscribe to a shared host UDP socket as an NDJSON occurrence stream.
- `koi mcp-serve [--scope <SCOPE>]` — Run the strictly read-only MCP JSON-RPC 2.0 server over stdio.

---

## 3. Certmesh Onboarding & Network Posture

### Founding a Space

Open `koi launch` → **Certmesh** → **Create space**:
1. Choose a space name (e.g., `home`) and DNS suffix (default `internal`).
2. Save your 24-word recovery sheet and pass the 3-word spot check.
3. Koi signs genesis roster `epoch 0 #1`, mints a name-constrained Web Root CA for `.<suffix>`, installs it machine-wide, wires split-DNS, and lights up `https://koi.<machine>.<suffix>`.

### Onboarding Modes & Home/Away Safety

While a machine is **outside** a space, Koi evaluates local network posture (Windows `Public`/`Private`/`Domain` profile + router gateway MAC on Windows & Linux):

| Mode | Flag | Behavior on Trusted Home LAN | Behavior on Public / Away Network |
| :--- | :--- | :--- | :--- |
| **`ask`** *(default)* | `--onboarding ask` | Queues incoming LAN invites with a 4-word phrase for one-click local **Accept / Ignore** in the UI. | Pauses LAN onboarding automatically until the operator clicks **Trust this network**. |
| **`timed`** | `--onboarding timed` | Auto-accepts invites from a keeper for 15 minutes after startup, then switches to `ask`. | Pauses LAN onboarding automatically. |
| **`relaxed`** *(homelab)* | `--relaxed` / `--onboarding relaxed` | Keeps the onboarding door open indefinitely while outside a space so an admin can bring up many boxes and click **Add all (N)** once. | Still pauses on untrusted/public networks. |

### One-Click Fleet Admission

On the keeper's **Certmesh** view, Koi automatically lists eligible LAN machines discovered over `_koi-door._tcp` (preferring IPv4 on dual-stack hosts), pre-checked for one-click **Add all (N)**:
- `relaxed` and in-window `timed` machines auto-accept, get batch-admitted into one signed roster, receive their own `MachineWebAuthority` + Web Root CA over the live ML-DSA-65 link, persist their proof chain to disk, and immediately light up `https://koi.<machine>.<suffix>`.
- `ask`-mode workstations show up as *awaiting local confirmation* until the user clicks **Accept** on that machine.

---

## 4. HTTP / SSE & MCP API Surface

### Core Query, Watch & UI

| Method & Path | Role | Description |
| :--- | :--- | :--- |
| `GET /` / `GET /ui` / `GET /koi/ui` | Any | Night-Garden Web UI (Operator on loopback; read-only Pond on LAN) |
| `GET /healthz`, `GET /v1/status` | Any | Liveness check and fact-table revision/count summary |
| `POST /v1/query` | Any | Execute a `linqr-wire` `QueryRequest` under caller's grant |
| `POST /v1/watch` | Any | Single-table SSE watch stream |
| `GET /v1/watch/ui` | Any | Multiplexed SSE stream powering the UI (`snapshot`, `table`, `https_info`, `eligible`, `activity`) |
| `GET /v1/explain/{target}` | Any | Plain-language causal diagnostic chain |
| `GET /v1/activity` | Any | Bounded operational event ring |
| `PUT /v1/views`, `DELETE /v1/views/{view_id}` | Operator | Persist or delete portable saved `linqr` views |

### Workloads, DNS, UDP & HTTPS Routes

| Method & Path | Role | Description |
| :--- | :--- | :--- |
| `PUT /v1/offers` | Operator / Bridge | Atomically replace all offers owned by a workload producer |
| `PUT /v1/offers/coverage` | Operator / Bridge | Report `available` / `unavailable` engine coverage |
| `POST /v1/evidence/readiness` | Operator / Bridge | Report attributed readiness evidence for an endpoint generation |
| `PUT /v1/dns/records` | Operator | Upsert durable operator DNS record |
| `POST /v1/udp/listen`, `POST /v1/udp/send` | Operator | Shared host UDP datagram stream & transmit |
| `GET /v1/routes`, `PUT /v1/routes`, `DELETE /v1/routes/{prefix}` | Read / Operator | Inspect, add, or remove `https://<prefix>.<machine>.<suffix>` SNI routes |

### Certmesh Ceremonies & Fleet Onboarding

| Method & Path | Role | Description |
| :--- | :--- | :--- |
| `POST /v1/certmesh/create` | Operator | Found a new private space (epoch 0 #1 + Web Root CA) |
| `POST /v1/certmesh/invite` | Operator | Open a manual copy-paste join window (`koi-join:v1:...`) |
| `POST /v1/certmesh/join` | Operator | Knock a keeper using a join string |
| `POST /v1/certmesh/admit` | Operator | Batch-admit selected pending knocks into one signed roster |
| `POST /v1/certmesh/sync` | Operator | Sync roster and promote a peer link over ML-DSA-65 TCP |
| `GET /v1/certmesh/eligible` | Operator | List discovered `_koi-door._tcp` machines and pending incoming invites |
| `POST /v1/certmesh/invite-fleet` | Operator | One-click invite + batch-admit + web-cert sync for selected peers |
| `POST /v1/certmesh/incoming-invites/{accept,ignore}` | Operator | Confirm or dismiss a pending LAN invite on an `ask`-mode machine |
| `POST /v1/certmesh/trust-network` | Operator | Trust the current gateway fingerprint as a home LAN |
| `GET /v1/certmesh/remove-preview/{key_id}`, `POST /v1/certmesh/remove` | Operator | Preview impact and remove a member (immediately dropping its live link) |
| `GET /v1/certmesh/governance`, `POST /v1/certmesh/duties` | Operator | Inspect Keeper/Operator authority and promote/demote co-keepers (streams `WebRootBundle`) |
| `POST /v1/certmesh/delegate-operator`, `POST /v1/certmesh/reclaim-operator` | Operator | Atomic two-phase Operator delegation and authenticated graceful reclaim |
| `POST /v1/certmesh/recovery-card`, `POST /v1/certmesh/recover` | Operator | Generate passphrase-encrypted Recovery QR Cards and execute Calm Recovery (`epoch + 1`) |
| `GET /v1/certmesh/https-info`, `GET /v1/certmesh/web-root` | Any | Inspect live HTTPS/mesh routes/trust status and download the public Web Root CA `.crt` |
| `GET /v1/certmesh/apple-profile`, `GET /v1/certmesh/onboarding-qr` | Any | Download Apple `.mobileconfig` profile and fetch Phone/Router QR SVG + split-DNS snippets |

### MCP Endpoint (`POST /v1/mcp` and `koi mcp-serve`)

Implements JSON-RPC 2.0 MCP (`2025-03-26`) strictly under `Role::AgentRead` with five tools:
`koi_status`, `koi_query`, `koi_explain`, `koi_attention`, `koi_recent_activity`.

---

## 5. Workload Labels & Annotations

### Docker & Podman (`workloads::oci`)

| Label | Example | Meaning |
| :--- | :--- | :--- |
| `koi.announce` | `"true"` or `"grafana"` | Opt container into Koi (`true` uses container name; custom string sets service name) |
| `koi.port` | `"3000"` | Select a specific private container port when multiple ports are published |
| `koi.type` | `"_http._tcp"` | DNS-SD service type (default `_http._tcp`; `._udp` selects UDP port bindings) |
| `koi.route` | `"https"` or `"port"` | Default (`https`) auto-maps `https://<app>.<host>.<suffix>`; `"port"` (or `koi.https=false`) keeps direct `<host>.<suffix>:<port>` without a `:443` subdomain route |
| `koi.scheme` | `"http"` | Optional URL scheme metadata (`"direct"` also skips `:443` subdomain proxying) |
| `koi.scope` | `"lan"` | Network scope tag (default `lan`) |
| `koi.health` | `"/api/health"` or `"tcp"` | Readiness probe mode |
| `koi.exposure` | `"local_only"` / `"lan_discoverable"` | Override automatic loopback vs. LAN exposure inference |

Compose labels (`com.docker.compose.project`/`service` and `io.podman.compose.project`/`service`) are automatically detected to preserve stable service identity across container recreations.

### Talking to Host Koi from Inside Containers (`http://host.docker.internal:5641`)

Containers that need to query Koi services, stream/send host UDP (`/v1/udp/listen`, `/v1/udp/send`), or self-register endpoints (`PUT /v1/offers`) can use the same address across Windows, macOS, and Linux:

- **Windows & macOS**: Docker Desktop and Podman Machine proxy `http://host.docker.internal:5641` directly to the host loopback listener.
- **Linux**: Koi automatically detects container bridge interfaces (`docker0`, `podman0`, `cni-podman0`) and binds a scoped **`Role::Workload`** listener on the bridge IP at port `5641` (for example `172.17.0.1:5641`), plus configures an interface-scoped firewall allow rule on `ufw`/`firewalld` hosts. Pass `--add-host=host.docker.internal:host-gateway` (or `extra_hosts` in Compose) and call `http://host.docker.internal:5641` identically — zero LAN exposure, and Certmesh/DNS admin endpoints remain `403 Forbidden`.
- **Explicit override**: pass `--workload-bind <ip:port>` to `koi serve` to bind an additional `Role::Workload` listener on a custom bridge or non-Operator port.

### Kubernetes (`koi-k8s`)

| Annotation | Example | Meaning |
| :--- | :--- | :--- |
| `koi.sylin.org/announce` | `"true"` or `"api"` | Opt Kubernetes `Service` into Koi |
| `koi.sylin.org/type` | `"_http._tcp"` | DNS-SD service type (default `_http._tcp`) |
| `koi.sylin.org/exposure` | `"lan_discoverable"` | Exposure policy |
| `koi.sylin.org/scope` | `"lan"` | Network scope tag |
| `koi.sylin.org/scheme` | `"http"` | Optional URL scheme |
| `koi.sylin.org/node-ip` | `"192.168.1.50"` | Explicit node IP override for `NodePort` services |

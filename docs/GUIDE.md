# Koi Operator & Developer Guide

This guide covers every CLI command, HTTP/SSE and MCP endpoint, onboarding mode, local HTTPS routing pattern, and container/Kubernetes integration shipped in Koi today.

---

## 1. Installation & Lifecycle (ADR-049)

Koi runs as a single binary in three progressive scopes:

| Mode | Command | Privileges | What It Enables |
| :--- | :--- | :--- | :--- |
| **Foreground** | `koi serve` | None | Local HTTP/SSE (`127.0.0.1:5641`), mDNS, OCI discovery, manual testing (ephemeral unless `--data-dir` is passed; Certmesh is disabled when unprivileged per ADR-049; interactively opens the existing Koi UI if already running on `--bind`) |
| **Per-user service** | `koi install --apply` | None | Background logon service (`KoiUser` / `systemd --user`) running with `--no-certmesh`: local discovery, OCI watcher, and Operator UI/API on `127.0.0.1:5641` only (no Certmesh, no TLS front-door, no port-53 DNS, no OS trust-store changes) |
| **Whole-machine service** | `koi install --machine --apply` | Admin / `sudo` | Boot service (`Koi` / `koi.service` / OpenRC / FreeBSD `rc.d`), Certmesh `:5642`, Pond `:5643`, portless TLS `:443`, local DNS `:53`, automatic machine-wide Web Root CA, scoped split-DNS, and automatic host firewall rules |

### Platform Support & Maturity Matrix

Koi uses an explicit OS adapter model (`platform::PlatformAdapter`) rather than ad-hoc path guessing:

| Platform / Adapter | Status | Service Manager | Web Root CA | Split-DNS | Firewall Automation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Windows** (`windows`) | **Supported** *(live-verified: Windows 11)* | Task Scheduler (`Koi` / `KoiUser`) | `LocalMachine\Root` (`certutil`) | NRPT + fenced `hosts` | Windows Firewall (Private profile) |
| **Standard Linux** (`linux-default`) | **Supported** *(live-verified: Debian, Ubuntu 24.04.5 LTS, Pop!_OS 24.04, CachyOS/Arch)* | `systemd` (`koi.service`) | Debian/Arch/RHEL CA stores | `systemd-resolved` + fenced `/etc/hosts` | `ufw`, `firewalld`, or `nftables` |
| **Immutable / Atomic Linux** (`linux-immutable`) | **Supported** *(live-verified: Bluefin 44 OSTree/SELinux)* | `systemd` (writable path fallback + `restorecon -F`) | Inherited + SELinux relabel | `systemd-resolved` + fenced `/etc/hosts` | Inherited (`ufw`/`firewalld`/`nftables`) |
| **OpenRC Linux / Alpine** (`linux-openrc`) | **Experimental** *(live-verified: Alpine 3.21 musl)* | `/etc/init.d/koi` (`supervise-daemon`) | `update-ca-certificates` | Fenced `/etc/hosts` | Inherited (`ufw`/`firewalld`/`nftables`) |
| **runit Linux / Void** (`linux-runit`) | **Experimental** *(live-verified: Void Linux musl)* | `/etc/sv/koi/run` (`/var/service/koi`) | `update-ca-certificates` | Fenced `/etc/hosts` | Inherited (`ufw`/`firewalld`/`nftables`) |
| **NixOS** (`linux-nixos`) | **Experimental** *(live-verified: NixOS 26.11)* | Declarative `/etc/nixos/koi.nix` (`systemd`) | `security.pki.certificateFiles` | `networking.extraHosts` | Declarative `networking.firewall` |
| **FreeBSD** (`freebsd`) | **Experimental** *(live-verified: FreeBSD 15.2-RELEASE)* | `/usr/local/etc/rc.d/koi` (`daemon(8)`) | `/usr/local/share/certs` + `certctl rehash` | Fenced `/etc/hosts` | Detection only (`pf`/`ipfw`); manual rules when enabled |
| **macOS** (`macos`) | **Experimental** *(unit-tested only; not hardware-verified)* | `launchd` (`LaunchDaemons` / `LaunchAgents`) | System Keychain (`security`) | `/etc/resolver/<suffix>` + fenced `/etc/hosts` | Manual |

### Durable State, Ephemeral Mode & Transactional Routes

- **Durable mode (`--data-dir <DIR>`):** Persists `certmesh.journal.json`, `dns_records.json`, `views.json`, and `routes.json` as versioned, SHA-256 checksummed envelopes written atomically via temp-file + `sync_all()` + atomic replace. Corrupt or future-schema files fail closed rather than silently resetting state.
- **Ephemeral mode (no `--data-dir`):** Intended for short-lived tests and disposable foreground runs. State lives strictly in memory and resets on restart.
- **Transactional durable state (`routes.json`, `dns_records.json`, `views.json`):** When `--data-dir` is configured, operator route mutations (`PUT /v1/routes`, `DELETE /v1/routes/{prefix}`), durable DNS mutations (`PUT /v1/dns/records`), and saved views (`PUT/DELETE /v1/views`) serialize mutations and persist atomically *before* committing in-memory state or advancing revisions. Validation failures return `400 Bad Request`; persistence I/O failures return `500 Internal Server Error` and leave authoritative state completely unchanged.
- **Route generation invalidation:** Updating a mapped route's upstream, `--path`, or `--loopback-only` flag advances its projected `operator-route` offer generation, immediately invalidating prior readiness evidence until a fresh health check succeeds.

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
  - `--workload-bind <ADDR>`: Optional explicit `Role::Workload` HTTP/SSE listener for containers or local apps (on Linux, `docker0`/`podman0` bridges are also auto-bound on `bind`'s port).
  - `--peer-bind <ADDR>` (default `127.0.0.1:5642`): ML-DSA-65 Certmesh peer & door TCP listener.
  - `--pond-bind <ADDR>`: Optional LAN read-only Pond listener (e.g., `0.0.0.0:5643`).
  - `--tls-bind <ADDR>`: Optional TLS 1.3 SNI front-door (e.g., `0.0.0.0:443` or `0.0.0.0:5644`).
  - `--dns-bind <ADDR>`: Optional cooperative local DNS listener (e.g., `127.0.0.1:53`).
  - `--dns-zone <SUFFIX>`: Local DNS suffix (default `internal`).
  - `--data-dir <DIR>`: Durable state directory for `certmesh.journal.json`, `dns_records.json`, `views.json`, and `routes.json` (omit for intentional ephemeral in-memory operation).
  - `--no-mdns`, `--no-oci`, `--no-certmesh`: Disable ambient mDNS, Docker/Podman OCI watcher, or Certmesh/TLS (used automatically by per-user `koi install`).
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
- `koi explain <TARGET>` — Plain-language causal chain targeting an exact `endpoint_id`, exact `service_id`, or unambiguous service display name.
  - Exact `endpoint_id` (e.g., `ep:docker:api:127.0.0.1:8081`) derives its verdict and recommended action strictly from *that* endpoint (never substituting a healthy sibling).
  - Exact `service_id` (e.g., `svc:operator-route:route:grafana`) aggregates all caller-visible endpoints of that service.
  - Display names matching multiple visible services return an explicit ambiguous diagnostic listing every candidate (noting `operator-route` HTTPS routing precedence if present) instead of guessing.
- `koi dns-put <NAME> <RTYPE> <VALUE> [--ttl 60]` — Upsert an operator-owned durable record in Koi's local DNS zone.
- `koi listen-udp <PORT> [--bind 127.0.0.1] [--from <FILTER>]` — Subscribe to a shared host UDP socket as an NDJSON occurrence stream.
- `koi mcp-serve [--scope <SCOPE>]` — Run the strictly read-only MCP JSON-RPC 2.0 stdio proxy forwarding to the daemon's `POST /v1/mcp` (honors `--url` / `KOI_URL` and optional `--scope`).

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
| `POST /v1/evidence/readiness/batch` | Operator / Bridge | Submit up to `512` readiness reports in one atomic publish pass (`KoiClient::report_readiness_batch` chunks larger sets automatically; used by `koi-k8s`) |
| `PUT /v1/dns/records` | Operator | Upsert durable operator DNS record |
| `POST /v1/udp/listen`, `POST /v1/udp/send` | Operator / Workload | Shared host UDP datagram stream & transmit (accessible to containers via `host.docker.internal:5641`) |
| `GET /v1/routes`, `PUT /v1/routes`, `DELETE /v1/routes/{prefix}` | Read / Operator | Inspect, transactionally upsert, or remove `https://<prefix>.<machine>.<suffix>` SNI routes (rows carry authoritative `service_id` / `endpoint_id` when attributed) |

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
| `POST /v1/certmesh/rename`, `POST /v1/certmesh/renames/{approve,dismiss}` | Operator | Rename a joined machine in place (re-issuing its `MachineWebAuthority`) or approve/dismiss OS hostname drift |
| `GET /v1/certmesh/governance`, `POST /v1/certmesh/duties` | Operator | Inspect Keeper/Operator authority and promote/demote co-keepers (streams `WebRootBundle`) |
| `POST /v1/certmesh/delegate-operator`, `POST /v1/certmesh/reclaim-operator` | Operator | Atomic two-phase Operator delegation and authenticated graceful reclaim |
| `POST /v1/certmesh/recovery-card`, `POST /v1/certmesh/recover` | Operator | Generate passphrase-encrypted Recovery QR Cards and execute Calm Recovery (`epoch + 1`) |
| `GET /v1/certmesh/https-info`, `GET /v1/certmesh/web-root` | Any | Inspect live HTTPS/mesh routes/trust status and download the public Web Root CA `.crt` |
| `GET /v1/certmesh/apple-profile`, `GET /v1/certmesh/onboarding-qr` | Any | Download Apple `.mobileconfig` profile and fetch Phone/Router QR SVG + split-DNS snippets |

### MCP Endpoint (`POST /v1/mcp` and `koi mcp-serve`)

Implements JSON-RPC 2.0 MCP (`2025-03-26`) strictly under `Role::AgentRead` with five tools:
`koi_status`, `koi_query`, `koi_explain`, `koi_attention`, `koi_recent_activity`.

---

## 5. Container & Kubernetes How-To

### Docker & Podman Labels Reference (`workloads::oci`)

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

---

### How-To 1: Expose a Container over Trusted HTTPS (`https://<app>.<host>.<suffix>`)

No reverse-proxy config or container code is required. Publish a port and add `koi.announce`:

```bash
docker run -d --name grafana \
  -p 3000:3000 \
  --label koi.announce=grafana \
  --label koi.health=/api/health \
  grafana/grafana
```

Or in `compose.yml`:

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

What Koi does automatically:
1. Detects the container over Docker Desktop's named pipe (`\\.\pipe\docker_engine`), `/var/run/docker.sock`, or `podman.sock`.
2. Maps **`https://grafana.<host>.internal`** on Koi's TLS 1.3 `:443` front-door pointing to the container's published port.
3. Announces the route over `_koi-route._tcp` mDNS so every other machine in your Certmesh space resolves and trusts **`https://grafana.<host>.internal`** automatically.
4. Withdraws the route and DNS entry immediately when the container stops.

---

### How-To 2: Keep a Container at Direct `<host>.<suffix>:<port>` (No `:443` Proxy)

If you want a container discovered in Koi and reachable directly at `<host>.internal:<exposed_port>` **without** creating an `https://<app>.<host>.internal` subdomain route:

- **HTTP service on a direct port** — add `koi.route=port` (or `koi.https=false`):

```bash
docker run -d --name raw-api \
  -p 18080:8080 \
  --label koi.announce=raw-api \
  --label koi.route=port \
  my-api:latest
# Reachable at http://<host>.internal:18080 (visible in Koi Services, no :443 route)
```

- **Non-HTTP TCP / UDP service** (databases, brokers, game servers) — set `koi.type`:

```yaml
services:
  postgres:
    image: postgres:17
    ports:
      - "5432:5432"
    labels:
      koi.announce: "postgres"
      koi.type: "_postgres._tcp"
      koi.health: "tcp"
# Reachable at postgres://<host>.internal:5432
```

---

### How-To 3: Talk to Host Koi from Inside a Container (`http://host.docker.internal:5641`)

Containers that need to **discover LAN/mesh services**, **stream or send host UDP datagrams**, or **self-register endpoints** use the **exact same URL** across Windows, macOS, and Linux: **`http://host.docker.internal:5641`** *(or `http://host.containers.internal:5641` on Podman)*.

How it works under the hood:
- **Windows & macOS**: Docker Desktop and Podman Machine proxy `host.docker.internal:5641` onto host loopback automatically.
- **Linux**: Koi automatically discovers local container bridge interfaces (`docker0`, `podman0`, `cni-podman0` — even if Docker starts after `koi.service`) and binds a scoped **`Role::Workload`** listener on the bridge IP at port `5641` (for example `172.17.0.1:5641`), plus configures an interface-scoped `ufw`/`firewalld` rule (`in on docker0`). Your physical LAN (`192.168.x.x`) still cannot reach `:5641`.
- **Optional override**: pass `--workload-bind <ip:port>` to `koi serve` to bind an explicit `Role::Workload` listener on a custom bridge or non-Operator port.

#### Standard Compose snippet (works identically on Windows, macOS, and Linux)

```yaml
services:
  my-agent:
    image: my-app:latest
    extra_hosts:
      - "host.docker.internal:host-gateway"
    environment:
      KOI_URL: "http://host.docker.internal:5641"
```

#### 1. Verify host Koi visibility & query services from inside a bridge container

```bash
docker run --rm --add-host=host.docker.internal:host-gateway curlimages/curl:latest \
  -s http://host.docker.internal:5641/v1/status

docker run --rm --add-host=host.docker.internal:host-gateway curlimages/curl:latest \
  -s -X POST http://host.docker.internal:5641/v1/query \
  -H "Content-Type: application/json" \
  -d '{"source":"services","output":"rows","query":{}}'
```

#### 2. Stream host UDP datagrams over SSE and reply from inside a bridge container

Bridge containers normally cannot bind host LAN UDP sockets or receive LAN broadcasts/multicast. With Koi's demand-driven `UdpHub`, the container subscribes over HTTP SSE and Koi opens the real host UDP socket only while the stream is active:

```bash
# Subscribe to UDP datagrams arriving on host port 19456 (streamed as base64 SSE events)
docker run --rm --add-host=host.docker.internal:host-gateway curlimages/curl:latest \
  -s -N -X POST http://host.docker.internal:5641/v1/udp/listen \
  -H "Content-Type: application/json" \
  -d '{"bind_addr":"0.0.0.0","port":19456}'

# Send a UDP datagram back out through that active host binding
docker run --rm --add-host=host.docker.internal:host-gateway curlimages/curl:latest \
  -s -X POST http://host.docker.internal:5641/v1/udp/send \
  -H "Content-Type: application/json" \
  -d '{"bind_addr":"0.0.0.0","port":19456,"target":"192.168.1.50:9000","payload_b64":"cG9uZw=="}'
```

When the container disconnects, Koi immediately closes the host UDP socket.

#### 3. Self-register endpoints from inside a container (`PUT /v1/offers`)

```bash
docker run --rm --add-host=host.docker.internal:host-gateway curlimages/curl:latest \
  -s -X PUT http://host.docker.internal:5641/v1/offers \
  -H "Content-Type: application/json" \
  -d '{
    "owner": "my-worker",
    "offers": [{
      "stable_id": "http",
      "generation": "v1",
      "service_name": "worker",
      "kind": "_http._tcp",
      "host": "my-host",
      "address": "127.0.0.1",
      "port": 18085,
      "locality": "lan",
      "network_scope": "lan",
      "exposure": "lan_discoverable",
      "lifetime": "session",
      "readiness": { "mode": "declared" },
      "origin": "docker"
    }]
  }'
```

**Security boundary on the Linux container bridge (`Role::Workload`)**:
- **Allowed**: reading `services`, `endpoints`, `evidence`, `offers`, `mdns_records`, `dns_records`, `udp_bindings`, `views`; streaming/sending UDP (`/v1/udp/*`); reporting readiness; and calling `PUT /v1/offers` under any non-reserved app owner name.
- **Forbidden (`403`)**: overwriting Koi's reserved internal owners (`mdns`, `docker`, `podman`, `kubernetes`, `koi-routes`, `koi-door`), mutating durable operator DNS (`PUT /v1/dns/records`), reading private Certmesh tables, or invoking any Certmesh admin ceremony (`/v1/certmesh/*`).

---

### How-To 4: Run the Container Integration Test Suite

```bash
# Always-on deterministic E2E tests (no Docker daemon required)
cargo test -p koi --test container_integration

# Full live Docker test against your running host Koi on 127.0.0.1:5641
# (tests host.docker.internal:5641, live UDP SSE + reply, https://<app>.<host>.<suffix>, and koi.route=port)
cargo test -p koi --test container_integration -- --ignored --nocapture
```

---

### Kubernetes (`koi-k8s`)

| Annotation | Example | Meaning |
| :--- | :--- | :--- |
| `koi.sylin.org/announce` | `"true"` or `"api"` | Opt Kubernetes `Service` into Koi |
| `koi.sylin.org/type` | `"_http._tcp"` | DNS-SD service type (default `_http._tcp`) |
| `koi.sylin.org/exposure` | `"lan_discoverable"` | Exposure policy |
| `koi.sylin.org/scope` | `"lan"` | Network scope tag |
| `koi.sylin.org/scheme` | `"http"` | Optional URL scheme |
| `koi.sylin.org/node-ip` | `"192.168.1.50"` | Explicit node IP override for `NodePort` services |

# Local developer and MCP guide

This guide covers using Koi on a single workstation or laptop for local HTTPS, Docker and Podman Compose discovery, container-to-host access, and read-only AI coding agent integration (MCP).

> Platform note: Windows 11 and Linux (`systemd`, including immutable OSTree hosts) are live-verified. On macOS use `koi install --user` to preview the LaunchAgent and append `--apply` to install it from a logged-in desktop session. Physical Mac acceptance is pending.

## Single-machine expectations: per-user vs. whole-machine

Choose the install scope based on whether you need browser-trusted local HTTPS:

- Per-user mode (`koi install --apply` or unprivileged `koi serve`) needs no administrator rights and never touches OS trust stores, port 53, or host firewalls. It runs with `--no-certmesh` on `127.0.0.1:5641` and gives you mDNS discovery, Docker/Podman container tracking, `koi explain`, and read-only MCP. It does not provide local HTTPS or `.internal` split-DNS.
- Whole-machine mode (`koi install --machine --apply`, elevated) enables local HTTPS (`https://<app>.<machine>.internal`), `.internal` split-DNS, and automatic OS Web Root CA installation. Even on a single laptop, you create a 1-machine space in the web UI (run `koi launch`, open Certmesh, and select "Create space") to mint your name-constrained `.internal` CA and record your 24-word recovery sheet.

### Keeping routes private on a roaming laptop

By default, `koi install --machine --apply` binds LAN-facing Pond (`0.0.0.0:5643`), TLS (`0.0.0.0:443`), and Certmesh peer (`0.0.0.0:5642`), and opens `5642/tcp`, `443/tcp`, and `5353/udp` in the host firewall (Private profile on Windows; global rules on Linux `ufw`/`firewalld`/`nftables`).

To keep individual local dev apps restricted to your own machine:

```bash
# Reject non-loopback connections before proxying
koi map admin 8080 --loopback-only
```

For Docker/Podman containers, binding a port to `127.0.0.1` (`-p 127.0.0.1:3000:3000`) automatically sets exposure to `local_only`. Publishing on all interfaces (`-p 3000:3000`) sets `lan_discoverable` unless you override it with `koi.exposure: "local_only"`.

If you want local HTTPS on a single laptop without opening any LAN listeners at all, run Koi elevated in the foreground (or adjust your service unit) with loopback-only binds and no `--pond-bind`:

```bash
sudo ./target/release/koi serve \
  --data-dir /var/lib/koi \
  --bind 127.0.0.1:5641 \
  --peer-bind 127.0.0.1:5642 \
  --tls-bind 127.0.0.1:443 \
  --dns-bind 127.0.0.1:53 \
  --auto-system-trust
```

### Hostname ergonomics (`<machine>`)

Local HTTPS URLs follow `https://<prefix>.<machine>.<suffix>` (default suffix `internal`). Koi derives `<machine>` by lowercasing and sanitizing your OS hostname into an RFC-1123 DNS label (for example, `DESKTOP-9X4K2M` becomes `desktop-9x4k2m`).

If you prefer a shorter name such as `dev` (`https://app.dev.internal`), rename the machine in place in the Certmesh UI (or via `POST /v1/certmesh/rename`), which re-issues its 30-day `MachineWebAuthority` for the new name.

## Local HTTPS with `koi map` and Docker/Podman Compose

### Map a local dev server

```bash
# Expose localhost:3000 at https://web.<machine>.internal
koi map web 3000

# Restrict an admin tool to loopback browsers only
koi map admin 8080 --loopback-only

# Inspect health and causal readiness for a route
koi explain web

# List or remove routes
koi routes
koi unmap web
```

Updating a route's upstream, `--path`, or `--loopback-only` flag advances its offer generation and invalidates old readiness evidence until a fresh probe passes.

Every mapped route automatically upgrades legacy local HTTP apps to TLS 1.3 preferring hybrid post-quantum `X25519MLKEM768` (with classical fallback for older clients and zero-drop certificate rotation). Run `koi explain --check https://web.<machine>.internal` to verify the negotiated TLS key-exchange group, or open **Network → Quantum & CBOM** in the UI to inspect handshake ratios and download a CycloneDX 1.6 CBOM. For local tools that expect ACME v2 (including RFC 9773 ARI and 7-day `shortlived` leaves) or an OpenSSH CA, see [docs/SECURITY-FEATURES.md](SECURITY-FEATURES.md) and [docs/API.md](API.md).

### Label Docker or Podman Compose services

Add `koi.announce` to any container with published ports. Koi reads Docker/Podman Compose labels (`com.docker.compose.project`/`service`, `io.podman.compose.project`/`service`) to keep stable service identities across container recreations.

```yaml
services:
  api:
    image: my-api:dev
    ports:
      - "127.0.0.1:8080:8080"
    labels:
      koi.announce: "api"
      koi.health: "/healthz"

  postgres:
    image: postgres:17
    ports:
      - "127.0.0.1:5432:5432"
    labels:
      koi.announce: "postgres"
      koi.type: "_postgres._tcp"
      koi.health: "tcp"
```

Container behaviors for local development:
- Koi watches `DOCKER_HOST` first (supporting `tcp://`, `unix://`, and Windows `npipe://`), followed by default Docker and Podman sockets (`/var/run/docker.sock`, `/run/podman/podman.sock`, rootless `$XDG_RUNTIME_DIR/podman/podman.sock`, `$XDG_RUNTIME_DIR/docker.sock`, Windows `\\.\pipe\docker_engine`, `\\.\pipe\podman-machine-default`).
- Add `koi.route: "port"` (or `koi.https: "false"`) to skip `:443` subdomain mapping while keeping the service discoverable at `<host>.internal:<port>`.
- Containers using `network_mode: host` report no `PublicPort` in the OCI API, so Koi's OCI watcher emits no offer for them. Map host-networked apps manually with `koi map <name> <port>`.

## Talking to host Koi from inside a container

Containers that query services, stream host UDP datagrams over SSE, or self-register offers connect to `http://host.docker.internal:5641` (or `http://host.containers.internal:5641` on Podman):

```yaml
services:
  my-worker:
    image: my-worker:dev
    extra_hosts:
      - "host.docker.internal:host-gateway"
    environment:
      KOI_URL: "http://host.docker.internal:5641"
```

Platform nuances to know:
- On Linux, Koi polls every 10 seconds for `docker0`, `podman0`, and `cni-podman0` and auto-binds a scoped `Role::Workload` listener on the bridge IP at port `5641` (plus an interface-scoped `ufw`/`firewalld` rule). It does not auto-bind custom Docker Compose `br-*` bridge networks; pass `--workload-bind <bridge-ip:5641>` if you need a custom bridge IP.
- On Windows and macOS, Docker Desktop proxies `host.docker.internal:5641` directly onto host loopback (`127.0.0.1:5641`), which currently runs as `Role::Operator` (see [SECURITY.md](../SECURITY.md#listener-and-caller-authentication-matrix)). If you run untrusted containers on Windows or macOS, bind `--workload-bind 127.0.0.1:5645` and point `KOI_URL` to port `5645`.

For raw `curl` examples (`POST /v1/query`, `POST /v1/udp/listen`, `POST /v1/udp/send`, `PUT /v1/offers`), see [docs/API.md](API.md).

## Browser and developer runtime CA trust

When a space is created on a whole-machine install, Koi installs the public Web Root CA into the OS trust store (and reconciles a fenced `hosts` block so Chromium browsers with DNS-over-HTTPS still resolve `.internal`).

Other tools maintain separate trust stores or strict revocation checks:

- Firefox: Firefox uses its own NSS trust store by default. Set `security.enterprise_roots.enabled` to `true` in `about:config`, or import the CA PEM downloaded from `http://127.0.0.1:5641/v1/certmesh/web-root`.
- Windows curl with Schannel can require revocation information that Koi's private CA does not supply. See [Windows certificate checks](GUIDE.md#windows-certificate-checks) for a PowerShell 7 example and the limits of that check.
- Node.js, Python, and containers: Download the public Web Root CA PEM and pass it via environment variables:
  ```bash
  curl -fsSL http://127.0.0.1:5641/v1/certmesh/web-root -o koi-root.crt

  # Node.js
  NODE_EXTRA_CA_CERTS=./koi-root.crt node app.js

  # Python (requests / httpx / urllib3)
  REQUESTS_CA_BUNDLE=./koi-root.crt SSL_CERT_FILE=./koi-root.crt python app.py
  ```
- Per-user trust store (`koi trust-web-root --user`): Fetches the Web Root CA from `--url` (pointing at a running whole-machine daemon or Pond endpoint) and installs it into `CurrentUser\Root` on Windows or `login.keychain-db` on macOS without administrator privileges. Linux and NixOS do not support per-user system trust stores (the command returns `Unsupported`), and FreeBSD treats `--user` as a no-op.

## AI coding agents (MCP)

Koi exposes a read-only JSON-RPC 2.0 MCP server (`2025-03-26`) under `Role::AgentRead` with MCP tool annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`), **9 read-only tools** (`koi_find`, `koi_routes`, `koi_doctor`, `koi_crypto_posture`, `koi_explain`, `koi_status`, `koi_query`, `koi_attention`, `koi_recent_activity`), **5 live resources** (`koi://status`, `koi://routes`, `koi://doctor`, `koi://crypto/posture`, `koi://crypto/cbom`), and **3 guided workflow prompts** (`diagnose-service`, `fleet-health-audit`, `security-cbom-review`). Agents cannot modify routes, DNS, offers, or Certmesh trust.

Generate ready-to-paste client configs or run agent-friendly JSON queries from the CLI:

```bash
koi mcp-config --client claude
koi mcp-config --client cursor --http
koi find --kind mcp --json
koi doctor --json
koi posture --cbom
```

Two transports are available:
- Stdio proxy: `koi mcp-serve` (forwards to `KOI_URL` / `--url`, default `http://127.0.0.1:5641/v1/mcp`, with optional `--scope lan`).
- Streamable HTTP: `POST http://127.0.0.1:5641/v1/mcp` (optional `x-koi-scope` header).

### Copy-paste client configurations

Claude Code (`claude mcp add` or `.mcp.json`):

```bash
# Stdio (recommended when koi is on PATH)
claude mcp add koi -- koi mcp-serve

# Or Streamable HTTP directly against the running daemon
claude mcp add --transport http koi http://127.0.0.1:5641/v1/mcp
```

Cursor (`.cursor/mcp.json`) or Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "koi": {
      "command": "koi",
      "args": ["mcp-serve"]
    }
  }
}
```

VS Code (`.vscode/mcp.json`, Streamable HTTP):

```json
{
  "servers": {
    "koi": {
      "type": "http",
      "url": "http://127.0.0.1:5641/v1/mcp"
    }
  }
}
```

### What an agent can ask Koi

With Koi connected, your coding agent can answer questions directly from live state without guessing ports or tailing container logs:
- "Where are all MCP servers or local AI models running?": calls `koi_find` with `{"kind": "mcp"}` (or `{"query": "ollama"}`) and receives exact HTTPS URLs and endpoints in one call.
- "Why is `grafana` failing health checks?": calls `koi_explain` with `{"target": "grafana"}` (or `active_check: true` on an HTTPS hostname) and receives the exact endpoint verdict, negotiated PQ TLS key-exchange group, observer detail (such as `HTTP 503`), and `next_action`.
- "Is the fleet healthy and post-quantum ready?": calls `koi_doctor` or `koi_crypto_posture` (with `include_cbom: true` for a live CycloneDX 1.6 CBOM), or reads live `koi://doctor` and `koi://crypto/cbom` resources.
- One-click workflows: invoke MCP prompts `diagnose-service`, `fleet-health-audit`, or `security-cbom-review`.

See the full AI agent & MCP guide in [docs/MCP.md](MCP.md) and wire reference in [docs/API.md](API.md#5-mcp-json-rpc-20-reference).

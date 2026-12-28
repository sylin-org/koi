# @sylin-org/koi

**Koi** is a single-binary local-network daemon for zero-config mDNS discovery, split-horizon DNS, local and mesh HTTPS routing, readiness probing, UDP bridging, post-quantum Certmesh trust (ML-DSA-65 + hybrid ML-KEM), and an MCP server (`2025-03-26`).

Install it globally or run it on demand with `npx`. Both `koi` and the optional Kubernetes bridge `koi-k8s` are unpacked from SHA-256-verified GitHub release archives.

## Install

Requires Node.js 18+.

```sh
npm install -g @sylin-org/koi
koi --version
koi doctor
```

Or run on demand with `npx`:

```sh
npx @sylin-org/koi doctor
npx @sylin-org/koi find
npx @sylin-org/koi mcp --help
```

## Everyday CLI

Koi organizes its CLI around four intent groups:

| Intent | Examples | What it does |
| --- | --- | --- |
| **Find** | `koi find`, `koi ask endpoints --json` | Discover services, hosts, and ready endpoints on the LAN or mesh |
| **Offer** | `koi map grafana 3000`, `koi routes` | Announce a local service, register HTTPS routes, and attach readiness probes |
| **Mesh** | `koi space status`, `koi space join JOIN_STRING` | Manage post-quantum Certmesh identity, peer trust, and ACME/ARI certificates |
| **Run** | `koi run --port 3000 grafana -- <cmd>`, `koi env`, `koi trust bundle` | Launch companion apps with `KOI_URL`, scoped tokens, and combined CA bundles |

Diagnostics and unattended operations:

```sh
koi doctor           # Check daemon health, DNS, system trust, and mesh posture
koi doctor --fix     # Repair drifted DNS or system trust automatically
koi cert posture
koi peer add 192.0.2.1
koi logs --tail 50   # Inspect rotating redacted daemon logs
```

## Companion App Environment Contract

Apps launched via `koi run --port 3000 grafana -- app` or configured with `koi env` receive a uniform, portable set of variables:

- `KOI_URL` — local Koi HTTP API base URL (default `http://127.0.0.1:5641`)
- `KOI_TOKEN_FILE` — path to a scoped workload bearer token file
- `KOI_CA_BUNDLE` — combined system + Koi trust CA PEM path (generated via `koi trust bundle`)
- `KOI_DISABLED=1` — opt-out convention for apps that run offline without Koi

See the [App Environment Contract](https://github.com/sylin-org/koi/blob/main/docs/spec/app-env-contract.md) for all 14 variables and integration tiers.

## Node.js / TypeScript Client

This package also exports a zero-dependency ESM client for Koi's local `/v1/` API (with bundled TypeScript definitions):

```js
import { KoiClient } from "@sylin-org/koi";

const koi = new KoiClient(process.env.KOI_URL ?? "http://127.0.0.1:5641");
const status = await koi.status();
const posture = await koi.cryptoPosture();
```

## MCP Server for AI Agents

Point any MCP-compatible client (Claude Desktop, Cursor, Antigravity, etc.) at Koi over stdio:

```json
{
  "mcpServers": {
    "koi": {
      "command": "npx",
      "args": ["-y", "@sylin-org/koi", "mcp"]
    }
  }
}
```

## Supported Platforms

| OS | Architecture | libc / Format |
| --- | --- | --- |
| Windows | `x64` | Native `.zip` |
| macOS | `x64`, `arm64` | Native `.tar.gz` |
| Linux | `ia32` | static i686 musl archive from the next release |
| Linux | `x64`, `arm64` | `glibc` and static `musl` `.tar.gz` |

## Downloads, Integrity & Offline Use

During `postinstall` (or on first launch if deferred), the launcher downloads the matching release archive from [GitHub Releases](https://github.com/sylin-org/koi/releases), verifies its SHA-256 digest against the immutable `checksums.json` shipped inside this package, and extracts `koi` and `koi-k8s` into `vendor/`.

- `KOI_SKIP_DOWNLOAD=1` — defer binary download until first invocation
- `KOI_LINUX_LIBC=musl|gnu` — override automatic Linux libc detection

After installation, Node.js simply invokes the local native binary. For hosts without Node.js, install the `.deb`, `.rpm`, Homebrew, Scoop, WinGet, or standalone archive directly from [GitHub Releases](https://github.com/sylin-org/koi/releases), or install via Cargo (`cargo install --locked koi-daemon`).

## Links

- [Documentation & Architecture](https://github.com/sylin-org/koi#readme)
- [Homelab Deployment Guide](https://github.com/sylin-org/koi/blob/main/docs/HOMELAB.md)
- [App Environment Contract](https://github.com/sylin-org/koi/blob/main/docs/spec/app-env-contract.md)
- [Security Features & Threat Model](https://github.com/sylin-org/koi/blob/main/docs/SECURITY-FEATURES.md)
- [MCP Integration](https://github.com/sylin-org/koi/blob/main/docs/MCP.md)
- License: Dual-licensed under Apache-2.0 OR MIT

For read-only global installs the launcher uses a versioned per-user cache and checks the pinned archive before use.

# @sylin-org/koi

Koi is a single-binary local-network daemon for mDNS discovery, split-horizon DNS, local/mesh HTTPS routing, readiness probing, UDP bridging, post-quantum Certmesh trust (ML-DSA-65 + hybrid ML-KEM), and an MCP server (`2025-03-26`).

## Install and run

The launcher requires Node.js 18 or later and supports Windows x64, macOS x64/arm64, and Linux x64/arm64 (glibc and musl).

```sh
npm install -g @sylin-org/koi
koi --version
koi doctor
```

Or run on demand with `npx` (including as an MCP stdio server for AI coding tools):

```sh
npx @sylin-org/koi doctor
npx @sylin-org/koi mcp-serve
```

Both `koi` and the optional Kubernetes bridge `koi-k8s` are installed from the verified release archive.

## Node.js / TypeScript client

The package also exports a zero-dependency ESM client for Koi's local `/v1/` API:

```js
import { KoiClient } from "@sylin-org/koi";

const koi = new KoiClient("http://127.0.0.1:5641");
const status = await koi.status();
const posture = await koi.cryptoPosture();
```

## Downloads and offline use

During installation (or on first launch if the binary is missing), the package downloads the matching native release archive from GitHub Releases, verifies its SHA-256 digest against the pinned `checksums.json`, and extracts `koi` and `koi-k8s` into `vendor/`. Set `KOI_SKIP_DOWNLOAD=1` to defer the download until first launch, or `KOI_LINUX_LIBC=musl|gnu` to override Linux libc detection.

After installation, Node.js only launches the local native binary. On a machine without Node.js or network access, copy the matching [native release archive](https://github.com/sylin-org/koi/releases) and run the extracted binary directly.

[Project documentation](https://github.com/sylin-org/koi#readme) · [Security features](https://github.com/sylin-org/koi/blob/main/docs/SECURITY-FEATURES.md) · [MCP integration](https://github.com/sylin-org/koi/blob/main/docs/MCP.md)

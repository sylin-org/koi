# Koi Polyglot Reference SDKs

Minimal, zero-external-dependency reference clients for Koi's versioned `/v1/` HTTP API, OpenMetrics `/metrics`, typed error codes, and `KOI/2` member-identity preface parsing:

- **Python 3** (`sdk/python/koi_client.py`): stdlib `urllib.request` + `json`
- **Node.js ESM** (`sdk/node/koi-client.mjs`): built-in `fetch`
- **Go** (`sdk/go/koi.go`): stdlib `net/http` + `encoding/json`
- **Rust** (`crates/koi-wire`): first-party typed wire contract + async `KoiClient`

All clients obey Koi's local trust boundary:
- Never follow external proxies when talking to loopback (`127.0.0.1:5641`).
- Surface machine-readable `code` + human `error` fields on non-2xx responses.
- Treat `KOI/2` prefaces as strictly verified only when read from Koi's local Unix socket (`/var/run/koi-mesh.sock`) or Windows named pipe (`\\.\pipe\koi-mesh-v1`).

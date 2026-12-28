# AI Agents & MCP Integration (`2025-03-26`)

Koi exposes service discovery, route diagnostics and security posture through a read-only MCP server. It cannot change DNS, publish offers or approve membership.

The HTTP transport runs tools under `Role::AgentRead`. It preserves the caller’s network scope and clears the workload owner prefix. Do not rely on owner grants to limit MCP reads. The LAN Pond rejects MCP. Use `--scope lan` with the stdio proxy or `x-koi-scope: lan` with HTTP to narrow network-scoped queries. An existing caller scope takes precedence. The scope hides loopback-only routes. It does not restrict tables without a network-scope field.

`initialize` returns workflow instructions. `tools/list` includes `readOnlyHint` and `idempotentHint` annotations. An explicit active route check can still generate network traffic.

## 1. Connect an MCP Client in Seconds

Koi supports both **stdio** (`koi mcp-serve`, max 1 MiB per JSON-RPC line) and **Streamable HTTP** (`POST http://127.0.0.1:5641/v1/mcp`, blocked with `403` on Pond).

Generate ready-to-paste client configs directly from the CLI:

```bash
# Claude Code CLI one-liner (stdio or Streamable HTTP)
koi mcp-config --client claude
koi mcp-config --client claude --http

# Generic / Cursor / Claude Desktop JSON
koi mcp-config --client generic
koi mcp-config --client cursor --http

# Scope a stdio proxy strictly to LAN-visible services
koi mcp-serve --scope lan
```

When the Operator API is protected with `--require-token`, `koi mcp-serve` automatically reads the local loopback operator token from `KOI_DATA_DIR` without exposing it to the MCP client or placing it in URLs.

---

## 2. Supported MCP `2025-03-26` Methods

| Method | Purpose |
| :--- | :--- |
| `initialize` | Negotiates `2025-03-26`, advertises `tools`, `resources`, and `prompts` capabilities, and returns agent `instructions`. |
| `notifications/initialized` | Notification acknowledged with no JSON-RPC body (`202 Accepted` over HTTP). |
| `ping` | Lightweight liveness check (`{}`). |
| `tools/list` | Lists all 9 read-only tools with JSON Schemas and `readOnlyHint`/`idempotentHint` annotations. |
| `tools/call` | Executes one tool and returns both pretty text (`content[0].text`) and typed JSON (`structuredContent`). |
| `resources/list` | Lists the 5 live `koi://` JSON / CycloneDX resources. |
| `resources/read` | Reads a live `koi://` resource snapshot by URI. |
| `prompts/list` | Lists the 3 guided diagnostic and security audit prompts. |
| `prompts/get` | Expands a prompt template with arguments into ready-to-run user instructions. |

---

### Query discovery

Call `tools/list` before building a query. Find the tool with `name` equal to `koi_query`. The source enum and `_meta["koi/schemas"]` come from the same read permit. Each key is an allowed source and its value describes the fields and operations for that source. Read the literal key `koi/schemas` including the slash.

```js
const tool = reply.result.tools.find(t => t.name === "koi_query")
const endpoints = tool?._meta?.["koi/schemas"]?.endpoints
```

Refresh discovery when the connection or scope changes. Koi checks the permit again on `tools/call`. See [the query reference](API.md#request-queryrequest) for the wire shape and [grant tests](../crates/koi/tests/verify_grants.rs) for the discovery checks.

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"koi_query","arguments":{"source":"endpoints","query":{"group_by":["kind"],"aggregate":{"n":{"op":"count"}}}}}}
```

## 3. MCP Tools (9 Read-Only Tools)

| Tool | Required args | Optional args | What it returns |
| :--- | :--- | :--- | :--- |
| `koi_find` | None | `query` (substring), `kind` (`all`, `https`, `mcp`, `ai`, `lan`), `limit` (`1`–`100`, default `50`) | Search local and mesh HTTPS routes, containers, LAN endpoints and model or MCP servers. |
| `koi_routes` | None | None | All caller-visible local and mesh TLS 1.3 SNI HTTPS routes plus OS Web Root trust and split-DNS status. |
| `koi_explain` | `target` (name, `service_id`, `endpoint_id`, hostname or URL) | `active_check` (boolean, default `false`) | Plain-language causal chain (`discovery`, `dns`, `endpoint`, `readiness`, plus live `system_dns`/`tcp`/`tls` KX group/`http` when `active_check: true` on an eligible route). |
| `koi_doctor` | None | None | Structured host & mesh health summary: daemon version/revision/sealing, HTTPS/DNS trust, joined vs. unreachable peers, post-quantum posture, and attention count. |
| `koi_crypto_posture` | None | `include_cbom` (boolean, default `false`) | Live post-quantum readiness (`ML-DSA-65`, `pq_only` peer ML-KEM, HTTPS PQ vs. classical handshake ratio, custody summary) and optional CycloneDX 1.6 CBOM. |
| `koi_status` | None | None | Daemon version, git commit, uptime, state revision, fact-table counts, atomic counters, and attention count. |
| `koi_query` | `source` (`snake_case` table name) | `output` (`rows`, `exists`, `count`, `count_services`), `query` (`WireQuery`) | Query a source advertised by the current discovery permit. |
| `koi_attention` | None | None | Current human-actionable warnings (single/missing keeper, stale roster, pending knocks, unavailable observers). |
| `koi_recent_activity` | None | `limit` (`1`–`256`, default `64`) | Bounded recent operational transitions recorded by the kernel. |

---

## 4. Live MCP Resources (`koi://`)

Attach or read live snapshots directly without constructing tool queries:

| URI | MIME type | Contents |
| :--- | :--- | :--- |
| `koi://status` | `application/json` | Daemon status, build metadata, table counts, and counters. |
| `koi://routes` | `application/json` | Active local & mesh HTTPS routes, Web Root trust, and split-DNS state. |
| `koi://doctor` | `application/json` | Structured host & fleet diagnostic summary. |
| `koi://crypto/posture` | `application/json` | Live post-quantum transport posture, handshake ratios, and custody probe. |
| `koi://crypto/cbom` | `application/vnd.cyclonedx+json` | Live CycloneDX 1.6 Cryptography Bill of Materials. |

---

## 5. Guided MCP Prompts

| Prompt | Arguments | Workflow |
| :--- | :--- | :--- |
| `diagnose-service` | `service` (required) | Runs `koi_find` → `koi_explain` (`active_check: true` when an HTTPS route exists) → `koi_recent_activity` and reports exact root cause and next step. |
| `fleet-health-audit` | None | Runs `koi_doctor`, `koi_attention`, and `koi_routes` to summarize daemon, trust, peer mesh, and DNS health. |
| `security-cbom-review` | None | Runs `koi_crypto_posture` (`include_cbom: true`) and `koi_doctor` to audit PQ-only peer links, HTTPS PQ ratio, custody posture, and CBOM assets. |

---

## 6. Matching Agentic CLI Reference

Shell-based coding agents and automation scripts get the exact same live facts with deterministic, non-interactive JSON output:

```bash
# Discover MCP / AI / HTTPS services across the whole fleet
koi find --kind mcp --json
koi find ollama --json

# One-command host & mesh health check (exits non-zero on failures)
koi doctor
koi doctor --json

# Root-cause route diagnostic including negotiated PQ TLS key-exchange group
koi explain --check --json https://koi.lab.internal

# Inspect post-quantum posture or export a live CycloneDX 1.6 CBOM
koi posture
koi posture --cbom

# Generate zero-TOFU OpenSSH host stanzas or CA known_hosts line
koi ssh-config
koi ssh-config --known-hosts-ca

# Query or stream any of the 12 in-memory fact tables as JSON/NDJSON
koi ask services groupby kind aggregate count
koi watch links --format ndjson
```

## Reading doctor results

Compare the peers check in `koi doctor --json` with `koi ask links --json` under the same identity. The tool and `koi://doctor` count a joined peer as verified only when its address is present and proven. Missing addresses and unproven joins are included in the pending or unreachable total. A degraded result warrants inspection even when the diagnostic itself completed. If `peers.complete` is false, check Operator access, daemon connectivity and client version before drawing conclusions about membership. Diagnosis never grants trust.

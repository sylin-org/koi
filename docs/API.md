# Koi HTTP, SSE, `linqr`, and MCP API reference

This reference covers the Koi 2.1 development API, SSE streams and read-only MCP tools. Use the [OpenAPI 3.1 contract](spec/openapi-v1.yaml) and [replay fixtures](spec/README.md) from the same revision as the daemon. For process integration see the [app environment contract](spec/app-env-contract.md).

## 1. Authentication, roles, and errors

`GET /v1/certmesh/https-info` exposes the effective policy through `system_trust`. Machine services default to `--os-dns auto` and bind DNS to `127.0.0.1:5354` on Unix or `127.0.0.1:53` on Windows. Direct `serve` needs an explicit `--dns-bind` to start UDP/TCP. The policy is independent of Web Root trust.

| `split_dns_method` | Meaning |
| --- | --- |
| `systemd-resolved`, `macos-resolver`, `local_unbound`, `nrpt` | Static native delegation. Dynamic records stay in memory. Windows selects NRPT alone in `native` mode. |
| `hosts`, `nrpt+hosts` | Ephemeral managed fence, with NRPT in Windows auto mode when available. |
| `hosts (competing global DNS=)`, `hosts (NRPT unavailable)` | Fallback active. See `detail` for the warning. |
| `off` | Intentionally disabled. `split_dns_configured` is false. An active check skips system resolution and probes the verified route directly. |
| `none`, `retrying` | No active integration or an unsuccessful update. Check `detail` and elevation. |

A successful active method sets `split_dns_configured` to true. A fence is never evidence that a native-only method is healthy. A clean shutdown removes ephemeral fences, leaving native rules and machine trust installed.

### Listener-bound caller roles

Each listener sets the default role. A valid scoped workload bearer on an Operator or Workload listener sets the request’s `CallerContext` to Workload. The kernel applies the grant before caller filters, counts and projections. The management listener binds only to loopback.

- Send exactly one `Host` with the bound IP or loopback `localhost`, optionally followed by the listener port. Wildcard listeners accept loopback and the selected LAN IPv4 address. Workload accepts `host.docker.internal` and `host.containers.internal`. Operator and Pond accept the active built-in HTTPS names at the front-door port. Invalid authorities return 403.
- For unsafe methods a supplied `Origin` must equal the listener scheme and Host. Cross-site `Sec-Fetch-Site` is denied. Native clients may omit both. JSON inputs require a JSON content type and have a 2 MiB limit. Each listener shares 64 SSE slots across endpoints, returning 429 on overflow.
- In optional `--require-token` mode send exactly one `Authorization: Bearer <token>` or `x-koi-token: <token>` header to every Operator `/v1/*` endpoint. Missing, ambiguous or wrong credentials return 401. Use `KoiClient::with_token` or the [local CLI workflow](GUIDE.md#optional-operator-token). Rotation occurs on each start. All API responses set `Cache-Control: no-store`. Responses deny framing, content sniffing and referrer disclosure.
- Pond and Workload route views exclude loopback-only mappings, clear upstream sockets, omit attribution IDs and withhold system trust and network posture. This applies to route lists, HTTPS information and UI streams. Activity is Operator-only.

| Role | Assigned on | Capabilities |
| :--- | :--- | :--- |
| `Role::Operator` | `--bind` (`127.0.0.1:5641`), loopback `:443` | Full read/write across all 12 tables, routes, DNS, views, UDP bridge, and Certmesh ceremonies. |
| `Role::Workload` | `--workload-bind` and auto-bound Linux container bridges (`docker0`, `podman0`, `cni-podman0`) | Read `services`, `endpoints`, `evidence`, `offers`, `mdns_records`, `dns_records`, `udp_bindings`, `views`; stream UDP; report readiness; call `PUT /v1/offers`, `PUT /v1/offers/observation` and `PUT /v1/offers/coverage` for non-reserved owners. Returns `403` on reserved host owners (`mdns`, `oci`, `docker`, `podman`, `kubernetes`, `k8s:`, `dropin`, `operator`, `koi-routes`, `koi-door`, `operator-route`), durable DNS, private Certmesh tables (`machines`, `links`, `knocks`, `attention`), and Certmesh mutations. |
| `Role::AgentRead` | `POST /v1/mcp` and `koi mcp-serve` | Read-only query, status, attention, recent activity, and `koi_explain`. Optional scope narrowing via `x-koi-scope` header. Cannot mutate state or approve trust. |
| `Role::PondReadOnly` | `--pond-bind` (`0.0.0.0:5643`) and non-loopback `:443` | Unauthenticated LAN read-only access to `services`, `endpoints`, and `mdns_records` (sealed to `network_scope="lan"` and `origin="mdns"`), plus `GET /v1/peers/{prefix}`, `/healthz`, `/v1/status`, `/v1/explain/{target}`, `GET /v1/routes`, `/v1/certmesh/https-info`, and public CA/onboarding downloads. Rejected (`403`) on `/v1/mcp` and all mutations. |

### Scoped workload tokens

Only the Operator can manage grants. Use a trusted local endpoint. The API returns the raw bearer once.

| Request | Result |
| --- | --- |
| `POST /v1/workloads/tokens` with `{"owner_prefix":"app","network_scope":"lan"}` | An object with `id`, `owner_prefix`, `network_scope`, `expires_at_ms` and `token` |
| `GET /v1/workloads/tokens` | `{"tokens":[…]}` with metadata only |
| `DELETE /v1/workloads/tokens/{id}` | `{"revoked":true}`, or 404 for an unknown ID |

`network_scope` and `expires_at_ms` are optional. A non-null expiry must be a future Unix timestamp in milliseconds. Supply a non-reserved owner without a trailing `:` or `/`. An `app` grant covers `app`, `app:child` and `app/child` for offers, excluding `apple`. A workload may request a JWT-SVID only for its own canonical name or a colon-delimited descendant. It cannot mint a machine identity.

Send one `Authorization: Bearer <token>` or `x-koi-token` header. `serve --strict-workload-tokens` requires a credential on Workload `/v1/` requests. It leaves the Operator listener’s separate `--require-token` policy unchanged. Invalid, expired, ambiguous or revoked credentials return 401. Revocation affects subsequent authentication. A JWT-SVID is a separate identity credential for an application audience.

### Error response format

Check the status and content type before decoding an error. Authentication failures, host or origin rejections and exhausted SSE slots can return an empty body. Invalid JSON can produce plain text. Application errors and SSE `error` events use a JSON object with a human-readable `error` string and a stable `code` (`ErrorCode` in [openapi-v1.yaml](spec/openapi-v1.yaml)).

```json
{
  "error": "only a local operator may perform Certmesh ceremonies",
  "code": "forbidden"
}
```

A local operator can send `POST /v1/machine/invalidate` with `{"kind":"hostname"}` after changing the OS hostname. The empty `202` response acknowledges a queued or coalesced reread. A caller cannot supply a replacement value. Unknown kinds and extra fields return `422`. Workload and LAN readers receive `403`. Older daemons may return `404`. The operation never confirms convergence or changes the caller’s authority.

Koi observes Linux hostname changes through procfs where supported. All platforms retain a ten-second fallback check. Direct HTTP announcements and Certmesh consume the same local snapshot. Certmesh still applies its existing rename policy and retry schedule. The INFO event `machine hostname observed` reports the wake source, whether an operator hint was included and whether the OS value changed. It omits both names.

Common status codes include the following.

- `400 Bad Request` (`bad_request`, `invalid_certmesh_input`): Invalid JSON/query, invalid route/DNS/UDP inputs, invalid Certmesh request/words/roster, or readiness batch exceeding `512` items.
- `401 Unauthorized` carries `WWW-Authenticate: Bearer` when credentials are missing or rejected.
- `403 Forbidden` (`forbidden`, `approval_required`, `no_operator_key`): Caller lacks role or owner grant, operator approval is required, or this host does not hold the operator key.
- `404 Not Found` (`not_found`): Unknown workload token ID on revocation or UDP send to an unbound socket (`UdpError::NotBound`).
- `409 Conflict` (`not_founded`, `already_in_space`): Certmesh space not yet founded or machine already in a space.
- `429 Too Many Requests` (`capacity_exceeded`): Offer, workload token, UDP or stream capacity reached, or request rate limited.
- `500 Internal Server Error` (`persist_failed`, `internal_error`): Persistence I/O failure (`StateDir` write error; authoritative in-memory state stays unchanged) or internal query/crypto error.
- `503 Service Unavailable` (`unavailable`): Optional subsystem (DNS, UDP, Certmesh, or HTTPS coordinator) is not enabled on this daemon.

Rust callers using `KoiClient` can inspect the typed code directly via `ClientError::api_code()`.

### Local structured logs & health counters

Use `koi logs --tail 100 --follow` for the persistent daemon’s rotating file. Pass `--log-format json` (or `KOI_LOG_FORMAT=json`) to emit newline-delimited JSON logs with automatic redaction of sensitive field names (`otp`, `totp`, `token`, `secret`, `passphrase`, `recovery*`, `private_key`, `key_pem`, `authorization`, `credential`). `GET /v1/status` also reports process-local atomic operational counters under `counters` (`mdns_packets_dropped`, `dns_queries_served`, `dns_queries_failed`, `http_requests_rejected`, `peer_handshakes_rejected`, `leases_expired`), with strictly zero external telemetry.

## 2. `linqr` query contract (`POST /v1/query`, `POST /v1/watch`)

Koi pins LinqR v0.3 at `63866c2`. The same sealed permit controls reads, filters, projections, aggregates and watches. See [role proofs](ARCHITECTURE.md#grant-sealed-authorization).

### Fact table names (`source`)

HTTP JSON requests use `snake_case` table names (note: the `koi ask` CLI accepts `kebab-case` such as `mdns-records`):

`services`, `endpoints`, `evidence`, `offers`, `mdns_records`, `dns_records`, `machines`, `links`, `knocks`, `udp_bindings`, `attention`, `views`.

Check `coverage.state` when `mdns_records` is empty. A failed multicast join reports `unavailable` while Koi retries in the background. The retry delay doubles from one second to a maximum of 30 seconds. Explicit `--no-mdns` reports a separate disabled reason and makes no attempts. LAN checks back off from 2 to 5, 15 and 30 seconds while selection is stable. A change to the selected interface, index, IPv4 address or netmask interrupts retry backoff. Koi discards old observations, rejoins and announces eligible local offers. Unrelated virtual adapter churn does not interrupt discovery. A successful join restores `available` before the first remote advertisement arrives. An empty table on an older daemon can also mean startup failed. A roster entry or a DNS answer alone cannot establish that an application route exists.

### Request (`QueryRequest`)

Unknown fields are rejected (`deny_unknown_fields`):

```json
{
  "source": "services",
  "output": "rows",
  "query": {}
}
```

- `source`: required `snake_case` table name.
- `output`: optional, default `"rows"`. Valid values: `"rows"`, `"exists"`, `"count"`, `"count_services"` (distinct `service_id` count on `services` or `endpoints`).
- `query` accepts a `WireQuery`. Filter with `filter`, sort with `order_by`, project with `select` and bound rows with `skip` and `take`. The default is 64 rows and the maximum is 256 per request. With an outer `output` other than `rows`, supply only a filter.

Keep `output` at `rows` for LinqR analytics. For example, this request counts matching endpoints by service type and returns the minimum port for each group.

```json
{
  "source": "endpoints",
  "query": {
    "filter": {"field":"ready","op":"eq","value":true},
    "group_by": ["kind"],
    "aggregate": {"n":{"op":"count"},"lowest":{"op":"min","field":"port"}}
  }
}
```

- `aggregate` alone returns a summary object. `group_by` returns an array of groups. Named measures support `count` without a field and `sum`, `avg`, `min` or `max` with a compatible field.
- `per_group` selects an ordered window of rows in each partition. For example, `{"group_by":["service_name"],"order_by":[{"field":"port"}],"take":1}` is a value for `query.per_group`. It is separate from grouped aggregation.
- `distinct: true` deduplicates a projection. `terminal` selects `count` or `exists`.
- Request the first keyset page with `page: true`. Use a stable order ending in a unique key. The result contains `items`, `has_more` and an optional `next_cursor`. Send that opaque token as `query.cursor` with the same selection and order. Omit `skip`, `distinct` and `per_group` when paging.

### Federated CLI queries

`koi ask --mesh services groupby kind aggregate count` runs locally and on joined callable peers. The CLI makes up to eight peer requests concurrently with an eight-second budget per peer. It verifies each canonical HTTPS endpoint against the space Web Root and sends no local Operator bearer. Each remote Pond applies its own read permit.

The CLI checks revisions while collecting complete partial answers, merges them with `linqr_wire::federated::merge_responses`, then strips any extra sort columns. Global ordering, skip and take apply once. Rows, count, existence, grouping and count/sum/min/max measures compose. Averages, cursors, distinct results, distinct service counts and per-group windows do not. Counts include repeated observations across daemons.

The default JSON result contains `value`, `coverage`, the number of successful `sources` and `failures` with `peer` and `error`. A failed peer or incomplete inventory makes coverage stale. A failed local query stops the command. With `--format` the result goes to stdout and failures go to stderr. `--mesh` is a CLI option for `ask`, outside the HTTP request body.

### Response (`Answer<T>`)

Local query and snapshot watch answers include a value, coverage and revision.

```json
{
  "value": [],
  "coverage": { "state": "available" },
  "revision": 12
}
```

`coverage` is tagged by `state`:
- `{"state": "available"}`: An empty result means nothing matched.
- `{"state": "stale", "reason": "..."}`: Data exists, but an observer is degraded.
- `{"state": "unavailable", "reason": "..."}`: An underlying provider (such as Docker) is unavailable; do not treat an empty result as an empty network.

### SSE streams

- `POST /v1/watch`: Takes a `QueryRequest` body and streams Server-Sent Events (`text/event-stream`) with event name `answer` (JSON `Answer<Value>`, emitted only when visible value or coverage changes) or `error` (`{"error": "..."}`).
- `GET /v1/watch/ui`: Single multiplexed SSE stream feeding the web UI with event names `table` (fields `source`, `answer`, `total_count` and `truncated`, up to 1,024 rows per visible table), `https_info` (filtered by role), and `activity` (Operator only).
- `GET /v1/activity`: Streams `event: activity` frames carrying `StreamEvent<ActivityEvent>`:
  - `{"event": "item", "data": { ... }}`
  - `{"event": "gap", "data": {"missed": 12}}` when a slow subscriber lags the bounded ring.

### Keyed change streams

Use `POST /v1/watch?delta=true` for keyed change data capture (CDC). Send a row query with optional filter, projection and ordering. The selection must fit in 2,048 rows. The server rejects partial windows, pages, distinct queries and aggregates. For example, to keep a local set of ready endpoints, send the following body.

```json
{"source":"endpoints","query":{"filter":{"field":"ready","op":"eq","value":true},"select":["endpoint_id","port"]}}
```

- `baseline` replaces local state with `value`, an array of `{"key":"…","row":{…}}` entries. Use the envelope key as the identity.
- `delta` carries a batch of `entered` or `exited` entries, or `modified` with `before` and `after` entries. Apply changes by key. For a continuously sorted view, maintain the ordering locally.
- Both events carry `coverage` and `revision`. A coverage change produces a fresh baseline. Revisions can skip because other tables also advance the global counter. After an error, discard incomplete state and wait for a new baseline. On disconnect, resubscribe.

Omit `delta` or set `delta=false` for ordinary `answer` snapshots. `KoiClient::watch` and `koi watch` use the snapshot mode.

## 3. Core, workload, route, DNS, and UDP endpoints

### Peer inventory

`GET /v1/peers/{prefix}` takes a canonical lower-case service label. `KoiClient::mesh_peers("api")` returns `prefix`, `local_machine`, `suffix`, `roster_stale`, `coverage` and `peers`. Each peer has `machine_key_id`, `machine_name`, `is_local`, `fqdn`, `https_url`, `endpoint_ready`, `trust_state` and `member_callable`. A null readiness value means no current matching evidence. Trust states are `verified`, `expired`, `revoked` and `unverified`. Removed members may disappear from the active roster.

The Operator can inspect members without a matching route. Restricted views omit private mappings and internal sockets. A changed roster during lookup can return 503. Check coverage and freshness before selecting a verified callable target. `KOI/2` verifies the actual connection against the target ID. The reserved `koi` prefix identifies peer HTTPS endpoints for federation.

### Status and diagnostics

- `GET /healthz`: Returns `200 OK` with empty body.
- `GET /v1/lifecycle` (Operator and Workload) opens a server-sent event stream. Each connection gets the current registration endpoint state immediately. A graceful stop sends a final event when possible and closes the stream. The LAN Pond cannot subscribe. Rust clients can call `KoiClient::watch_lifecycle()`.

  ```text
  event: lifecycle
  data: {"state":"ready","instance_id":"631114db109c4ce1ad1e22ea6e401ca1"}

  event: lifecycle
  data: {"state":"stopping","instance_id":"631114db109c4ce1ad1e22ea6e401ca1"}
  ```

  Ready means this listener accepts registrations. DNS, membership and HTTPS can still be converging. On each ready event reconcile the application's owned offers idempotently, then refresh readiness. Treat a new instance ID as loss of all prior session registrations. On stopping, pause submissions. On EOF or error, reconnect with bounded backoff even if stopping was never received. A workload listener can cycle without restarting the daemon. A crash or forced termination may give no warning. The instance ID is an opaque correlation value and conveys no authority.

- `GET /v1/status`: Returns `DaemonStatus`:
  ```json
  {
    "version": "2.2.0",
    "build": {
      "git_revision": "527c2b455ed8bbf8ff5fd19367f3c85da1eada00",
      "modified": false,
      "target": "x86_64-unknown-linux-musl",
      "arch": "x86_64"
    },
    "api_version": "v1",
    "instance_id": "631114db109c4ce1ad1e22ea6e401ca1",
    "revision": 12,
    "uptime_ms": 48210,
    "attention_count": 0,
    "counts": { "services": 2, "endpoints": 2 }
  }
  ```
  `build` describes the responding daemon. Older v1 daemons omit it. `git_revision` is the full source commit when known, or `null`. `modified` flags local changes under `crates/`, `assets/` or the workspace manifests and is `null` without a worktree check. The target triple and architecture describe the compiled binary. The separate numeric `revision` tracks state changes and `instance_id` changes on restart. The MCP `koi_status` tool returns the same fields.
- `GET /v1/explain/{target}` accepts an exact `endpoint_id`, exact `service_id` or display name. Encode the target as a single URL path segment. Operators and read-only agents can also supply a selected HTTPS hostname or URL, subject to endpoint visibility. For example, `GET /v1/explain/grafana.lab.internal` includes the selected route and available evidence for its endpoint. Use just the hostname to keep private URL parameters out of request logs.
  The passive result includes `endpoint_ids` for the selected endpoints. A match (`found`) can have unknown readiness. `observation` distinguishes `advertised` from `untested`, `responding`, `not_responding` and `stale`. Measured steps include `last_observed_ms` (Unix milliseconds) and `age_ms` at explanation time. Unmeasured steps omit both. An unscoped route explanation includes the latest OS reconciliation status and any strict revocation caveat.
- `POST /v1/explain/{target}` with `{"active_check":true}` requests a [diagnostic](GUIDE.md) on the local Operator listener. Use a selected hostname, optionally with its matching port. A URL, unknown hostname or unproven remote route returns 400. A restricted caller gets 403 and a busy checker returns 429. Diagnostic failures return 200 with a failed `koi.check` step. Check `system_dns`, `tcp`, `tls` and `http` in order. Steps stop on failure. The readiness verdict remains the passive snapshot.

  Example of a shortened passive result
  ```json
  {
    "target": "ep:operator-route:route%3Agrafana:127.0.0.1:3000",
    "endpoint_ids": ["ep:operator-route:route%3Agrafana:127.0.0.1:3000"],
    "found": true,
    "verdict": "Not ready at http://127.0.0.1:3000",
    "steps": [
      {
        "layer": "readiness",
        "status": "failed",
        "observation": "not_responding",
        "last_observed_ms": 1735689600123,
        "age_ms": 160,
        "observer": "http-probe",
        "detail": "HTTP 503 Service Unavailable on /api/health"
      }
    ],
    "next_action": "Check the application serving http://127.0.0.1:3000/api/health"
  }
  ```
  `StepStatus` values: `"ok"`, `"waiting"`, `"warn"`, `"failed"`, `"unknown"`.

### Workload offers and readiness evidence

- `PUT /v1/offers` (`Role::Operator`, `Role::Workload`): Atomically replaces all offers owned by `owner`. Returns `{"revision": <u64>}`.
  ```json
  {
    "owner": "my-worker",
    "offers": [
      {
        "stable_id": "http",
        "generation": "v1",
        "service_name": "worker",
        "kind": "_http._tcp",
        "host": "my-host",
        "address": "127.0.0.1",
        "port": 18085,
        "locality": "loopback",
        "network_scope": "lan",
        "scheme": "http",
        "project": "my-stack",
        "exposure": "local_only",
        "lifetime": "session",
        "readiness": { "mode": "http", "path": "/healthz" },
        "origin": "app"
      }
    ]
  }
  ```
  Valid enum values on `OfferSpec`:
  - `locality`: `"loopback"` | `"lan"`
  - `exposure`: `"local_only"` (default) | `"lan_discoverable"` | `"mesh_https"`. Direct mDNS announcements and LAN DNS aliases require a LAN-discoverable offer with LAN locality and the selected IPv4 address. Local DNS retains other published aliases for local callers. Offer aliases use the same DNS label normalization and 63-character limit as HTTPS. A mesh HTTPS route advertises its front door separately. Its upstream address stays out of the announcement.
  - `lifetime`: `"session"` (default) | `"lease"` | `"durable"`. Leases also expire after `lease_ttl_ms` without renewal. All three live in memory. Replay the complete set after restart. Evidence expires independently by its enforced TTL.
  - `readiness`: `{"mode": "declared"}` (default) | `{"mode": "http", "path": "/..."}` | `{"mode": "tcp"}` | `{"mode": "reported"}`
  - `origin`: free-form tag (default `"app"`; built-ins use `"docker"`, `"podman"`, `"kubernetes"`, `"mdns"`).
- `PUT /v1/offers/coverage` (`Role::Operator`, `Role::Workload`): Reports observer availability (`{"owner": "my-worker", "coverage": {"state": "unavailable", "reason": "upstream disconnected"}}`). Returns `{"revision": <u64>}`.
Replacement groups endpoints by owner and stable ID. Shared name, kind, host, origin, network scope and project must agree. Identical duplicate endpoints collapse. A conflicting duplicate rejects the entire replacement. Distinct endpoints remain separate. Offers always use `offer:<endpoint_id>`. Treat IDs as opaque, including percent escapes in individual segments.

### Atomic leased observations

`PUT /v1/offers/observation` accepts an object with `owner`, `writer`, `offers` and `reports`. It uses the same owner and scope permissions as ordinary replacements. Send the full inventory in one request, within 2 MiB and 2,048 offers. Each offer needs a lease. Include exactly one report for each reported endpoint. Each report must use the endpoint ID and producer generation for an offer in that snapshot, a unique endpoint, a nonempty observer and a positive TTL. Invalid snapshots leave the previous publication intact, subject to normal expiry. Success returns the revision.

Generate a unique writer ID per run. Renew with that ID and withdraw with both arrays empty. A conflicting writer cannot replace or withdraw active leased inventory. Pass the same `writer` to the coverage endpoint to signal an interrupted observation. A new complete snapshot restores coverage. Legacy replacements have no writer ID and rely on a single owner process.

Standalone reports use the **published** generation. Fetch it from endpoints after a check changes, a lease lapses, coverage recovers or a service is recreated. Ignore work queued for a previous daemon instance. The ledger retains up to 64 observers per endpoint and applies the final valid sample per observer in a batch. The last accepted live sample determines readiness. Wall timestamps are for display. A continuously valid failure from Koi health raises attention at its grace deadline.

Owner grants for `app` cover `app`, `app:child` and `app/child`. They exclude `apple`. An explicit trailing delimiter limits grants to that prefix. The owner restriction applies to offers, services, endpoints, evidence, aggregates and explanations. Evidence rows carry the ledger-derived `owner` (older responses omit it).

Workload evidence must target a current endpoint inside the caller’s owner and network grants. Unknown or unauthorized endpoints and blank or reserved observer names (`http-probe`, `tcp-probe`, `intent-ledger`, `mdns`, `koi.health`) return 403 for the whole submission without a revision change. The daemon ignores stale generations on authorized endpoints.

- `POST /v1/evidence/readiness` (`Role::Operator`, `Role::Workload`): Submits one `ReadinessReport`:
  ```json
  {
    "endpoint_id": "ep:my-worker:http:127.0.0.1:18085",
    "generation": "v1",
    "observer": "my-probe",
    "kind": "http",
    "ok": true,
    "detail": "200 OK",
    "ttl_ms": 60000
  }
  ```
- `POST /v1/evidence/readiness/batch` (`Role::Operator`, `Role::Workload`): Accepts a JSON array of up to `512` (`MAX_READINESS_BATCH_SIZE`) `ReadinessReport` objects in one atomic publish pass. Arrays larger than `512` return `400 Bad Request` (`KoiClient::report_readiness_batch` chunks automatically).

### Local HTTPS routes, DNS, views, and shared UDP

**Caller identity is unavailable on mapped routes.** `GET /v1/certmesh/https-info` reports `"route_caller_verification":"unsupported"`. A missing field has the same meaning. HTTPS health and space membership cannot tell the application who opened a proxied request. Never use the upstream socket address or client headers as a Local or Mesh verdict.

This build rejects unknown fields in `PUT /v1/routes` with HTTP 422 and rejects unknown fields in stored operator entries on load. Older daemons may ignore extra fields. Never request protection by extending a raw route or offer.

**[Automatic member calls](design/automatic-member-routes.md)** use local IPC and the existing service name. Koi authenticates both machines against Certmesh. The receiving application checks the private handoff and applies its own policy. If a member call fails, report it as unavailable. The former `/v1/protected-routes/*` endpoints return 404.

- `GET /v1/routes` (Any): Returns `{"routes": [IngressRouteRow, ...]}` where each row includes `prefix`, `fqdn`, `url`, `upstream`, `source` (`"builtin"`, `"operator"`, or `"offer:<owner>"`), `loopback_only`, and optional `service_id` / `endpoint_id`.
- `PUT /v1/routes` (`Role::Operator`): Transactionally persists `routes.json` and activates a route. Body (`IngressRouteSpec`):
  ```json
  {
    "prefix": "grafana",
    "upstream": "127.0.0.1:3000",
    "path": "",
    "loopback_only": false
  }
  ```
- `DELETE /v1/routes/{prefix}` (`Role::Operator`): Transactionally removes an operator route.
Offer publication and withdrawal update the `dns_records` query source and `GET` or `POST /dns-query` even without `--dns-bind` and with `--os-dns off`. Dynamic answers use a 30-second TTL. Read records via `POST /v1/query` with `{"source":"dns_records","output":"rows"}`. The records path below is for operator mutations.

- `DELETE /v1/dns/records` requires an operator. Send `{"name":"nas","rtype":"A"}` to remove the operator record. The type defaults to A. The CLI equivalent is `koi dns rm nas A`.
- `PUT /v1/dns/records` (`Role::Operator`): Transactionally upserts a durable local DNS record (`{"name": "nas.internal", "rtype": "A", "value": "192.168.1.50", "ttl_secs": 60}`; `rtype` is `"A"`, `"AAAA"`, or `"TXT"`). Returns `{"revision": <u64>}`.
- `PUT /v1/views`, `DELETE /v1/views/{view_id}` (`Role::Operator`): Persist or delete saved `linqr` views in `views.json`.
- `POST /v1/udp/listen` (`Role::Operator`, `Role::Workload`): Opens a demand-driven host UDP socket while the SSE connection is active (`{"bind_addr": "0.0.0.0", "port": 19456, "from": null}`). Streams `event: datagram` frames carrying `StreamEvent<UdpDatagram>` (`seq`, `received_at_ms`, `local_addr`, `from`, `payload_b64`, `len`, or `{"event": "gap", "data": {"missed": N}}`). Closes the socket when the last subscriber disconnects or the network runtime shuts down. The hub permits 64 concurrent bindings and 64 subscribers per binding. Capacity exhaustion returns 429 and a closed hub returns 503.
- `POST /v1/udp/send` (`Role::Operator`): Sends one base64-encoded datagram through an active binding (`{"bind_addr": "0.0.0.0", "port": 19456, "target": "192.168.1.50:9000", "payload_b64": "cG9uZw=="}`). Returns `{"sent": <bytes>}`. The encoded length may not exceed 87,344 bytes and the decoded datagram must fit 65,507 bytes. Invalid or oversized payloads return 400.

## 4. Certmesh endpoints

[Member messages](MESSAGES.md) documents `POST /v1/messages/{recipient,sign,check,encrypt,decrypt}`. These operations require an exact workload grant with explicit `message_purposes` and current Certmesh membership.

The operator and peer door share one pending queue and one signed roster. With a state directory configured, Koi saves adopted proofs before updating `machines`, `links` and `knocks` or forwarding the proof to other joined peers. Individual table revisions are independent. A silent or malformed link enters `refused` for backoff. A clean disconnect returns it to `calling`.

Koi keeps up to 64 pending knocks and 32 pending invitations, evicting oldest entries first. The peer door accepts eight knocks or invitations per source IP in a one-minute window. It tracks up to 256 sources and rejects new sources at capacity. Busy local ceremony workers can return `503`. New encrypted cards require at least eight characters after trimming. The outer `koi-recovery:v1-enc:` URI stays stable. The decoded version byte selects 600,000 PBKDF2 rounds (2) or 210,000 (legacy 1).

During simultaneous opposite-direction dials, both endpoints prefer the socket initiated by the lower authenticated machine ID. A redundant v2 connection may receive `LinkAlreadyJoined`, accepted only while the matching link is joined. Roster bodies now include `web_root_sha256` for newly founded spaces. This is the lowercase SHA-256 of the exact root PEM bytes, including line endings. The absent field is omitted when verifying legacy bodies. ADR-049 `verify_root_step_stage` requires a matching signed digest and staging digest, a valid self-signed CA certificate, and checks `suffix_ca_pem` when supplied. It returns `WebRootHashMismatch` or `InvalidWebCa` for invalid trust material.

Peer transport v2 is required for door delivery, knocks, sync and delegation. A plaintext or incompatible door fails connection setup. HTTP endpoint versions, existing join strings and application routing ALPN remain independent of the transport version.

All mutating Certmesh routes require `Role::Operator`. Public download/status endpoints accept any role.

- The `links` table drops the `joined` state after 90 seconds without a valid peer frame. Peers send a keepalive every 30 seconds. Partial frames do not extend the deadline. A blocked frame write times out after 30 seconds.
- For creation, omit `recovery_words` to generate a sheet. A supplied array must contain exactly 24 valid words, including a valid checksum. Set `recovery_sheet_verified: true` only after checking that supplied sheet or saving its recovery card. The default is false. The daemon reports `recovery_sheet_unverified` until confirmation at founding or successful recovery.
- One invite covers a single successful admission batch, for at most 15 minutes. A new invite replaces the previous one. The admission request fails atomically for an empty or colliding normalized DNS label, including collisions within the batch. Rosters allow 256 members, names of up to 255 bytes, and a suffix of up to 253 bytes.
- On recovery, `restore_removed_keys` takes distinct, currently removed key IDs. An absent member becomes eligible for another admission. Restoration alone does not supply a public key or create a new member. `restored_count` counts the explicitly requested keys.

| Method & path | Role | Purpose |
| :--- | :--- | :--- |
| `POST /v1/certmesh/create` | `Operator` | Found a new space (epoch 0 #1 + Web Root CA + Suffix Intermediate CA) |
| `POST /v1/certmesh/invite` | `Operator` | Open a manual join window (`koi-join:v1:...`) |
| `POST /v1/certmesh/join` | `Operator` | Knock a keeper using a join string |
| `POST /v1/certmesh/knock` | `Operator` | Submit a signed `JoinRequest` directly |
| `POST /v1/certmesh/admit` | `Operator` | Batch-admit pending knocks into one signed roster |
| `POST /v1/certmesh/sync` | `Operator` | Sync roster over TLS 1.3 with ALPN `koi-peer/2` and channel-bound machine proofs |
| `GET /v1/certmesh/eligible` | `Operator` | List discovered `_koi-door._tcp` machines and pending incoming invites |
| `POST /v1/certmesh/invite-fleet` | `Operator` | One-click invite, batch-admit, and web-cert sync for selected peers |
| `POST /v1/certmesh/incoming-invites/accept`, `/ignore` | `Operator` | Confirm or dismiss a pending LAN invite on an `ask`-mode machine |
| `POST /v1/certmesh/trust-network` | `Operator` | Send a JSON body (`{}`) to trust the gateway MAC on the selected LAN. Returns `400` if no usable MAC is known. Legacy gateway IP entries cannot authorize onboarding |
| `GET /v1/certmesh/remove-preview/{key_id}`, `POST /v1/certmesh/remove` | `Operator` | Preview impact and remove a member |
| `POST /v1/certmesh/rename`, `/renames/approve`, `/renames/dismiss` | `Operator` | Rename a joined machine (re-issuing its `MachineWebAuthority`) or handle OS hostname drift |
| `GET /v1/certmesh/governance`, `POST /v1/certmesh/duties` | `Operator` | Inspect authority and promote/demote co-keepers (streams `WebRootBundle`) |
| `POST /v1/certmesh/delegate-operator`, `/reclaim-operator` | `Operator` | Delegation names a machine key. Reclaim requires a recorded delegate. An explicit `target_addr` can change the dial address only. The target stages a fresh key. The source durably rotates authority before sending the handover proof |
| `POST /v1/certmesh/recovery-card`, `/recover` | `Operator` | Generate a card (omit `words` to generate, or supply exactly 24 valid words, otherwise 400) and start a recovery epoch. Optional `rotate_recovery` defaults to false. When true, save the new 24-word `recovery_words` array offline. The new checkpoint retires the old words |
| `GET /v1/certmesh/https-info`, `/web-root` | Any | Inspect live HTTPS/mesh route/trust status and download public Web Root CA PEM |
| `GET /v1/certmesh/apple-profile`, `/onboarding-qr` | Any | Download Apple `.mobileconfig` profile and fetch Phone/Router QR SVGs + DNS snippets |

On an active `GET /v1/certmesh/https-info` response, `lan_ip` is the selected IPv4 address or JSON `null` while Koi has no eligible link. A wildcard-bound advertiser should wait on explicit null and validate a present address against its own live interfaces. Clients can make an independent selection when Koi is absent, inactive or too old to return the field. An explicit application bind remains authoritative. `pond_port` is present as a number only when the HTTP Pond listener covers that address. QR onboarding requires both values. The multicast provider reports join success separately through `mdns_records` coverage.

On a publishing keeper, Pond serves public `GET` and `HEAD /.well-known/koi/crl/{root}/{file}`. The root identifier is the SHA-256 digest of the DER Web Root. Files are `root.crl`, `machines-<keeper-key-id>.crl` and `<machine-CA-serial-hex>.crl`. A successful response contains a signed DER list with media type `application/pkix-crl`. Unknown points return 404. A keeper unable to attest current status returns 503. No OCSP or generic serial-status endpoint is available. See [Windows certificate checks](GUIDE.md#windows-certificate-checks).

## 5. MCP JSON-RPC 2.0 reference

The stdio server and proxy accept at most 1 MiB per input line including its delimiter. Oversize input terminates that stream before dispatch.

Koi implements MCP protocol version `2025-03-26` at `POST /v1/mcp` (Streamable HTTP) and via `koi mcp-serve` (stdio proxy). Every call runs strictly under `Role::AgentRead`. Pass `x-koi-scope: lan` (or `koi mcp-serve --scope lan`) to narrow visibility to one network scope. On `tools/list`, read `_meta["koi/schemas"]` on the `koi_query` tool to discover permitted source schemas. See [MCP discovery](MCP.md#query-discovery).

Supported JSON-RPC methods: `initialize` (includes agent `instructions` and `tools`/`resources`/`prompts` capabilities), `ping`, `notifications/initialized` (returns `202 Accepted` over HTTP), `tools/list`, `tools/call`, `resources/list`, `resources/read`, `prompts/list`, and `prompts/get`.

### Tools

Every tool advertises MCP `2025-03-26` read-only annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`).

| Tool | Required arguments | Optional arguments | Description |
| :--- | :--- | :--- | :--- |
| `koi_status` | None | None | Daemon status, revision, fact-table counts, and attention count |
| `koi_query` | `source` (`snake_case` table name) | `output` (`rows`, `exists`, `count`, `count_services`), `query` (`WireQuery` object) | Read-only `linqr-wire` query against one fact table |
| `koi_explain` | `target` (name, `service_id`, `endpoint_id`, HTTPS hostname or URL) | `active_check` (boolean, default false) | Explain a visible target. Opt in with a selected hostname on the unscoped local Operator connection. Rejections appear as tool errors. |
| `koi_attention` | None | None | Current human-actionable attention items |
| `koi_recent_activity` | None | `limit` (integer `1` to `256`, default `64`) | Recent operational transitions recorded by the kernel |
| `koi_find` | None | `query` (string), `kind` (`all`, `https`, `mcp`, `ai`, `lan`), `limit` (`1`–`100`, default `50`) | Unified scope-filtered search across local/mesh HTTPS routes, containers, LAN endpoints, and AI/MCP services |
| `koi_routes` | None | None | Active local and mesh HTTPS routes along with OS Web Root trust and split-DNS state |
| `koi_doctor` | None | None | Structured host & mesh health summary (daemon, trust, split-DNS, peers, post-quantum posture, attention) |
| `koi_crypto_posture` | None | `include_cbom` (boolean, default `false`) | Live post-quantum posture, PQ vs. classical handshake telemetry, hardware custody summary, and optional CycloneDX 1.6 CBOM |

### Resources & prompts

- **Resources (`resources/list`, `resources/read`):** `koi://status`, `koi://routes`, `koi://doctor`, `koi://crypto/posture` (`application/json`), and `koi://crypto/cbom` (`application/vnd.cyclonedx+json`).
- **Prompts (`prompts/list`, `prompts/get`):** `diagnose-service` (`service` argument), `fleet-health-audit`, and `security-cbom-review`.

Example `tools/call` over Streamable HTTP:

```bash
curl -s -X POST http://127.0.0.1:5641/v1/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "koi_explain",
      "arguments": { "target": "grafana" }
    }
  }'
```

Tool responses populate both `result.content[0].text` (pretty-printed JSON) and `result.structuredContent` (typed JSON object), with `result.isError: false` on success.

### Rust client transport

See [KoiClient transport limits](../crates/koi-wire/README.md#transport-limits). The default request and body budgets are 15 seconds each. JSON and error responses are limited to 16 MiB. SSE frames are limited to 4 MiB. Stream idle timeout is opt-in.

### Building a verified-member consumer

For a native client, start with [member IPC helpers](../crates/koi-wire/README.md#member-ipc). For a protocol walkthrough, build the [standalone Unix example](../crates/koi-wire/examples/member_service.rs) with `cargo build --locked -p koi-wire --example member_service`. It uses only the public wire client, Tokio, Hyper and the standard library. Use two disposable joined machines with fresh rosters and the default local Operator port. Take the target name and 64-character lowercase machine key ID from the signed membership view. Replace `node.internal` and `<target_id>` below.

1. On the target, run `sudo target/debug/examples/member_service serve demo.node.internal <target_id>`. For a token-protected daemon supply the private token file path as `KOI_TOKEN_FILE` to that process. Keep the file private. The publisher checks the daemon instance every three seconds, restores the session offer on change and refreshes generation-scoped readiness.
2. `curl --http1.1 http://127.0.0.1:18081/` reaches Local. Only the second listener is mapped. `curl --http1.1 https://demo.node.internal/` reaches LAN even on the same host. Never map the Local port. The example accepts only a small bodyless GET with the expected Host and closes after one response.
3. On the caller run `target/debug/examples/member_service call demo.node.internal <target_id>`. The Unix client checks the daemon socket and root peer. The service checks the root peer, private socket, complete preface, expected name and target. It captures the verified caller before acknowledging. A member request returns `member <caller_id>`. Apply application permissions to that immutable identity. Never retry an unavailable member call over ordinary HTTPS.
4. Restart the target daemon in the disposable environment. Wait for offer replay and discovery, then repeat the calls. Remove the caller in the signed roster. Existing member sessions close and new calls fail. Ordinary HTTPS remains unverified. Stop the example with Ctrl+C. Use the [Windows pipe contract](design/automatic-member-routes.md) on Windows.

Run `cargo test -p koi-daemon --test external_consumer_contract` for the HTTP, restart and framing checks. On Unix run `cargo test -p koi-daemon --lib independent_consumer_rejects_removed_member` for two real Certmesh peers with a synthetic discovery entry, private IPC, TLS and signed revocation.

### Member sessions and OS reconciliation

Member calls revalidate authorization on watch changes and at the freshness deadline. Windows `KOI/2 accept` registrations have independent queues limited to eight per service prefix and 64 overall. SNI changes can appear in `/v1/certmesh/https-info` before the background OS trust and DNS worker catches up. Read `system_trust` separately.

### Embedded presentation

`GET /ui` and `GET /koi/ui` return the zero-build application shell. The `koi-boot` JSON block contains only the booleans `pond` and `tokenRequired`. Styles load from `/assets/styles.css` and modules from `/assets/ui/*.js`. Only the operator listener serves the machines and operator modules. The UI consumes `table`, `https_info` and `activity` events on `/v1/watch/ui`. Activity begins with an `events` array wrapped in an object, then StreamEvent envelopes. The UI appends data carrying an activity sequence number and skips gap notices. Hidden tabs pause and resubscribe on return. A record created in Network requests `ttl_secs` of 60.

### Kubernetes bridge client

The bridge lists Services and EndpointSlices, groups by namespace and service, and emits a separate endpoint for each matching port. It reports service-level readiness in batches with `ttl_ms = max(30000, 3 × interval_ms)`. A poll failure marks owner coverage unavailable. Clean shutdown attempts an empty replacement. The two upstream clients have distinct credentials and exclusive PEM trust bundles. Both enforce the wire client's 16 MiB response limit and connection, request and body deadlines.

### Per-change authenticator approval

All paths below use the Operator listener under `/v1/certmesh/`.
Read `GET governance` for `totp_enabled`. Use `POST totp/begin` with `{}` to
obtain private `secret`, `uri` and `qr_svg` values. Send `{"otp":"012345"}`
to `POST totp/confirm` to enable or `POST totp/disable` to disable. Keep
leading zeros. Never log request bodies or enrollment responses.

When enabled, POST the ordinary mutation body plus `action` (`admit`,
`remove`, `rename`, `duties` or `delegate-operator`) to `totp/preview`.
Display `review` and `roster_hash`. Send the original mutation body without
`action`, adding `roster_hash`, `proposal_hash` and a fresh `otp` to the
ordinary action endpoint. For `renames/approve` preview `rename` with the
pending `new_name`, then send the key ID and approval fields. A refusal
(403) requires a fresh review. Never retry automatically. Omit all three
fields when disabled. See [behavior and limits](spec/certmesh-security.md#operator-approval-in-hardened-mode).

### Journal protection status

`GET /v1/status` and `koi status` report `key_sealing`. The value `sealed`
means the daemon uses the OS-provided key for its private journal. The value
`filesystem_only` means there is no such key, including ephemeral operation.
An absent field on a legacy daemon means unknown. The status discloses no
credential path, machine secret or OS account.

### OpenMetrics, Revocation, Local ACME, OpenSSH CA, and DoH

- `GET /metrics` (Any): Prometheus / OpenMetrics text exposition (`text/plain; version=0.0.4; charset=utf-8`) exporting aggregate process uptime, store revision, per-table row counts, and atomic daemon health counters (`koi_*_total`, including `koi_tls_handshakes_total{kx="post_quantum"|"classical"}`).
- `GET /v1/sd/prometheus` (Any): Standard Prometheus HTTP Service Discovery (`http_sd_configs`) target groups covering local daemon `/metrics`, HTTPS/mesh routes, and caller-visible endpoints with `__meta_koi_*` labels.
- `GET /.well-known/jwks.json` / `GET /v1/identity/jwks` (Any) and `POST /v1/identity/jwt-svid` (`Role::Operator` / `Role::Workload`): Short-lived (30–900 s) `ES256` SPIFFE JWT-SVID issuance (`sub: spiffe://<suffix>/machine/<machine>[/workload/<name>]`) verifiable via standard JWKS.
- `POST /v1/certmesh/approval/verify-sshsig` (`Role::Operator`): Verifies hardware-backed OpenSSH `SSHSIG` v1 co-signatures (`ssh-ed25519` and FIDO2 `sk-ssh-ed25519@openssh.com` with User Presence required) over `<roster_hash>:<proposal_hash>`.
- Only an operator can use `POST /v1/identity/rotate` (`koi auth rotate`). It returns the JWKS with the new active key and the previous verification key for 16 minutes. A second rotation during overlap is refused. The daemon also attempts rotation every 24 hours.
- `/v1/acme/directory`, `/v1/acme/new-nonce`, `/v1/acme/new-account`, `/v1/acme/new-order`, `/v1/acme/order/{order_id}/finalize`, `/v1/acme/cert/{order_id}`, and `GET /v1/acme/renewalInfo/{cert_id}` (`Role::Operator`, loopback-only): Embedded RFC 8555 ACME v2 server verifying ES256/EdDSA JWS requests, supporting `classic` (48-hour) and `shortlived` (24-hour) profiles, RFC 9773 ACME Renewal Information (ARI), and PKCS#10 CSRs strictly within the host's `<machine>.<suffix>` domain (including `spiffe://<suffix>/machine/<machine>` URI SANs).
- `GET /v1/crypto/posture` and `GET /v1/crypto/cbom` (Any): Read-only live cryptographic posture summary (peer PQ-only KX policy, local HTTPS PQ vs. classical handshake ratio, hardware custody capability, algorithm-agile recovery metadata) and downloadable CycloneDX 1.6 Cryptography Bill of Materials (`application/vnd.cyclonedx+json; version=1.6`).
- `GET /v1/certmesh/ssh/ca` (Any), `POST /v1/certmesh/ssh/host-cert` (`Role::Operator`), `POST /v1/certmesh/ssh/user-cert` (`Role::Operator`): Pure-Rust OpenSSH Ed25519 Certificate Authority (`ssh-ed25519-cert-v01@openssh.com`) issuing scoped host certificates and bounded short-lived user certificates (max 24h TTL).
- `GET /dns-query?dns=<base64url>` and `POST /dns-query` (`application/dns-message`): RFC 8484 DNS-over-HTTPS endpoint backed directly by `DnsZone`. When HTTPS and LAN IP are active, `GET /v1/certmesh/apple-profile` embeds a scoped `com.apple.dnsSettings.managed` DoH payload alongside the public Web Root CA.
- Polyglot reference clients (Python, Node.js, Go) live under `sdk/`.

## Workload publication and row IDs

Workload offers require a usable IP address outside loopback, unspecified and link-local ranges. The bridge preserves the supplied address for NAT and sidecars. Workload callers cannot replace host namespaces or send host UDP datagrams. Built-in routes take precedence, followed by operator routes, drop-ins, engine offers and workload offers.

Treat IDs as opaque. Each segment escapes percent as `%25` and colon as `%3A`. Services use `svc:<owner>:<stable_id>`, endpoints use `ep:<owner>:<stable_id>:<address>:<port>` and offers use `offer:<endpoint_id>` regardless of sibling count. Refresh cached IDs after upgrading.

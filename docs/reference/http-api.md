# HTTP API reference

The default management endpoint is `http://127.0.0.1:5641`. This document maps the stable concepts and important contracts; the running daemon's `/openapi.json` and `/docs` describe exact supported HTTP payloads for its version. MCP uses its own protocol and is not represented by OpenAPI.

API availability does not certify a product journey. For the container/second-device preview and later exact-service HTTPS, use [launch readiness](../launch/README.md).

## Authentication

Protected requests carry the bare DAT in `x-koi-token`. Mutations require it. Sensitive reads/streams and local-only preferences have distinct rules; see [the complete route matrix](http-route-auth-matrix.md). An unknown peer fails closed for peer-gated reads.

Exposing HTTP with `--http-bind` adds no encryption. Tokens must not appear in query strings, cookies, event payloads or persistent browser storage. Body-free OPTIONS preflight is token-free. CORS allows exact HTTP loopback origins, not arbitrary sites.

## System and projections

| Method | Path | Contract |
| --- | --- | --- |
| GET | `/healthz` | Plain-text daemon liveness; not application reachability |
| GET | `/v1/status` | Composition-owned capability status, plus `version` and `build` (`version`, `commit`, `dirty`, `built_at`) identifying the running binary |
| GET | `/v1/host` | Host identity/network view |
| GET | `/v1/inventory` | Coherent inventory projection |
| GET | `/v1/catalog` | Schema-2 authoritative catalog snapshot |
| GET | `/v1/catalog/events` | DAT-protected complete catalog snapshots over SSE |
| GET | `/v1/events` | DAT-protected unified event stream |
| GET | `/v1/sd/prometheus` | JSON HTTP-SD target groups; optional `include=discovered` |
| POST | `/v1/admin/shutdown` | Daemon lifecycle cancellation |
| GET | `/openapi.json`, `/docs` | Schema and interactive reference when enabled |

Catalog schema 2 carries `schema`, `epoch`, `revision`, `generated_at`, `devices`,
`services` and `local_candidates`. The optional `discovery` field reports browse
availability independently of row counts. `local_device_id` identifies the
observer when known. Events carry complete snapshots as `event: catalog`.
Replace state on a new epoch and refetch after a lost stream, gap or malformed
event. Only compare revisions within an epoch.

A quiet catalog sends no additional snapshots. SSE keepalive comments can still
arrive. The stream ends on daemon shutdown. Product status has its own revision,
so a change to IPC or Pond alone leaves the catalog revision unchanged.

A live observation follows its source and omits `valid_until`. On withdrawal
or source loss, Koi immediately removes that observation from usable endpoints.
Its history carries `valid_until` ten minutes from the first loss. A timed
probe carries `valid_until` for its result. A proxy listener follows the
watched listener state and has no expiry timer.

Every current endpoint has its own `generation`, `actions.open` and
`actions.copy`. Open is one of `allowed`, `non_web`, `api`, `ambiguous`,
`missing_interface` or `invalid_address`. Copy is a boolean. Service-level
`available_actions` no longer includes Open or Copy. A check's `target` is
the observed probe address, which may include a readiness path. Use the
endpoint fields for navigation. The installation identity and preferences
documents remain at schema 1.

The authenticated operator UI resolves a selection with
`POST /v1/ui/endpoint`. Send a JSON body of at most 1,024 bytes with
`service_id`, `endpoint_id`, `generation` and `action` (`open` or `copy`).
Use the opaque generation from the chosen endpoint. A successful response
is a JSON string containing the exact address. The daemon never navigates.
HTTP 409 means the selection is no longer eligible. Read the current catalog
and let the operator choose again. Pond does not mount this route.

## Local preferences

`GET /v1/preferences` and the service/candidate PUT routes require DAT and a local operator peer. Even a token-bearing remote request is rejected with `local_operator_required`.

Service updates go to `/v1/preferences/services/{service_id}` and include schema, expected revision and the matching stable service key. Candidate updates go to `/v1/preferences/candidates/{candidate_id}` and use the stable recognizer/source key. Favorites, friendly aliases and dismissal are personal intent; they do not mutate a discovered service's network identity.

A stale update returns 409 `stale_revision` with the current revision. Malformed persisted preferences report `recovery_required`; a future schema reports `unsupported_schema` and remains read-only. Neither condition silently erases the file.

## Domain routes

All paths below are relative to the listed prefix. Consult the linked source/OpenAPI for exact methods and payload fields rather than constructing requests from a route name alone.

| Prefix | Operations | Source |
| --- | --- | --- |
| `/v1/mdns` | snapshot, discover, announce, heartbeat, unregister, resolve, subscribe; admin status/ls/inspect/drain/revive/unregister | [mDNS routes](../../crates/koi-mdns/src/http.rs) |
| `/v1/runtime` | status, instances | [Runtime routes](../../crates/koi-runtime/src/http.rs) |
| `/v1/dns` | status, lookup, list, entries, zone, add/remove, serve/stop, ephemeral txt | [DNS routes](../../crates/koi-dns/src/http.rs) |
| `/v1/health` | status, list, log, add/remove | [Health routes](../../crates/koi-health/src/http.rs) |
| `/v1/proxy` | status, list, add/remove | [Proxy routes](../../crates/koi-proxy/src/http.rs) |
| `/v1/trust` | status, install, ensure, remove, inspect, reconcile | [Trust routes](../../crates/koi-trust/src/http.rs) |
| `/v1/udp` | bind, recv, send, heartbeat, status, unbind | [UDP routes](../../crates/koi-udp/src/http.rs) |

A disabled capability returns a capability-disabled response rather than pretending to be an empty running system. JSON errors commonly contain `error` and `message`; individual typed command responses and streaming framing must be handled according to their own schemas.

### mDNS and runtime

A minimal announcement body is:

```json
{"name":"My App","type":"_http._tcp","port":8080}
```

POST it to `/v1/mdns/announce` with DAT and JSON content type. HTTP registrations use heartbeat leases; renew with `PUT /v1/mdns/heartbeat/{id}` and release with `DELETE /v1/mdns/unregister/{id}`. See [wire framing and service records](wire-protocol.md).

Runtime status includes backend/watch state and normalized instances. Inventory metadata may contain a `certmesh` request without an issued identity. Check accepted resource state and the application from another device; do not treat inventory presence as reachability.

### DNS and health

DNS TXT proofs use `PUT /v1/dns/txt` and `DELETE /v1/dns/txt` with `name` and exact `value`. They are ephemeral; clear only the value the client owns. Zone exports support hosts/dnsmasq/JSON representations through the documented format query. Protected zone reads require DAT off-loopback.

Machine health exposes `last_seen` as a UTC timestamp or null for a machine
that has never been seen. Compute elapsed time when displaying it. This replaces
the former `last_seen_secs` field.

Health probes run from Koi's host. A passing status is not proof that a different client can resolve/reach/trust the same name. Proxy status identifies real listener liveness and certificate source/revision; self-signed fallback must not be presented as exact-service trusted HTTPS.

### Certmesh

The provisional `/v1/certmesh` surface (STACK-0001 D7) is described by [certmesh http.rs](../../crates/koi-certmesh/src/http.rs) and `/openapi.json`, where every operation and the `certmesh` tag carry `x-koi-provisional: true`. Every route needs the daemon token, the reads included.

| Route | Does |
| --- | --- |
| `GET /v1/certmesh/status` | This machine's state and its reason, key, pin, roster, number, epoch, freshness, links, join window and waiting list |
| `GET /v1/certmesh/peers` | The verified peers: the machines whose link is Joined. Each change is also sent on `/v1/events` as `certmesh.peers_changed` |
| `POST /v1/certmesh/prepare` | Previews a roster change and returns its `prepared` hash. Signs nothing |
| `GET /v1/certmesh/attention` | What wants a decision on this machine. Empty means healthy |
| `GET /v1/certmesh/duties` | The keepers, and the members suggested for the duty |
| `GET /v1/certmesh/grants` | The grants this machine made, and the operations it can grant |
| `GET /v1/certmesh/recovery` | What recovery would rest on here |
| `GET /v1/certmesh/web` | The web branch on this machine |
| `GET /v1/certmesh/web/revocations` | The mesh's revocation list, `application/pkix-crl`; 404 when the roster carries none |
| `GET /v1/certmesh/guests` | The guests, the guest issuer and the LAN-names holders; 404 when no roster is held |

No route founds a mesh, approves a change, joins, gives a pin or offers a roster: those are only on the local authority socket, through `koi certmesh` ([Certmesh guide](../guides/certmesh.md)). The local ACME endpoint (`http://127.0.0.1:5643/acme/directory`) and the guest listener are their own listeners; see [ports](ports.md).

## Operator HTML and Pond

`GET /ui` serves the token-entry page and `GET /ui/transport.js` the same-origin transport. `GET /v1/ui/shell` is DAT-protected even on loopback and returns Rust-rendered operator content. `GET /v1/ui/state` is also DAT-protected and supplies the typed operator projection used by the native adapter. Both accept the shared bounded view query. Responses are no-store, frame-denied and constrained by CSP where they contain HTML. The browser re-reads the view five seconds after each completed read while visible and while no unsent input is focused. A temporary failure keeps the last view, marks it stale, disables its Open controls and retries after 1, 2, 4, 8, then 15 seconds; authorization or content failures clear the display and stop. Refresh performs an immediate read. Forgetting or exiting clears the token.

The mDNS destination uses `tab=mdns` and arms the existing
lazy browse-all worker. Its typed state includes authoritative observations and
the bounded browser removal projection. Ordinary Catalog reads do not arm this
demand. The main adapter's `/v1/mdns/browser/*` routes require DAT; Pond retains
its explicitly allowlisted public browser snapshot.

`POST /v1/ui/mdns/query` requires DAT and accepts only `{"kind":"requery"}`,
`{"kind":"browse","value":"_ipp._tcp.local."}`, or
`{"kind":"resolve","value":"Printer._ipp._tcp.local."}`. Query names and
request size are bounded and validated before execution. The result distinguishes
`started`, `answers`, `no_answer` and `error`; it includes returned records/types,
the query and response observation time. Cache replay is labeled. A restart
acknowledgment or a lack of replies does not establish service health or a
firewall diagnosis. These controls are absent from Pond.

Pond is a reduced read-only listener on HTTP port plus three. Control remains on
the main adapter at `GET|PUT|DELETE /v1/pond`. Enabling desire does not itself
prove a reachable listener; status reports real bind/interface/firewall
conditions.

Pond's `/` renders the built-in shared Koi interface. It projects only
mDNS-derived service rows and coarse allowlisted capability health, with no
operator action bridge. UI bundle upload, selection and generation routes do
not exist. Its public API allowlist contains liveness and reduced status/mDNS/DNS
projections, never the main operator router. See [the route matrix](http-route-auth-matrix.md)
and [ADR-047](../adr/047-one-interface-built-in-presenter.md).

## MCP

`/.well-known/mcp/server-card.json` describes transport, path and authentication without disclosing credentials. Main-adapter `/v1/mcp` requires DAT on all resource-bearing methods. See [MCP](../guides/mcp.md).

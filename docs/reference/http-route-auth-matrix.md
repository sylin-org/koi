# Route and authentication matrix

"Public" below means permitted by the main DAT middleware. Individual handlers can require their own protocol authorization. These boundaries describe current source; [launch readiness](../launch/README.md) records which complete user scenarios are certified.

## Main HTTP adapter

The default bind is loopback. Deliberately exposing HTTP does not encrypt it or relax token checks. The bare daemon token travels in `x-koi-token`.

| Route class | Loopback | Remote/unknown peer | Additional contract |
| --- | --- | --- | --- |
| Ordinary GET/HEAD, liveness and discovery descriptors | Public | Public | Only the route's read projection |
| Trust status, DNS list/zone/entries, inventory, catalog, dashboard snapshot/events | Public | DAT | Peer identity comes from accepted connection metadata |
| Catalog events, unified events, UDP reads, Pond control | DAT | DAT | Resource-bearing streams/reads |
| Every resource-bearing /v1/mcp method | DAT | DAT | MCP requests and SSE |
| Operator /v1/ui/shell, /v1/ui/state and /v1/ui/mdns/query | DAT | DAT | Rendered/typed operator state and bounded mDNS query actions |
| Main-adapter /v1/mdns/browser/* | DAT | DAT | On-demand browser discovery, observations and query lifecycle; Pond has a separate public projection |
| Preferences read/write | DAT + local operator | Rejected even with DAT | Local personal intent |
| Other POST/PUT/DELETE mutations | DAT | DAT | Handler validation and operation-specific semantics; the retired UI publication API returns 404 |
| OPTIONS | Public | Public | Body-free CORS preflight, not a protected resource |

The implementation is [dat_auth_middleware](../../crates/koi-serve/src/http.rs). The route-matrix test and adjacent negative tests exercise representative classes using production constants. Any added aggregate read/stream needs explicit classification; do not infer safety from the GET method.

## Certmesh

Every method under `/v1/certmesh/` needs the DAT, on loopback too: the surface names this machine's key, its links and their addresses. The routes are reads plus `POST /v1/certmesh/prepare`, which signs nothing, so no token changes a mesh. Founding, approval, joining, giving a pin, offering a roster, grants, recovery and leaving are on the Certmesh local authority socket, where the operating system names the caller: root on Linux, Local System, Koi's account or an elevated administrator on Windows. `crates/koi-certmesh/src/http.rs` `a_token_reaches_reads_and_prepare_only` guards it.

Certmesh's other listeners have their own rules: the peer port accepts only machines the roster lists; local ACME listens on loopback and its dns-01 answers need the DAT; the guest port needs a one-time external account binding for ACME and nothing for `/revocations.crl`. See [ports](ports.md) and [Certmesh security](certmesh-security.md).

## Pond

The separate public router allowlists the built-in shared UI, liveness, a reduced status projection, the existing public mDNS browser snapshot and reduced DNS entries. It does not expose the full catalog, preferences, token, operator discovery provenance/query results, or arbitrary management routes.

Pond desire remains on the main DAT-protected adapter. UI publication and generation selection were retired by ADR-047. Refer to [HTTP semantics](http-api.md) for the current shared renderer and [security](security-model.md) for local operator custody and transport boundaries.

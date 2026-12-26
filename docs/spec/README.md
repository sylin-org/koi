# Koi v1 client conformance & protocol specifications

- [App environment contract](app-env-contract.md) covers the four integration tiers, variable ownership, trust and credential handling.
- [openapi-v1.yaml](openapi-v1.yaml) alongside the [API reference](../API.md): HTTP/SSE/query API contract.
- [certmesh-format.md](certmesh-format.md) and [certmesh-vectors.json](certmesh-vectors.json): Certmesh 2.0 cryptographic & wire format specification with executable test vectors (`cargo test -p koi-roster --test spec_vectors`).
- [certmesh-links.md](certmesh-links.md) and [certmesh-security.md](certmesh-security.md): 4-state peer link machine and security target specifications.
- [threat-model.md](threat-model.md): STRIDE threat-model traceability matrix mapping every trust boundary to enforcing code and automated tests.

The default server address is an example. Choose the listener appropriate to the client. Each operation's `x-koi-roles` lists eligible roles. A protected Operator listener and a strict Workload listener require exactly one of the documented token headers. See [workload grants](../API.md#scoped-workload-tokens). Do not put credentials in URLs.

- For SSE, parse complete UTF-8 events across transport chunks. The response's `x-koi-events` maps event names to JSON data schemas. Ignore keepalive comments and handle gaps by fetching a fresh snapshot. With [keyed CDC](../API.md#keyed-change-streams), replace the entire selection on each baseline and apply subsequent deltas by key.
- For unprojected row queries, look up the source in `Answer.x-row-schemas`. Projections, counts and existence checks change the value shape. Retain coverage even when a value exists.
- For local IPC use the KOI/2 schemas and [member cases](conformance/member.json). Preserve the final LF and exact identity order. Authenticate the IPC peer separately. A syntactically valid preface alone grants nothing.

## Replay

Run `cargo test -p koi-daemon --locked --test contract_conformance` from the workspace. This enumerates every JSON file in `conformance/`, checks the HTTP route inventory and local references, and tests the structural schema subset used by the fixtures (types, keys, required fields, alternatives, enums, constants, numeric and array bounds). Rust parses IPC lines with the daemon's shared parser. The runner validates the subset needed for replay.

The [companion case](conformance/companion.json) checks workload token issuance and listing, Pond denial, JWT lifetime clamping and an aggregate over an empty table.

For other languages, use each [fixture](conformance/) in a fresh disposable environment. Never replay writes against an installed service.

1. For `http` start a new kernel with a simulated LAN (192.0.2.5/24), DNS and an unbound UDP hub. For `routes` additionally found a temporary space with local machine `node` and suffix `internal`, admit a signed join request for the named peer and enable HTTPS projection. The synthetic peer is never contacted. For `fault: dns_persist` block atomic replacement of the DNS file after attaching a fresh state directory.
2. Execute `steps` in order against Operator unless `role` selects Pond. Send `body` as JSON when present. Check the expected HTTP `status` (default 200), validate the documented schema and compare each `expect` JSON Pointer by value. Compare `revision` against the pre-request revision when specified.
3. Wait for the named `settle` route to appear before continuing. Each `layers` triple requires a matching layer, status (null permits any) and detail substring.
4. For `ipc` round-trip every `valid` line byte for byte, check READY echoes where supplied and reject all `invalid` lines. These tests need no real identities.

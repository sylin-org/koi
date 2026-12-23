# Protected routes v1 · experimental

**Use synthetic data only.** Each daemon can run a single protected target, a single viewer or a [collection of up to 16 viewers](multi-target-viewers.md). The modes are mutually exclusive. No cloud service, account, third-party tunnel or new package is required. Existing mapped routes do not authenticate callers. The original [two-host experiment](verified-route-callers-result.md) predates this implementation.

The [decision](../adr/050-verified-route-callers.md) keeps application policy in the consumer. Koi reports a connection as local or member only through an authenticated private socket. A caller without proof never reaches that socket. Every request through the member tunnel stays remote, even when TCP sees a loopback peer. The service does not identify a human.

## Registration

For a single endpoint, pass `--protected-route <absolute-path>` to `koi serve`. A calling machine can instead repeat `--protected-viewer <id>=<absolute-path>` with a separate viewer manifest for each target. Only the service owner should install these files. They remain outside `routes.json`. No HTTP write API is available because every local process can reach the current Operator listener. Use administrator-controlled directories. Unix requires root-owned regular files and checks parent ownership and permissions. Protect Windows paths and their parent directories with service and administrator ACLs. Windows supports the viewer role only.

The following examples are templates. All substituted names, addresses, identifiers and secrets stay outside version control. Use an unused port for each listener. Never place a forwarding proxy in front of the local sockets.

### Linux target

```json
{
  "version": 1,
  "prefix": "sample",
  "listen": "192.0.2.10:7443",
  "endpoint": {
    "role": "target",
    "socket": "/run/example/verified.sock",
    "consumer_uid": 1234,
    "local_uid": 1235
  }
}
```

The endpoint is `sample.protected.<target>.<suffix>` on a separate TLS listener. There is no ordinary SNI fallback or automatic offer. The private consumer owns a Unix stream socket in a restricted directory and runs as a dedicated UID. Configure the service UID and the permitted local operator UID separately. Omit `local_uid` to disable local ingress. Only the configured local UID may use the abstract Linux socket `koi-v1-sample`. Verify the listening process UID before sending local requests. Do not bridge this socket to TCP. A trusted local process that deliberately relays someone else's requests would be acting with its own authority.

### Viewer

```json
{
  "version": 1,
  "prefix": "sample",
  "listen": "127.0.0.1:8443",
  "endpoint": {
    "role": "viewer",
    "target": "garden",
    "target_id": "<64 lowercase hex characters from the current local roster>",
    "address": "192.0.2.10:7443",
    "access_sha256": "<64 lowercase hex characters>"
  }
}
```

Use the target's canonical machine label and pin its full machine key ID. The address directs a connection and conveys no trust. A new target key needs a fresh operator decision. The viewer serves a distinct HTTPS origin such as `https://sample.garden.via.desk.lab.internal:8443/`. The coordinator adds this name to local DNS and the managed hosts fallback. Check the configured web root and normal browser certificate validation before use.

Generate 32 random bytes locally and encode them as 64 lowercase hexadecimal characters. Store only the SHA-256 digest of those **ASCII characters without a newline** in `access_sha256`. Keep the original token in a private credential store. The browser uses HTTP Basic with username `koi` and that token over local TLS. This is a local capability, independent of machine enrollment. Rotate it by replacing the manifest. Never put the token in URLs, command arguments or logs. Native application Basic/Bearer authorization through this endpoint is unsupported because the viewer consumes the Authorization header.

The viewer checks the TLS name, exact Host including port, Origin when present, browser fetch-site metadata and local capability on every HTTP/1.1 request. It denies CONNECT and upgrades. It removes proxy and caller hints, rewrites Host and any accepted Origin to the exact target origin, then opens a fresh mutually proven connection. The browser can reuse its local connection. Application response bytes stream with backpressure. The consumer must still validate its own Host, Origin, resources, policy and method permissions. No web header provides a trust verdict.

## Consumer handoff

1. Accept only the private Unix socket. Verify Koi's expected UID with peer credentials before reading anything. Koi checks the configured consumer UID on the other end. Keep service identities separate. Do not expose an adapter that accepts public input on this channel.
2. Read one bounded ASCII line (maximum 384 bytes, LF terminated). Its exact format is `KOI/1 <class> <fqdn> <generation>\n`. The class is `probe`, `local` or `member`. Require an exact configured name and 32 lowercase hexadecimal generation characters. Reject extra fields, other versions and HTTP arriving before this handshake.
3. Reply with `READY ` immediately followed by the exact received line, including LF. The probe must stay open and silent for the lifetime of the registration. Closing it withdraws the listener and cancels sessions. No HTTP travels over the probe. Reject a stale generation on application connections.
4. Assign the immutable connection class to the web router before parsing requests. Never infer identity from forwarded addresses, connection headers, service names or URL paths. A member may exercise only application rights granted to Mesh. Check every handler, including tools, tiles, streams and policy mutations. Stop producers on disconnect and reject unclassified connections.

## Status, reload and rollback

`GET /v1/protected-routes/status` is Operator-only. A disabled daemon or a collection returns its instance ID and `"route":null`. A single route reports mode `verified-v1`, version, generation, target FQDN, state, a coarse reason when unavailable and the browser URL for a viewer. The viewer's `listening` means the local TLS entry is bound. The target's `active` means the consumer acknowledged the probe. Neither implies permission for an application operation. See the [collection API](multi-target-viewers.md#operator-api) for independent viewer status. Ordinary `/v1/certmesh/https-info` still reports `unsupported` for raw route verification.

Use atomic file replacement. During active service Koi waits 400 ms between manifest checks and withdraws the route if a read takes longer than 400 ms. The roster check runs independently every 100 ms. An endpoint change, withdrawal, missing manifest, lost probe, stale roster or roster hash change cancels the active generation. A new generation must negotiate again. Reload failures are retried. The [one-second cancellation target](../adr/050-verified-route-callers.md#verification-rules) starts when either endpoint adopts a change or detects expiry. It excludes propagation to a disconnected host.

A single endpoint admits 32 concurrent sessions. In a collection, each viewer admits eight. Connection handshakes are time bounded. The target uses the existing TLS 1.3 stack and a distinct `koi-route/1` ALPN. Both parties sign the role, exact roster hash, ordered IDs, route, generation and [TLS exporter](https://www.rfc-editor.org/rfc/rfc9266.html#section-2) with the existing labeled machine signing API. Koi never carries application bytes on the ordinary peer link.

For rollback, disable the protected resource at the consumer, remove both manifests, confirm unavailable status and closed connections, and remove the opt-in arguments before starting an older daemon. Never register the resource as an ordinary route or automatic offer. An older service cannot read a protected registration from the raw route store.

## Evidence and remaining gates

The [Linux integration test](../../crates/koi/src/surfaces/protected/tests.rs) uses two real Certmesh nodes, an isolated web root, TLS at both hops, a synthetic Unix consumer, a local operator connection and a guest that knows the web root. It exercises incorrect proof, wrong consumer UID, header spoofing, cross-origin denial, manifest changes, renewal and cancellation. It checks the consumer socket closes within one second on browser disconnect and on withdrawal while the reader has stopped. For expiry and removal, both the browser and consumer must observe closure within the same second. After the target reopens, it rejects the removed ID before issuing a challenge.

A separate offline Linux test used the consumer's actual web router with a synthetic adapter. The same admitted viewer received 403 under Local and succeeded under Mesh for the monitor list, preview, SSE and multipart. The local operator passed preview under both policies. The viewer could not edit policy. A direct raw HTTP connection to the private socket failed. The two streams closed within 91 ms of local removal in the measured runs.

The [isolated browser check](../analysis/2026-12-23/verified-callers-browser.md) exercised three Chrome sessions with a test certificate pin and hostname mapping. Both streams closed within 101 ms of a signed removal in all three runs. The [installed two-host check](../analysis/2026-12-23/verified-callers-native.md) then passed with native Windows DNS and browser trust, separate Linux service identities and synthetic data. It measured route withdrawal against the installed roster without changing membership.

Production adapters remain out of scope for these measurements. Before release, verify Windows ACL provisioning, sustained backpressure, idle clients, mixed versions, downgrade, application-specific handlers and producer cleanup with the consuming application.

# Multi-target protected viewers

**23 December 2026 · Experimental. Use disposable identities and synthetic data only.** The [single endpoint](protected-routes-v1.md) remains supported. Collection mode runs on the same daemon and uses the existing v1 target protocol.

One Koi daemon lets S² query multiple pinned machines concurrently. If one machine goes offline during a query, the client can retain the other machines’ results. Koi owns the listeners, TLS and machine checks. S² owns client configuration, application policy, error reporting and aggregation.

## Configuration and limits

For collection mode, repeat `--protected-viewer <viewer_id>=<absolute-path>` once per viewer. Each file is an administrator-controlled [v1 viewer manifest](protected-routes-v1.md#viewer). The flag supplies a stable local ID even when a manifest disappears. A target machine uses `--protected-route` as before. These two modes are mutually exclusive.

For example, add these options to the calling machine’s existing service invocation. Keep both files in an administrator-controlled directory. Set both `listen` fields to `127.0.0.1:8443` to share the port. Distinct ports remain supported.

```text
--protected-viewer garden=/etc/koi/viewers/garden.json
--protected-viewer orchard=/etc/koi/viewers/orchard.json
```

Inspect the Operator collection after enabling it. Withdraw one viewer by removing its file. To change its token, publish the new digest using atomic file replacement and update the corresponding client credential. A changed configuration starts a new generation. Rewriting identical configuration leaves a running generation alone. To revert to an older daemon, withdraw all files, confirm session closure, then remove all collection flags before restarting.

- Accept one or more viewers. The command must fit the operating system’s argument length limit. A viewer ID is one lowercase ASCII DNS label matching `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`. Reject mixed flags, invalid or repeated IDs and repeated manifest paths before opening listeners. Never truncate.
- Each viewer has a distinct target key, browser hostname and capability. Require `127.0.0.1` and a nonzero port. Use the canonical target label and its full machine key ID, exactly 64 lowercase hexadecimal characters. Reject case folding, abbreviated pins and a label that maps to a different current key. The network address is a connection hint.
- The collection accepts up to 128 pending ClientHellos with a five-second deadline. After SNI selection, each viewer accepts up to eight sessions including handshakes, with 128 total across all ports. Excess connections close immediately. No session slot is reserved for an idle viewer. The single-route limit remains 32.
- An unreadable or invalid file withdraws only its viewer. Reject a target-role file. On a cold start mark **all** participants in a duplicate pin, hostname or capability digest conflict unavailable. On reload, preserve unchanged entries and reject each changed entry conflicting with one of them. For conflicts among changed entries, reject all participants. Withdraw changed generations before transferring resources. Recheck when files change. Never choose a winner by iteration order or keep serving a superseded manifest.
- A failed bind leaves the viewer unavailable. A viewer hostname has extra target and `via` labels that ordinary single-label mappings cannot produce. DNS projection skips any existing route name. Publish listening viewer names only on local loopback and in the managed hosts fallback. Keep viewers out of route offers, LAN DNS and ordinary HTTPS dispatch.

## Shared HTTPS dispatch

Each eligible viewer holds a lease on its loopback port. The [dispatcher](../../crates/koi/src/surfaces/protected/registry/listener.rs) parses ClientHello with rustls, selects the exact registered SNI name on that port and hands the handshake to the corresponding generation. Missing or unknown SNI closes the connection. There is no default certificate. The selected worker owns its own TLS configuration, session budget and cancellation. A keep-alive connection cannot switch viewers.

The HTTP handler checks Host, Origin when present, and the selected capability on every request. Only an authorized request opens a remote TLS connection. The response body owns its upstream driver. Listing viewers, DNS projection and idle local TLS sockets cause no remote connection. Local manifest polling, certificate preparation and roster checks still consume resources. The final eligible viewer leaving a port releases its socket.

## Operator API

`GET /v1/protected-routes/viewers` returns one snapshot, sorted by `viewer_id`. An example with one healthy listener and one withdrawn manifest follows. Synthetic pins illustrate the encoding.

```json
{
  "instance_id": "10101010101010101010101010101010",
  "viewers": [
    {
      "viewer_id": "garden",
      "target_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "route": {
        "mode": "verified-v1",
        "version": 1,
        "state": "listening",
        "reason": null,
        "generation": "11111111111111111111111111111111",
        "fqdn": "s2.protected.garden.lab.internal",
        "browser_url": "https://s2.garden.via.desk.lab.internal:8443/"
      }
    },
    {
      "viewer_id": "orchard",
      "target_id": null,
      "route": {
        "mode": "verified-v1",
        "version": 1,
        "state": "unavailable",
        "reason": "configuration_unavailable",
        "generation": null,
        "fqdn": null,
        "browser_url": null
      }
    }
  ]
}
```

`GET /v1/protected-routes/viewers/{viewer_id}` returns the selected entry with the snapshot's `instance_id` added at the top level. Return 200 for a configured but unavailable ID and 404 for an unknown ID. Both reads require Operator. Reject Workload and Pond with 403 before lookup. Return no manifest paths, capability material, remote addresses or credential digests. Use coarse reasons such as `configuration_unavailable`, `conflict`, `bind_failed`, `stale_roster` and `target_unavailable`. Omit no fields. A valid, readable viewer configuration may report its pin while unavailable. Otherwise use null.

| Daemon mode | Existing `GET /v1/protected-routes/status` | Collection |
| --- | --- | --- |
| Disabled | Instance ID and null route | Empty |
| Single v1 endpoint | Existing response unchanged | Empty |
| Collection | Instance ID and null route, even with just one entry | All configured IDs |
| Older Koi | Existing behavior | Unsupported |

A client configured for collection mode fails closed on unsupported or missing status. Never select a default viewer. A client configured explicitly for single mode can keep using the original endpoint.

## Query and cancellation rules

The client binds each ID to a target label, full pin, expected HTTPS origin and private token file independently of discovery. Check the current roster, ID, pin, mode, version, listening state, exact protected FQDN, expected URL and 32-character lowercase hex generation before use. Invalidate cached state on instance change and individual bindings on generation change. A listening socket proves only local readiness. The target may still be unreachable or deny the operation.

Use normal TLS validation and the [existing local capability](protected-routes-v1.md#viewer) only at its configured origin. Reject redirects, crossed Host or Origin headers and other viewers' tokens. Never send a credential to ordinary HTTPS, an ambient address or a different viewer. Never retry a failed protected operation on another transport. Preserve completed results and identify failures by the originally requested target.

The viewer's generation describes its local listener. Losing the remote consumer can close a request while the local viewer remains listening. In contrast, replacing a local manifest or rotating its token cancels that viewer's sessions, withdraws its old DNS entry and creates a fresh generation on successful reactivation. A sibling's listener and sessions stay intact.

**Roster changes are shared.** [ADR-050](../adr/050-verified-route-callers.md) binds every session to the exact signed roster hash. On local adoption of a changed roster or on expiry, cancel all old sessions within the existing one-second target. A still-authorized viewer can negotiate again under a fresh shared roster. Removing one member cannot guarantee uninterrupted streams to other members under v1.

## Observed results on 23 December 2026

The isolated Koi test kept two streams open. Removing the first viewer closed its client and consumer within one second. The second stream delivered its final event on the original generation. The test also exercised token rotation, a conflicting digest, loss of the remote target, local-only DNS and signed member removal. The removed member stayed unavailable. Its sibling reconnected after roster convergence.

A second test configured 33 viewers on one loopback listener, filled 128 TLS slots across 32 of them, then admitted the remaining viewer after a slot was freed. The target received no connections from idle TLS clients or a request missing credentials. Malformed JSON withdrew one viewer while preserving the other 32. Shutdown closed the remaining connections and listeners. These checks cover local TLS capacity. They do not measure sustained streaming or real capture workers.

The S² integration run used two synthetic Linux consumers under different UIDs and the real client. Targeted queries and fleet queries returned distinct values with reversed inventory order. The client rejected a wrong token and pin. The two preview policies produced different results. Withdrawing a manifest after a query entered its adapter yielded a named failure alongside the sibling result in 94 ms in the first run. This measurement is specific to that run.

## Implementation and verification

The [registry](../../crates/koi/src/surfaces/protected/registry.rs) reads up to 16 manifests concurrently every 300 ms after reconciliation. The entire scan has one 300 ms deadline. Reads complete out of order. A timed-out read keeps both its per-path and shared permit until the OS operation returns. Late results are discarded. If all 16 reads stall, the next scan withdraws every unconfirmed viewer, including healthy files it could not read. Recovery requires enough reads to finish. These deadlines exclude task scheduling and reconciliation time. The registry resolves reservations as a set and stops changed generations before starting replacements. Each [worker](../../crates/koi/src/surfaces/protected/registry/listener.rs) receives only an approved configuration, checks the roster independently and owns its sessions. The [HTTPS coordinator](../../crates/koi/src/surfaces/https.rs) watches the collection for DNS changes.

The [Linux integration tests](../../crates/koi/src/surfaces/protected/multi_tests.rs) use disposable identities, a local Operator API, synthetic Unix consumers and real TLS. The [registry tests](../../crates/koi/src/surfaces/protected/registry/tests.rs) exercise 512 CLI entries and manifest conflicts. The [HTTP tests](../../crates/koi/tests/http_sse_e2e.rs) check all three listener roles. Use this checklist for cross-project acceptance and remaining release checks.

1. Use one viewer daemon and two Linux target daemons on the same roster. Exercise both TLS hops, distinct consumer UIDs, local DNS, targeted queries and a concurrent S² fleet query. Check returned identities and payloads under Local and Mesh.
2. Hold a response from A and a stream from B open. Withdraw A's manifest mid-query. Check closure at both ends within one second of local adoption. B must complete with its original generation and payload. Preserve B's result and report A's failure. Repeat with a disconnected remote A and with a token rotation. Verify rejected old credentials after reactivation.
3. Remove A from the signed roster. Assert cancellation for both old bindings. Refuse A, reconnect B only after roster convergence and verify that previously completed results survive.
4. Cross tokens, Host, Origin, SNI, pins and forwarded caller headers. Try redirects, an ordinary mapped route and an unavailable viewer. Verify zero protected payload leakage, no cross-viewer credential forwarding and no automatic fallback.
5. Test both status reads under each listener role. Exercise all compatibility rows, malformed files, startup and reload conflicts, independent DNS cleanup, instance changes, shared and dedicated ports above 16 entries and saturation of one viewer while another responds.
6. Check cancellation during blocked writes and idle keep-alive. Measure memory, file descriptors, task cleanup and capture producer shutdown under sustained load. A short functional test cannot establish resource bounds.

For ordinary session offers, follow the existing [lifecycle and replacement contract](../API.md#status-and-diagnostics). On every ready event reconcile the owner's complete offer set in one PUT, then refresh readiness. Reconnect on EOF with bounded backoff. A new instance invalidates session registrations. Keep protected resources out of these offers.

# Verified route callers · 23 December 2026

**Historical prototype results.** The two-host results here apply only to the prototype. Use [automatic member calls](automatic-member-routes.md) for current integrations.

**Keep protected routes disabled.** The isolated experiment demonstrated a genuine member reaching a synthetic application through a browser. Existing mapped routes still forward opaque bytes to one upstream. A remote caller can therefore look local to the application. See the [brief](verified-route-callers.md), [ADR-050](../adr/050-verified-route-callers.md), [current API](../API.md#local-https-routes-dns-views-and-shared-udp) and [authentication matrix](../../SECURITY.md#listener-and-caller-authentication-matrix).

## Sanitized two-host transcript

A Windows viewer ran headless Chrome with an empty profile and no client certificate. Its only browser URL was an ephemeral HTTP loopback path. The viewing process used no consumer client, login or browser trust exception. A separate Debian 13 x86-64 target ran the [test listener](https://github.com/sylin-org/koi/blob/fc51c73889579c92468fb6be70748f2ae21738da/crates/koi/tests/verified_route_callers.rs) and a disposable build of the consumer's web router with an in-memory adapter. Both ends generated new keys for each run. An authenticated controller exchanged only the public bootstrap and control signals. TLS 1.3 ran inside an SSH loopback forward. Even though the destination saw a loopback connection, its verified verdict remained remote.

| Input | Where the verdict came from | Local policy | Mesh policy | Policy edit |
| --- | --- | --- | --- | --- |
| Local control | Target supplied the local fixture class directly | Allow | Allow | Allow |
| Current member | Browser and keep-alive requests over the authenticated tunnel | Deny | Allow | Deny |
| Guest with the web root | TLS succeeded, proof absent, no upstream access | Deny | Deny | Deny |
| Unverified control | Target supplied the guest fixture class directly | Deny | Deny | Deny |
| Wrong signing key or route | Rejected during connection proof | Deny | Deny | Deny |
| Removed key on the same forward | Closed both streams and rejected reconnect | Deny | Deny | Deny |

The consumer checked its reported caller ring, monitor list, raw PNG signature, two multipart frames, SSE snapshot/change/completion and an idempotent request to keep its in-memory safety lock engaged. Denied reads returned 403 with no matching synthetic payload. The viewer received the policy summary. The target's private child pipes carried the verdict and streamed synthetic bytes without a network-accessible upstream. No real display adapter or deployed policy was used.

Two requests reused one authenticated connection with forged local and forwarding headers. Both retained the same member permissions. The fixture read at most 8 KiB of test request headers and queued at most two 4 KiB chunks per streaming child. Dropping a stream kills and waits for the fixture process. The post-run check found no remaining test process. Both services were active and the temporary files were removed.

| Run | First SSE snapshot | First multipart boundary | Both streams closed | Reconnect |
| --- | ---: | ---: | ---: | --- |
| Initial 1 | 18 ms | 58 ms | 45 ms | Denied |
| Initial 2 | 17 ms | 53 ms | 49 ms | Denied |
| Initial 3 | 20 ms | 67 ms | 34 ms | Denied |
| Final 1 | 28 ms | 56 ms | 58 ms | Denied |
| Final 2 | 111 ms | 111 ms | 81 ms | Denied |
| Final 3 | 18 ms | 56 ms | 47 ms | Denied |

Times use the viewer's monotonic clock. The first two columns start just before sending both requests on established connections. The viewer checked SSE first, then multipart. The third begins when the viewer asks the controller to remove the member and ends after EOF on both streams. The target applied a signed removal locally and checked the roster every 50 ms. All samples met the one-second test threshold. They do not measure dissemination across a partition or establish a worst case under load.

Separate local tests exercised a stale timestamp, a wrong protocol version, restarting with another signed space, cancellation of an active session, IPv4 and IPv6 address normalization, the Operator/Pond split, rejection of unsupported registration and refusal to load a v1 file with unknown protection fields.

## Proposed application contract v1

This section describes the intended **future** contract. The current daemon reports `route_caller_verification: "unsupported"` on `GET /v1/certmesh/https-info`. The following registration returns **404** today. An older daemon may ignore additional fields on the ordinary route API. Never use that API as a fallback.

```http
PUT /v1/protected-routes
Content-Type: application/json

{"prefix":"viewer","mode":"verified-v1","channel":"viewer-service","version":1}
```

1. Allow only an authenticated local operator to register. Reject unsupported versions, unknown fields and names already used by any raw route or offer. Resolve the channel from a local administrator's allowlist. Accept no client-selected socket address or arbitrary path.
2. Persist the protected intent in its own versioned store before activation. Never write an ordinary upstream or automatic offer for the same name. On restart reserve the name first, reauthenticate the consumer, and require a fresh acknowledgement. On removal cancel sessions, withdraw the route and clear the persisted intent transactionally. Failure to load, rebind or save cannot create a raw route.
3. Require an exact acknowledgement with the requested prefix, mode and version, a fresh instance and route generation, and `state:"active"`. Expose these through the protected operator endpoint. A missing acknowledgement, changed generation, unavailable channel, stale roster or unsupported version leaves the endpoint unavailable. Report coarse reasons such as `unsupported`, `stale_roster`, `channel_unavailable` or `name_conflict`. Exclude identities, proof material, application bytes and media from telemetry.
4. For Linux use separate local and member Unix sockets in a service-controlled runtime directory. Verify peer credentials at both ends against the configured service identities, restrict socket access and bind each accepted connection to its exact route and generation. Use a separate authenticated local entry point for local operators. Reject unverified callers before upstream dispatch. Windows needs an equivalent service-restricted pipe design. If a platform cannot enforce the handoff, disable the route.
5. The consumer assigns the class once from the private connection. Ignore identity claims in HTTP. Apply Host and Origin validation separately. Preserve the same class for every request, stream, tile and tool invocation. A member gains no configuration rights. Legacy shared loopback listeners must never supply a privileged class for sensitive resources.

## Rollout and rollback

- **Before enabling anything**, withdraw old persisted mappings and automatic offers, deny sensitive resources on the generic listener, and verify direct requests get no data. Upgrade the consumer first in locked mode. Upgrade both Koi endpoints, then register only after the exact capability is present.
- **Release remains blocked** on an authenticated local browser entry, native protected channel and route lifecycle, target and viewer expiry under load, direct-channel rejection, mixed-version daemon restart and downgrade, and the full consumer handler matrix. Exercise actual GET, POST, tools, tiles, composed streams and policy writes through the installed adapters with synthetic data. Confirm that a local operator, the same remote member and an outsider match the table. Repeat after restart and verify worker cleanup on disconnect. Keep hardware disabled until these checks pass.
- **On regression**, stop forwarding, close sessions and withdraw the protected mapping and any competing offers. Disable the sensitive adapter before downgrading either service. Recheck absence after restart. Local-only policy cannot protect a listener that misidentifies remote traffic.

## Reproduction boundary

Local workspace runs passed 115 Rust tests on Windows and 114 on Linux, including the architecture tests. Each skipped four opt-in cases. The browser and both participants ran separately. The live Docker integration remained skipped. Formatting, strict workspace Clippy, the two UI tests, both JavaScript syntax checks and the wire-only build passed. The Linux run used an offline container. Hosted CI was outside this exercise.

At revision `fc51c738`, run `cargo test --locked -p koi --test verified_route_callers` for the self-contained transport tests. The default policy values in that single-process test are assertions about the harness only. The browser and two-host participants are ignored by default. They require a separate test controller and synthetic application fixture. Run the participants with private pipes and test-only profiles. Never capture participant stdout in logs because it carries disposable public enrollment material. The signed proof stays inside TLS. The external consumer build and host-specific controller configuration stay outside Koi.

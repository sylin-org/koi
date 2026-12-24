# Protected routes v1 · two-host browser check

> Historical viewer test. See [automatic member calls](../../design/automatic-member-routes.md) for the current transport.

**23 December 2026 · Passed in isolation at `6e6bb725`.** Three fresh Chrome sessions on Windows exercised the [v1 implementation](https://github.com/sylin-org/koi/blob/fc51c73889579c92468fb6be70748f2ae21738da/docs/design/protected-routes-v1.md) against an x86-64 Debian 13 target. This check replaces the earlier toy viewer for browser-path evidence. It gives no production authorization.

## What ran

Each run created a new signed test space on the target. The viewer joined by invite and signed admission. The route used the normal Certmesh and protected-route code in both participants. A private test harness supplied lifecycle commands and launched a synthetic consumer. The Linux test build permits a manifest owned by the test UID. The consumer and target shared one unprivileged UID. The test left installed services, system trust, personal browser profiles and production identities alone. All display data was synthetic.

The viewer and target connected through separate loopback SSH forwards for enrollment and route TLS. The browser used the local HTTPS origin, supplied its local capability through a Basic challenge and reused the same membership across the two isolated policy configurations. An independent client validated the viewer's TLS 1.3 chain and hostname against the disposable CA. Chrome used a process-scoped pin of that leaf public key and a test-only host mapping. This exercised the browser and application protocol. It did not exercise native DNS, unattended browser trust installation or Schannel revocation checks.

The target accepted only the application fixture's Unix channel. The receiver applied the private connection class to the consuming application's actual HTTP router with a synthetic adapter. A separate UID-checked local request obtained a synthetic PNG under both policies. Raw HTTP sent directly to the application socket failed. No media was saved.

## Observations

| Check | Local policy | Mesh policy |
| --- | --- | --- |
| Browser's reported class | Mesh | Mesh |
| Monitor list and PNG preview | Both 403, no matching payload | Both 200, expected content |
| SSE and multipart | Both 403, no matching payload | Both 200, snapshot and two boundaries observed |
| Policy write from member | 403 | 403 |
| Local operator preview | 200 | 200 |

Caller headers claiming local origin had no effect. Between the two policies the target withdrew the route. The browser received HTTP 502 in all three runs, with no ordinary-route fallback.

| Run | First SSE snapshot | Second multipart boundary | Both streams closed | Browser retry |
| --- | ---: | ---: | ---: | --- |
| 1 | 55 ms | 156 ms | 16 ms | Connection unavailable |
| 2 | 50 ms | 259 ms | 70 ms | 502 |
| 3 | 66 ms | 265 ms | 101 ms | 502 |

The browser measured from each fetch to its first expected content. For revocation, both streams had to be open before the controller requested a signed removal. The last timing spans that request through browser-observed termination of both streams, including an error or EOF. All three met the one-second check. Three observations cannot establish a worst-case bound.

In runs 2 and 3, a separate client validated the target web certificate, negotiated `koi-route/1`, presented an unlisted identity and received no proof or application bytes. After removal, the same forward again completed TLS and the removed ID was refused before a challenge. This distinguishes target rejection from an unreachable viewer.

## Local merge check on 23 December

With the Certmesh control fix from `c77573d2` included, the workspace passed 118 tests on Windows and 118 on Linux. Each run skipped the optional live Docker test and three external browser experiment participants. Formatting, strict Clippy, the UI tests and the wire crate without default features passed. The expanded Linux protected-route test also passed three consecutive runs as an unprivileged user on two CPUs. It checked disconnects at the private socket, a stalled reader, expiry, removal and a reconnect with the removed ID. The status API test confirmed that only the Operator can see the route record.

The isolated Linux consumer fixture repeated both policies against the combined code. The same member was denied under Local and allowed under Mesh for the monitor list, preview, SSE and multipart. Both policies allowed the local preview and refused the guest, raw HTTP and a member's policy edit. Both member streams ended within 19 ms of removal in that run. The Chrome measurements above remain specific to `6e6bb725`.

## Remaining release checks

Repeat with distinct production-style service identities, the native browser trust and DNS paths, an installed adapter, sustained backpressure, mixed-version restarts and downgrade. Verify consumer-specific tools, tiles, other mutations, and capture worker release separately. Keep real displays disabled. All test processes, temporary executable copies and disposable browser profiles were removed. Installed service process IDs and restart counters remained unchanged.

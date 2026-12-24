# Verified callers · installed Windows viewer and Debian target

> Historical viewer test. See [automatic member calls](../../design/automatic-member-routes.md) for the current transport.

**23 December 2026 · Native DNS and browser trust passed. Public release remains open.**

The release builds came from the source tree of `f655e1d0`, based on `675d74b8`. One installed Koi ran per host. The Windows scheduled task and the Debian 13 x86-64 system service retained their existing identities, signed roster, web root and ordinary routes. The test used an opt-in manifest at each end, a direct LAN connection and an isolated consumer running the application's web router with a synthetic adapter. No machine was enrolled or removed for this check.

## Browser and private handoff

- Windows reported an unchanged machine web root and split DNS through NRPT. A direct query to Koi DNS with hosts lookup disabled returned loopback for the viewer with a 30-second TTL. The Windows resolver also returned loopback. Koi maintained its normal hosts fallback, so the browser's precise resolution source is unknown.
- PowerShell reached the viewer over HTTPS and received the expected 401 challenge. Fresh Chrome 159 profiles used normal certificate validation and the Koi hostname. No test root, certificate exception, public-key pin, browser DNS mapping or SSH tunnel was used for application traffic.
- The browser answered the local Basic challenge through the test controller. The target and viewer used their installed machine identities. On Debian, Koi and the synthetic consumer had different UIDs. The consumer ran as a transient systemd dynamic user with a private network namespace and a private Unix socket. It checked the service UID and the route generation.
- A separate TLS client used system trust and the target protocol. An unlisted machine ID received zero proof or application bytes under each policy. Raw HTTP sent directly to the private socket was rejected. The permitted local UID received a synthetic PNG under both policies.

| Same enrolled viewer | Local | Mesh |
| --- | --- | --- |
| Class reported by consumer, despite local caller headers | Mesh | Mesh |
| Monitor list and PNG preview | Both 403, no payload match | Both 200, correct fixture data |
| SSE and multipart | Both 403, no payload match | Both 200, first event and second boundary each at 136 ms |
| Policy write | 403 | 403 |

The fixture was locked and read-only. The policy write results do not establish what an unlocked production consumer permits. With both streams active, withdrawing the target manifest closed both within 813 ms measured from before the SSH control command. A subsequent request returned 502. This measures route withdrawal. The [earlier disposable-roster check](verified-callers-browser.md) measured member removal. Neither measurement proves a worst-case bound.

After restoring the Windows task's original arguments, the API reported a null protected route. The test entry disappeared from the managed hosts block and the local DNS listener returned NXDOMAIN for the viewer name. The new executable remained installed. The web root fingerprint and roster membership were unchanged.

### Additional consumer checks

An isolated Linux integration test used the same synthetic consumer build and two disposable Certmesh nodes. These measurements are separate from Chrome. It asserted the application payload as well as the HTTP status.

| Operation from a member | Local | Mesh |
| --- | --- | --- |
| POST monitor query | 403 without fixture monitor | 200 with fixture monitor |
| MCP tool call for the same query | 200 with tool error, no fixture monitor | 200 with fixture monitor and no tool error |
| Local machine tile | 200 with telemetry and a policy denial, no image or console | 200 with a synthetic image |

An HTTP 200 alone would have misclassified two denials. This test covers the selected handlers on the fixture router. It does not establish parity with a released consumer.

### Replacement target

After an interruption on the first host, a second ordinary Debian member took over as the test target. Its installed Koi and the same Windows viewer ran the same release build. Chrome repeated the policy, monitor, preview, SSE and multipart checks, and confirmed the three additional handler results above. Under Local policy the tile contained telemetry without image or console data. The Mesh tile included the synthetic image. Both policies denied the unlisted ID and raw socket request and allowed the local preview.

Under Mesh the first SSE event and the second multipart boundary each arrived at 114 ms. Both streams closed in 440 ms measured from before the control command to withdraw the target. Retry returned 502. After a new generation activated, a separate system-trusted client paused four multipart readers for eleven seconds alongside an idle connection. A control request still returned 200. After client disconnect only the probe socket remained. This short test does not establish sustained memory bounds or production capture worker cleanup.

## Discovery investigation

The consumer reported 14 verified cards and one ambient card. Pairing the card IDs with each query outcome reproduced **one reply from 15** on the Debian target after a boot. The reply was local. Thirteen verified transports reported no route. The ambient peer separately failed on an IPv6 address. No verified query fell back to ambient HTTP. This matches the six pre-upgrade S² measurements between 16:40 and 16:44 UTC. The comparison host returned 12 replies from 15 cards in the same window. Its 12 selected remote routes included a machine with no corresponding card, so the total included the local reply and 11 remote replies.

All twelve reachable peer coordinators sampled from Windows had a non-loopback operator route for the consumer. Six reported zero mDNS rows and zero learned consumer routes. Two independent Debian peers and the target logged a multicast join failure with OS error 19, despite having LAN-discoverable session offers for their front doors. They had no Koi socket on UDP 5353. Another Debian peer running the same binary as the two comparison peers had a live Koi multicast socket and twelve learned consumer routes. Local eligibility alone cannot establish delivery.

On the target, Koi tried to join about 0.85 seconds before Avahi logged the LAN IPv4 address. The old startup path continued indefinitely without discovery. The new [supervisor](../../../crates/koi/src/network/mdns.rs) retries after 1, 2, 4, 8, 16 and then 30 seconds, capped at 30 seconds. It reports unavailable coverage while retrying and distinguishes explicit disablement. On success it browses the door, route and MCP service types, then the normal offer watcher advertises current entries. A deterministic test forces two join failures before success and inspects real UDP browse, announcement and withdrawal packets. It also checks cancellation during backoff.

With the LAN already up, restarting into the candidate produced six usable remote consumer routes. The same query yielded **seven replies from 15**. Six missing remote routes matched the peers with empty discovery tables. One further machine had no ordinary consumer route. The ambient IPv6 failure persisted.

A separate Linux test exercised the real multicast provider inside an isolated network namespace. The harness detached its only non-loopback network before starting the provider, confirmed unavailable coverage, waited through the first retry and attached the network again. Coverage became available 3.04 seconds after startup without restarting the provider. This test ran in a temporary source archive. It did not reboot a physical host.

On a subsequent physical boot of the first target, the new Koi service logged OS error 19 at 16:59:40.628 UTC and discovery recovery at 16:59:47.649 UTC. The same process recovered in **7.02 seconds** with zero service restarts. The consumer again returned seven of fifteen results. The replacement target independently went from one of fifteen replies to eight of fifteen. The eight matching host IDs were precisely its seven selected remote routes plus itself. There were six missing verified routes, one separate ambient failure and zero skips. After the replacement target's final test restart, the session-only MCP offer returned when the consumer republished its offers. The durable web mapping had survived.

### Interface replacement and state permissions

Replacing an interface after a successful join revealed a further gap in `f655e1d0`. In an isolated Linux network, the original listener missed all seven announcements after reattachment and still reported available coverage. Its old record expired. A new control listener immediately received a fresh packet. With `51c9ae7b`, the supervisor observed the interface change, withdrew old observations, reported unavailable coverage during the gap and received new announcements after rejoining. The test replaced a device. A brief outage between samples, unchanged interface metadata or multicast filtering can remain invisible to this check.

A separate check of Unix access permissions found that an ordinary login could read a key-bearing journal on older installations. The check inspected permissions without reading keys. The replacement host's directory was restricted to the service owner before testing. An atomic replacement by the older writer created a new journal with mode `0644` inside the private directory. Commit `7712f872` requests owner-only mode when creating the temporary inode so replacements retain that protection. Review existing directories and backups separately. Past access cannot be ruled out by a later permission change.

Two more observations matter for diagnosis.

- Avahi logged another local mDNS stack and switched to a suffixed hostname. Windows observed both names advertised from the same LAN address. The consumer advertised the original name. Koi had failed to join multicast, and the Docker bridge joined after the conflict. The triggering packet was not captured. The observations are consistent with competing publishers on one host.
- During a later loss of reachability, both address families stopped answering. Windows marked the IPv4 neighbor unreachable. The peer link changed to calling, the four 120-second service records expired, and both learned routes disappeared. The last known peer address still resolved. The viewer remained bound but returned 502. DNS resolution, membership, discovery coverage and a usable route are separate observations.

## Release boundary

The browser measurements used `f655e1d0`. After installing `7712f872` on the replacement target, the new journal inode was owned by root with mode `0600` inside a `0700` directory. The ordinary login could no longer read it. The operator restarted S² to republish both session offers after the Koi restart. The repeat query returned the same eight of fifteen results, matching all seven selected remote routes plus the local machine. Windows received HTTP 200 over trusted HTTPS for the ordinary Koi, S² and MCP names. Both endpoints reported a null protected route. This final check did not repeat the protected browser session.

The local Windows and Linux suites each passed 120 tests with four opt-in tests skipped on the browser candidate. The follow-up at `7712f872` passed 121 on Windows and 122 on Linux with four skipped on each. Strict Clippy, formatting, the UI checks and the wire crate without default features passed. The [protected route contract](https://github.com/sylin-org/koi/blob/fc51c73889579c92468fb6be70748f2ae21738da/docs/design/protected-routes-v1.md) remains experimental. A production consumer, extended load and backpressure, mixed-version restart and downgrade, and real resource cleanup still need evidence. Normal Chrome trust does not supply CRL or OCSP support for strict Schannel clients.

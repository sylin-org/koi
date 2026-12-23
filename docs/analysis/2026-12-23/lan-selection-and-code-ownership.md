# One LAN choice per daemon

23 December 2026 · Local candidates `40b34647` and `4b774e2c` · [Original audit](lan-interface-audit.md)

**Koi and S² advertised the same address through an interface change.** The isolated test reproduced the adapter mix that exposed the old selection bug. It did not reproduce the historical name-conflict packet. No fleet software, policy or identities changed.

## What owns each decision

| Decision | Owner | Contract |
| --- | --- | --- |
| Which link to use | [Kernel LAN observer](../../../crates/koi/src/kernel/lan.rs) | One snapshot of name, index, IPv4 and netmask. A link change wakes consumers. A failed scan yields no selection. |
| What to publish | [Discovery conventions](../../../crates/koi/src/kernel/discovery.rs) | Direct LAN offers must use the selected address. DNS keeps private aliases local. HTTPS routes publish only through a compatible bound front door. |
| What to learn | [mDNS engine](../../../crates/koi/src/network/mdns.rs) | Join and send on one link. Retire old observations before rejoining. Filter IPv4 sources and records by the selected subnet. Reject link-local and mapped IPv6 records. Retain usable AAAA answers including ULA. |
| What a route means | [Discovery hint parser](../../../crates/koi/src/kernel/discovery.rs) | Redial and HTTPS consume the same canonical labels. A conflicting suffix cannot be rewritten into another member's label. A member call still requires a separate proof. |
| What the local names resolve to | [HTTPS coordinator](../../../crates/koi/src/surfaces/https.rs) | Derive local names and their loopback restrictions from the actual SNI table. Recompute DNS, QR eligibility and door offers on selection changes. |
| How the roster is displayed | [Certmesh projection](../../../crates/koi/src/certmesh/projection.rs) | One mapping for live and in-process machine rows, pending requests, evidence and attention. Keep the runtime-specific web-root status, locking, link management and persistence separate. |

The [operator guide](../../GUIDE.md#choose-the-discovery-interface) covers explicit selection. The restricted container Workload listener retains a narrower list of recognized bridges. Firewall cleanup uses the same list. Adding a new exclusion from automatic LAN selection never grants a Workload listener on that device.

### S² agreement

An active Koi supplies a locally verifiable `lan_ip` through [HTTPS info](../../API.md). Explicit null means wait. An absent daemon, inactive HTTPS or an older response missing the field allows independent selection. A specific application bind wins or waits. A deliberate internal bridge may require an explicit bind in both applications. Both use the same eligible-link rules and deterministic preference order. Neither application needs the other to start.

Koi checks every two seconds. S² checks every five seconds. Reconciliation is asynchronous. A disappearing interface may be unable to send a goodbye, so another machine can retain a cached record until expiry. The selection controls discovery and derived records. It does not bind wildcard servers to one device or replace firewall rules.

## Reproduction and results

The Koi workspace passed strict Clippy on Windows and Linux, with 127 and 129 passing tests respectively. Each run skipped the existing integration test that requires a live Docker daemon and host Koi. Formatting and diff checks passed.

The additional Linux x86-64 test used the Koi debug daemon and S² musl builds `429946ee7455ee8b` and `7739e06f24bb9c9c` (SHA-256 prefixes), a disposable Certmesh space and a Docker network namespace with no external network. The test created dummy devices inside that namespace. Koi had wildcard TLS, Pond, peer and DNS listeners, an explicit Workload listener on the synthetic bridge, and automatic system trust and OCI discovery disabled. S² used a wildcard IPv4 bind and read-only mode. A UDP listener joined the mDNS group on both links and used Linux IP_PKTINFO to identify each receiving interface. The observer compared positive route records, the S² TXT IPv4 hint and its A record, HTTPS info, decoded invitation addresses and UDP DNS answers.

| Step with docker0 at 172.17.0.1 throughout | Koi route source and A | S² source, TXT and A | LAN DNS and automatic invitation address |
| --- | --- | --- | --- |
| Start with the bridge alone | None | None | None |
| Add eth0 | 192.168.50.5 | 192.168.50.5 | 192.168.50.5 |
| Renumber eth0 | 172.22.5.7 | 172.22.5.7 | 172.22.5.7 |
| Remove eth0 | None | None | None |
| Recreate eth0 with a new index | 172.22.5.7 | 172.22.5.7 | 172.22.5.7 |

Every positive announcement observed above arrived on eth0. The local DNS answer stayed at 127.0.0.1 and Workload health returned 200 at each step. Repeating with loopback-only TLS suppressed the Koi route and LAN HTTPS name while the separately bound peer listener still provided its invitation address. Pinning a nonexistent interface suppressed all automatic hints and routes. Simulated join failures exercised retry and cancellation. A separate OS failure of the transmit-interface socket option was not injected.

**Browsing exposed a second path.** The first S² build advertised correctly but `s2 lan cards` still sent a 32-byte PTR question for `_s2._tcp.local` on docker0. S² then reused the same selector for browsing. In build `7739e06f24bb9c9c`, the question followed eth0 through all three positive rows in the table. Neither a service record nor a question appeared on docker0. The library still emitted empty 12-byte DNS headers there during initialization. With Koi pinned to a missing device and eth0 available, active `lan_ip: null` suppressed both browsing and advertising as agreed.

The experiment used real sockets on synthetic interfaces. It cannot establish physical switch behavior, the original duplicate's trigger, or behavior on every operating system. On overlapping subnets the source-address filter alone cannot establish the receiving interface. Linux additionally disables IP_MULTICAST_ALL. The discovery layer supplies hints only.

## Next cleanup priorities

1. **Match network posture to the chosen link.** [Platform posture](../../../crates/koi/src/platform/network_posture.rs) looks up the default gateway separately. A pinned LAN and the default route can differ. Feed the selected index into gateway and profile lookup, keep the safety decision in the platform layer, and test a public default route alongside a private pinned LAN in both directions. Never infer trust from a pin.
2. **Give host-owned offer names a single definition.** The [grant list](../../../crates/koi/src/kernel/grant.rs), [route publishers](../../../crates/koi/src/surfaces/https.rs) and [explanation precedence](../../../crates/koi/src/kernel/query.rs) repeat owner strings. In particular, `operator-route` is host-generated and absent from the reserved-owner list. Define each owner once, reconcile its intended permissions, then test every host owner against both replacement and coverage updates. This review leaves grants unchanged.
3. **Generate service arguments once.** Windows, launchd, FreeBSD, systemd, NixOS, OpenRC and runit repeat the same machine listener defaults in [platform adapters](../../../crates/koi/src/platform). Build a typed argument list for each installation scope. Keep quoting, paths, elevation and service management in each adapter. Test parity of the rendered arguments, including per-user exclusions.
4. **Reduce Certmesh API branching incrementally.** [HTTP ceremonies](../../../crates/koi/src/surfaces/http.rs) repeatedly choose the live node or in-process service. First test parity for create, invite, join and admission. Share only operations with matching semantics. Live transport, state recovery and authority changes need their own review.

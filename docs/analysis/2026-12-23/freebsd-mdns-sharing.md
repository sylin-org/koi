# Sharing IPv4 mDNS on FreeBSD · 23 December 2026

On FreeBSD 15.2 amd64, Koi received discovery records while the S² daemon had no IPv4 discovery socket. A second wildcard bind failed with `EADDRINUSE` (48). Koi enabled only `SO_REUSEADDR`. The S² responder already enabled both reuse options.

The [Koi socket setup](../../../crates/koi/src/network/mdns.rs) now sets ordinary `SO_REUSEPORT` before binding on FreeBSD. Both daemons need a copy of each multicast packet. Their interface selection, identities and access policy stay unchanged.

## Reproduction and checks

- On FreeBSD, run `cargo test -p koi --lib network::mdns::tests`. The regression uses the production bind on an ephemeral UDP port with loopback multicast and TTL zero. Before the fix the second bind failed. Afterward both sockets received the same PTR query, including after each listener rejoined. All eight mDNS tests passed.
- A separate loopback test used the Koi bind and parser with an S² responder built from mdns-sd 0.13.11. We confined both processes to loopback multicast on a private test port. Koi read unsolicited announcements and queried again after 5.5 seconds. PTR, SRV, TXT and A records matched the fixture in both startup orders and across restarts.
- In a separate bind test both root processes could share, as could two processes under the same ordinary account. A normal user could not bind after root even with both options enabled. Keep the [normal CLI inventory path](../../GUIDE.md#sharing-mdns-on-freebsd) available.

## Live check on UDP 5353

| Stage | FreeBSD native S² browse as root | FreeBSD visible to remote native browsers |
| --- | --- | --- |
| Original Koi held the only socket | 0 cards | Absent |
| Koi updated, existing S² process rebound automatically | 15 peers | Still absent after a minute |
| S² restarted with the same executable | 16 unique cards including self | One FreeBSD card on each of two Linux peers, 16 cards total |

These are individual browse results after startup. Short scans during transitions sometimes saw fewer cards. All native checks used `S2_NO_KOI=1`. The unprivileged native check still returned zero, while the normal CLI found all 15 verified remote cards through Koi.

The running S² process recovered its socket before it recovered publication. If a service originally started with a bind failure, check its advertisement from a peer and restart the affected publisher once if needed. S² has the results for investigating registration after a delayed bind.

Both S² session offers returned. Direct calls were Local, ordinary HTTPS was LAN and verified calls were Mesh in both directions. A full metrics query returned 15 results once and 14 on another run. The intermittent Windows timeout also occurred before the change, with verified policy calls still working.

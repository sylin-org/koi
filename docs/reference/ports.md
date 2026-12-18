# Listeners and firewall

Reachability depends on a real listener, a usable route and firewall policy. Discovery is a separate fact. The preview tests the actual application on a second device; exposing Koi's management API is not that application test.

| Port | Transport and purpose | Default bind / condition |
| --- | --- | --- |
| 5641 | HTTP management API, dashboard, MCP HTTP | `127.0.0.1`; unless HTTP disabled |
| 5642 | Certmesh peer port (provisional) | IPv4 all interfaces by default; only once the machine is given a mesh |
| 5643 | Reserved for a later Certmesh phase | Nothing listens in this build |
| HTTP port + 3 (normally 5644) | Pond reduced read-only browser/API surface | IPv4 all interfaces; only while enabled and its listener is live |
| 53 UDP/TCP | Local DNS resolver | All IPv4 interfaces when resolver starts; private clients by default |
| 5353 UDP | mDNS multicast | Provider-managed multicast sockets |
| Per proxy entry | TLS termination to backend | Entry's configured port; check live status and firewall |
| Per UDP binding | Leased datagram socket | Loopback unless explicitly allowed otherwise |

Local IPC is a Unix domain socket or Windows named pipe, not a network port.

## Configuration

`--port` and `--dns-port` change the corresponding ports. Their environment variables are `KOI_PORT` and `KOI_DNS_PORT`. `--peer-port` (`KOI_PEER_PORT`, config `peer_port`, 5642) changes the Certmesh peer port. The installer's port plan also reserves `acme_port` (`KOI_ACME_PORT`, 5643). Pond uses the resolved HTTP port plus three.

`--http-bind` / `KOI_HTTP_BIND` selects `loopback`, `bridge`, an IP address or `0.0.0.0`. Bridge access and Docker Desktop host access depend on the actual runtime/network; verify from the intended container rather than assuming a hostname bypasses a loopback bind.

`--announce-http` publishes a discovery record without changing HTTP exposure. Do not advertise a loopback-only management endpoint as remotely reachable.

## Certmesh ports

Certmesh is being rebuilt as an operator-signed roster ([ADR-048](../adr/048-certmesh-signed-roster.md)). In this build the peer port (5642 by default, `--peer-port`, bound to `--peer-bind`, IPv4 all interfaces by default) listens only once the machine is given a mesh through the provisional [Certmesh](../guides/certmesh.md) surface; it accepts TLS from the machines the roster lists and refuses all others. Nothing listens on 5643.

## Firewall ownership

Windows installation snapshots and manages its program-scoped rules transactionally with the service installation. Relevant rules cover enabled mDNS/DNS, exposed management HTTP and the optional Pond port. Firewall setup is part of installation verification/rollback, not an unconditional best-effort success.

Per-proxy listener exposure requires explicit firewall configuration where not covered by the installer. Linux/macOS firewall policy remains operator-owned. Never open every capability port as a prerequisite for the container preview; open the application and discovery paths the selected scenario requires.

Check [installation](../guides/install-and-service.md) and [the fleet contract](../../fleet/CONTRACT.md) before changing an existing host. A rule existing does not prove a listener is live, and a listener does not prove another device can reach it. Authentication rules are in [the route matrix](http-route-auth-matrix.md).

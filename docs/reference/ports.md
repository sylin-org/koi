# Listeners and firewall

Reachability depends on a real listener, a usable route and firewall policy. Discovery is a separate fact. The preview tests the actual application on a second device; exposing Koi's management API is not that application test.

## Every port Koi opens

Read from the source: the options in [cli.rs](../../crates/koi/src/cli.rs), the config keys in [config_file.rs](../../crates/koi/src/config_file.rs), and each listener's bind.

| Port | What | Default bind, and when it listens | Option, environment, config key | Who may reach it |
| --- | --- | --- | --- | --- |
| 5641 TCP | HTTP management API, operator UI, MCP over HTTP (`/v1/mcp`), events | `127.0.0.1`; unless HTTP is disabled | `--port`, `KOI_PORT`, `port`; bind `--http-bind`, `KOI_HTTP_BIND`, `http_bind` | Loopback by default. Mutations and protected reads need the daemon token; see [the route matrix](http-route-auth-matrix.md) |
| 5642 TCP | Certmesh peer port | `0.0.0.0` (IPv4 only); only once the machine holds a mesh, and only in Koi installed for the whole machine | `--peer-port`, `KOI_PEER_PORT`, `peer_port`; bind `--peer-bind`, `KOI_PEER_BIND` (no config key) | Anyone who can route to it may connect. Only machines whose keys the roster lists get past the TLS handshake; at most 32 other connections wait at the door, each for at most 10 seconds. The installer's firewall step opens it for private networks |
| 5643 TCP | Certmesh local ACME (`/acme/directory`), plain HTTP | `127.0.0.1` only; while the machine holds a usable web authority. 0 asks the OS for a port | `--acme-port`, `KOI_ACME_PORT`, `acme_port` | Local processes. It issues only this machine's own names, and dns-01 needs the daemon token to publish its answer |
| 5646 TCP | Certmesh guest port: ACME for appliances, and `/revocations.crl` | `0.0.0.0`; only on the member holding the guest-issuer duty | `--guest-port`, `KOI_GUEST_PORT`, `guest_port` | Anyone who can route to it. ACME needs a one-time external account binding; the revocation list needs nothing. The installer's firewall step opens it for private networks |
| HTTP port + 3 (normally 5644) | Pond's reduced read-only browser and API | `0.0.0.0`; only while Pond is enabled and its listener is live | Follows `--port` | Anyone who can route to it; read-only projection |
| 53 UDP/TCP | Local DNS resolver, including the mesh's names for verified members | All IPv4 interfaces when the resolver starts | `--dns-port`, `KOI_DNS_PORT`, `dns_port` | Private-address clients by default (`--dns-public` widens it), rate-limited per source |
| 5353 UDP | mDNS, including Certmesh's `_koi-certmesh._tcp` advertisement | Multicast sockets the mDNS provider manages | `--no-mdns` | The local link |
| Per proxy entry | TLS termination to a backend; on a mesh member, served with the member's certificate | The entry's configured listen port | `koi proxy add NAME --listen PORT` | Anyone who can route to it; check the firewall |
| Per UDP binding | Leased datagram socket | Loopback unless explicitly allowed otherwise | `koi udp` | As bound |

Local sockets are not network ports:

| Socket | Who may use it |
| --- | --- |
| Local control: `koi.sock` in the runtime folder (Linux, macOS), `\\.\pipe\koi` (Windows) | Root and the recorded local operator receive the endpoint and token; see [security](security-model.md) |
| Certmesh local authority: `/run/koi/certmesh.sock` (Linux), a socket in Certmesh's state folder (Windows) | Linux: any account reads, only root changes the mesh. Windows: only Local System, Koi's account and elevated administrators connect. See [Certmesh security](certmesh-security.md) |

## Configuration

Precedence is option, then environment variable, then the config file, then the built-in default. `koi config init` writes the config file with every key commented at its default.

`--http-bind` / `KOI_HTTP_BIND` selects `loopback`, `bridge`, an IP address or `0.0.0.0`. Bridge access and Docker Desktop host access depend on the actual runtime/network; verify from the intended container rather than assuming a hostname bypasses a loopback bind.

`--announce-http` publishes a discovery record without changing HTTP exposure. Do not advertise a loopback-only management endpoint as remotely reachable.

The installer's port plan reserves a run of three ports: HTTP, peer and local ACME (5641, 5642, 5643). When the standard run is taken it moves the whole run and records it in the config file. It does not reserve the guest port.

## Firewall ownership

Windows installation snapshots and manages its program-scoped rules transactionally with the service installation. Relevant rules cover enabled mDNS/DNS, exposed management HTTP and the optional Pond port. Firewall setup is part of installation verification/rollback, not an unconditional best-effort success.

Installed for the whole machine, Koi's firewall step opens the peer port and the guest port for private networks: on Windows rules for the private profile, on Linux under UFW or firewalld, whichever is active, for the private ranges. On Linux it also opens DNS (UDP and TCP 53) for those ranges. On Windows every rule Koi makes (mDNS, DNS, Pond, exposed HTTP, the peer and guest ports) is for the private profile only, so a network Windows calls Public or Domain reaches none of them; the service's firewall check warns for each port whose rule does not cover an active profile. Koi's DNS refuses clients outside private networks. What the step opens is recorded and closed again at uninstall, and `--no-firewall` skips it. Proven under UFW in Linux containers and on a real Linux host with UFW; on Windows a real install set every rule for the private profile and uninstall removed them, but a Public network being refused is not yet shown; firewalld is not yet run ([evidence](../plans/certmesh-roster-evidence.md#gate-4)). Every other port's Linux and macOS firewall policy remains the operator's.

Per-proxy listener exposure requires explicit firewall configuration where not covered by the installer. Never open every capability port as a prerequisite for the container preview; open the application and discovery paths the selected scenario requires.

Check [installation](../guides/install-and-service.md) and [the fleet contract](../../fleet/CONTRACT.md) before changing an existing host. A rule existing does not prove a listener is live, and a listener does not prove another device can reach it. Authentication rules are in [the route matrix](http-route-auth-matrix.md).

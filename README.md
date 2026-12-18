# Koi

### Container services that belong on your LAN

Koi is an open-source host service for container/LAN developers and capable
homelab operators, especially on Windows and Linux. It connects container
lifecycle to local service discovery, names and health checks.

[Certmesh](#private-space-identity-and-trust), locally governed membership for
your own private space, is a provisional operator-signed roster, proven on
Linux and not yet on Windows.

Add a label to a container, find its published endpoint from another machine,
and verify that the application opens. When the container changes or stops,
Koi reconciles the discovery and naming state. This is the initial adoption
focus; the [container guide](CONTAINERS.md) walks through the actual application
and lifecycle checks.

Koi runs locally without an account or hosted control plane. It can work alongside
Docker or Podman, an existing resolver, and an existing reverse proxy.

## Choose an artifact

| Channel | Version | Use |
| --- | --- | --- |
| Published stable | `0.9.0` | Existing stable installation; use its matching release documentation |
| Published prerelease | `1.0.0-rc.2` | Explicitly pinned prerelease with its own validation record |
| Repository source | `1.0.0-dev.0` | Development; not a published candidate or a stable release |

These docs describe current source unless a version is stated. A passing source
check does not establish a supported installed journey. See
[release readiness](docs/launch/README.md) for the chosen artifact, supported
environment and outstanding verification. See the [upgrade guide](docs/guides/upgrading.md)
before changing an existing installation.

Download a pinned archive from [GitHub Releases](https://github.com/sylin-org/koi/releases),
verify its accompanying checksum, and put the binary on your PATH. The
[installation guide](docs/guides/install-and-service.md) explains the checksum-verified
bootstrap scripts, version selection and service installation. npm and
package-manager scaffolds are not advertised as available installation paths.

## Try one container

With a suitable Koi binary and a running Docker engine:

```sh
koi version
koi --daemon
```

Leave the daemon running. In another terminal:

```sh
docker run -d --name koi-demo -p 8080:80 --label koi.announce=koi-demo nginx:alpine
koi mdns discover _http._tcp
koi dns lookup koi-demo
koi health status
```

HTTP examples use curl; in Windows PowerShell select curl.exe or
Invoke-RestMethod. Use a free host port if 8080 is occupied. The image is an example application,
not a pinned acceptance fixture. Confirm runtime access with
`curl -fsS http://127.0.0.1:5641/v1/runtime/status`; access to the Docker/Podman engine must be configured
for the account running the daemon.

From a second machine on the LAN, discover the service and open its actual
HTTP endpoint. Then stop/restart/recreate the container and check the application
and discovery state again. The [complete walkthrough](CONTAINERS.md) explains
these checks and cleanup.

A record in Koi's resolver does not automatically configure the other machine's
DNS. Use the discovered LAN address and port for the first check, then configure
[zone forwarding](docs/guides/dns-coexistence.md) before claiming the friendly
name works through the client's ordinary resolver.

<a id="works-with-your-stack"></a>

## What Koi contributes

| Task | Current capability | Limit to verify |
| --- | --- | --- |
| Publish a container service | Docker/Podman labels or announce environment variable drive mDNS, DNS and health state | A published port and runtime access are required; a running container is not proof the app is ready |
| Discover LAN services from an application | CLI, HTTP and Rust interfaces expose mDNS observations and events | The application must use Koi or an adapter; this is not transparent multicast for unmodified software |
| Keep names in an existing stack | Koi serves a local zone and exports records | Clients or an existing resolver must be configured to use that zone |
| Build a private trust space | Certmesh (provisional): found a mesh, add machines with one approval, open members' applications over HTTPS, remove, recover and leave | Proven on Linux; not yet proven on Windows. Needs Koi installed for the whole machine |
| Add HTTPS | Trust-root tools and a TLS proxy use the chosen certificate | URL, certificate name and this client's trust must agree |
| Observe and automate | HTTP/TCP health, events, Prometheus export and MCP | Observations have a location and freshness; they do not prove every client can connect |

Existing Caddy/Traefik deployments can use
selected [integrations](docs/guides/integrations.md).

## Private-space identity and trust

Certmesh is an operator-signed roster: the operator decides which machines
belong to a private space, members prove it to each other, and each member's
web applications open over HTTPS on the others with no step on them.
[ADR-048](docs/adr/048-certmesh-signed-roster.md) records the design and the
[Certmesh guide](docs/guides/certmesh.md) walks through every journey with
what proved it. A machine-wide Koi founds a mesh with `koi certmesh found` and
joins one with the join string an operator gives it (`koi certmesh join`, or
`koi install --join`). It is provisional, proven on Linux and not yet on
Windows. The container walkthrough does not need it.

## Operate it

The foreground daemon is useful for evaluation. For persistent use, follow
[install and service management](docs/guides/install-and-service.md).
`koi install` asks whether Koi is for this user, the default, or for the whole
machine. For this user it needs no administrator and starts at logon. For the
whole machine (`koi install --machine`, or `--join` with a join string) it
needs an administrator and adds Certmesh, DNS on port 53, and Koi's peer port
opened for private networks in the firewall (`--no-firewall` leaves the
firewall alone).
Koi runs only as its own program; applications reach it through its API, and
there is no embedded mode ([ADR-049](docs/adr/049-koi-runs-only-as-a-service.md)).

The management HTTP API binds to loopback by default. Reads have differing
authorization requirements and mutations require authentication. Containers
using HTTP on native Linux need deliberate bridge exposure and credentials.
Use the [security model](docs/reference/security-model.md) and
[API authentication guide](docs/guides/api-authentication.md).

```sh
koi status
koi launch
koi mdns
koi mdns announce?
```

The CLI and HTTP API are sufficient for the initial supported journey.
`koi launch` opens Koi's built-in interface (Services, mDNS, Certmesh, Settings,
About), the same presentation the desktop app renders; it does not substitute
for verifying the application from a second machine.

## Documentation and development

- [Getting started](docs/tutorials/getting-started.md): choose an artifact and establish a usable endpoint.
- [Container guide](CONTAINERS.md): publication, second-machine access, lifecycle and application-side discovery.
- [User guide](GUIDE.md): daily operation and where to investigate failures.
- [Documentation index](docs/index.md): DNS, TLS, integration and advanced guides.
- [Contributing](CONTRIBUTING.md): development and validation.
- [Adoption decision](docs/adr/046-container-lan-adoption.md): scope and priorities.
- [Release readiness](docs/launch/README.md): evidence required for public claims.

Building current source requires [Rust](https://rustup.rs/) 1.92 or later:

```sh
cargo build --release --locked
```

Source and packaged versions can differ. Report the exact version, installation
method, OS/runtime, expected result and failing step when reporting a problem;
omit tokens, private keys and private network inventory.

Koi is licensed under Apache-2.0 OR MIT.

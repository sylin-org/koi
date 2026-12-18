# Koi documentation

Koi helps container/LAN developers and capable homelab operators publish, find
and maintain usable local services. The starting task is one container, one
second-machine application check, and correct lifecycle through change.

## Start here

1. [Choose and install an artifact](guides/install-and-service.md).
2. [Getting started](tutorials/getting-started.md).
3. [Publish, open and recreate a container service](../CONTAINERS.md).
4. [Diagnose the step that failed](guides/troubleshooting.md).

[Release readiness](launch/README.md) is the authority for supported artifacts and
verified environments. Published stable is 0.9.0; published prerelease is
1.0.0-rc.2; current source is 1.0.0-dev.0. These guides describe current source
unless they identify another version. Use release-matched documentation when
evaluating an older artifact.

## Private-space identity and trust

Certmesh is an operator-signed roster: the operator decides which machines
belong to a private space, and members' applications open over HTTPS on the
others. It is provisional, proven on Linux and not yet on Windows
([Certmesh](guides/certmesh.md), [Certmesh security](reference/certmesh-security.md)).
[ADR-048](adr/048-certmesh-signed-roster.md) records the design.

## Operate a service

| Task | Documentation |
| --- | --- |
| Understand the scope and fit | [Overview](overview.md), [user guide](../GUIDE.md) |
| Publish or discover services | [Containers](../CONTAINERS.md), [runtime](guides/runtime.md), [mDNS](guides/mdns.md) |
| Configure names clients can resolve | [DNS](guides/dns.md), [existing resolver](guides/dns-coexistence.md) |
| Check readiness and changes | [Health](guides/health.md), [system operation](guides/system.md) |
| Run continuously or upgrade | [Installation](guides/install-and-service.md), [upgrading](guides/upgrading.md) |
| Terminate TLS in front of a service | [Proxy](guides/proxy.md), [trust](guides/trust.md) |
| Use an existing monitoring/proxy stack | [Integrations](guides/integrations.md) |

Discovery, reachability and client trust are separate observations. A DNS entry
inside Koi does not configure the client resolver. A private root in an OS store
does not establish that every browser or runtime consumes that store.

## Advanced capabilities

The initial container journey needs neither a private CA nor every interface.
These guides remain available when a concrete integration needs them.

| Capability | Guide |
| --- | --- |
| HTTP authentication | [API access](guides/api-authentication.md) |
| CA root management | [Trust](guides/trust.md) |
| Application-side UDP relay | [UDP](guides/udp.md), [container recipe](guides/recipes/container-udp.md) |
| Agent interface | [MCP](guides/mcp.md) |
| Application integration | [API access](guides/api-authentication.md); no embedded mode ([ADR-049](adr/049-koi-runs-only-as-a-service.md)) |

## Reference and project direction

- [CLI](reference/cli.md), [HTTP API](reference/http-api.md), [wire protocol](reference/wire-protocol.md).
- [Security model](reference/security-model.md), [route authorization](reference/http-route-auth-matrix.md), [ports](reference/ports.md).
- [Architecture](reference/architecture.md), [capability cards](reference/cards/index.md).
- [Contributing](../CONTRIBUTING.md).
- [Container/LAN adoption decision](adr/046-container-lan-adoption.md).
- [Experience direction and interactive concept](ux/README.md).
- [Mission Deslop implementation plan](plans/mission-deslop.md) for the proposed resident service, application contract and operator experience.
- [Release readiness](launch/README.md).

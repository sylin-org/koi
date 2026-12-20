# Koi

**Let everything local find, trust, and talk — quietly.**

Koi is an open-source, cross-platform local-network daemon (Windows and Linux)
that turns ephemeral LAN reality—mDNS advertisements, container ports, local
DNS names, readiness probes, host UDP sockets, and private-space machine
identity—into **live, trustworthy, queryable facts and self-healing
commitments**.

No cloud account. No hosted control plane. No telemetry. Works alongside
Docker, Podman, Kubernetes, Pi-hole/AdGuard, Caddy/Traefik, and Tailscale.

## Ground-up reboot

This branch (`dev`) is a clean ground-up **DDD monolith** built on
[`linqr`](https://github.com/sylin-org/LinqR), unifying:

- **Reactive Fact & Intent Core** — warm in-memory state answered via `linqr`,
  demand-driven provider reconciliation, and bounded occurrence streams.
- **Operator-Signed Certmesh** ([ADR-048](docs/adr/048-certmesh-signed-roster.md)) —
  offline 24-word recovery authority, post-quantum ML-DSA-65 machine keys,
  4-state/9-event peer links, and browser-trusted `.internal` member HTTPS with
  no online CA.
- **Daemon-Only Progressive Model** ([ADR-049](docs/adr/049-koi-runs-only-as-a-service.md)) —
  runs by hand, as a per-user service (zero admin), or as a whole-machine
  service (Certmesh, local DNS, OS trust).
- **Universal Container & App Integration** — built-in Docker/Podman OCI
  adapter plus an open Offer/Watch HTTP/SSE & MCP API for applications, agents,
  and external bridges (such as Kubernetes).

## Key documents

- [Architecture Blueprint](docs/ARCHITECTURE.md) — bounded contexts, ubiquitous
  language, `linqr` model, and UX principles.
- [Harvest Index](docs/HARVEST.md) — locations of archived PoC branches/tags
  and what can be harvested from each.
- [Sylin Stack Canon](docs/adr/STACK-0001-sylin-stack-canon.md) — cross-repo
  layering and enabler-not-competitor doctrine.
- [ADR-048: Certmesh Signed Roster](docs/adr/048-certmesh-signed-roster.md) and
  [Certmesh Specs & Test Vectors](docs/spec/certmesh-format.md).
- [ADR-049: Koi Runs Only as a Service](docs/adr/049-koi-runs-only-as-a-service.md).
- [Sylin Visual Dictionary](docs/design/visual-dictionary.md).

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) OR [MIT](LICENSE-MIT).

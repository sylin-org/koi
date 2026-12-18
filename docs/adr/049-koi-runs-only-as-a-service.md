# ADR-049: Koi runs only as a service

Status: Accepted on 2026-12-17, by the owner's ruling.

## Context

Koi runs in two ways today. The `koi` binary runs as a service on a machine
and serves its HTTP, IPC, MCP and UI surfaces. The `koi-embedded` crate
([ADR-008](008-embedded-facade.md)) lets an application host Koi's domains
in its own process instead. [ADR-020](020-mode-transparent-trust-primitives.md)
and [ADR-021](021-embedded-completion.md) built a trust API for that crate on
the earlier Certmesh, and [STACK-0001](STACK-0001-sylin-stack-canon.md) made
the embedded crates the seam through which other products reach Koi.

The second way costs the user. An embedded copy contends with the machine's
Koi for the same ports, mDNS registrations, DNS names and trust store, and it
appears in no status, dashboard or UI the user can open. Under
[ADR-048](048-certmesh-signed-roster.md) an embedded copy would hold a mesh
identity the user cannot see.
The composition layer, the serving layer, the dashboard and the build features
each carry a second host and a second set of rules for it.

## Decision

Koi runs only as its own service: a system service, or on Linux a per-user
service for an account without administrator rights (`koi install --user`).

- Applications, scripts and the other products of the stack reach Koi through
  its versioned API: HTTP and SSE, local IPC, MCP and the CLI. `koi-client`
  stays as the Rust client of that API.
- No crate is offered for hosting Koi's domains in another process.
  `koi-embedded` is deleted with its tests, examples and guides, and so is
  every piece of code, build feature, check and document that exists only for
  it.
- Nothing is kept for compatibility. There is no shim, no deprecation release
  and no migration for an application that linked the embedded crate.

## Consequences

- The user can see every Koi on a machine and everything it does.
- A per-user Koi does only what its account may. It cannot install the web
  root for the whole machine, open the firewall or answer DNS on port 53, and
  it says so. It joins a mesh with its own key, like any machine.
- The composition and serving layers have one host. Rules that existed only
  for a library host, such as failing fast at the first core that fails, go
  with it.
- An application that wants Koi needs Koi installed on the machine. Under
  STACK-0001 D3, it falls back to working alone when Koi is absent.
- Products that linked `koi-embedded` move to the API, with no compatibility
  period.
- Koi's tests no longer run its domains in process through the embedded
  facade. They test the domains directly and the service through its API.

## Alternatives considered

- **Keep the embedded crate without trust.** It still carries a second host
  that no status shows.
- **Keep it as an unsupported option.** An option that is not tested is one
  a user can be surprised by.

## Relationship to existing records

- [ADR-008](008-embedded-facade.md) and [ADR-021](021-embedded-completion.md)
  are superseded.
- [ADR-020](020-mode-transparent-trust-primitives.md) is superseded by this
  record and ADR-048. Its `Envelope`, `Posture` and same-port dual-mode
  handshake are deleted with no replacement.
- [ADR-014](014-optional-backend-features.md): the lean embedded build and its
  check are deleted. Build features stay only where the binary uses them.
- [ADR-013](013-runtime-adapters.md), [ADR-028](028-outbound-event-fanout.md)
  and [ADR-043](043-observable-domain-boundaries.md) keep their decisions for
  the service. Where they describe an embedded host, that host no longer
  exists.
- [ADR-046](046-container-lan-adoption.md): its API path is the only path for
  downstream projects.
- [STACK-0001](STACK-0001-sylin-stack-canon.md) is revised the same day: every
  seam into Koi is its runtime API.

## Revisions

**2026-12-17, per-user installs.** The owner kept `koi install --user`, so
Koi is a system service or a per-user one, and not one per machine as first
written. The decision, the context and the consequences changed.

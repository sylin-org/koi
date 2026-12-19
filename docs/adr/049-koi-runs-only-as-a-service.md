# ADR-049: Koi runs only as its own program

Status: Accepted on 2026-12-17, by the owner's ruling.

## Context

Koi runs in two ways today. The `koi` binary runs on a machine, by hand or
as a service, and serves its HTTP, IPC, MCP and UI surfaces. The
`koi-embedded` crate ([ADR-008](008-embedded-facade.md)) lets an application
host Koi's domains in its own process instead.
[ADR-020](020-mode-transparent-trust-primitives.md) and
[ADR-021](021-embedded-completion.md) built a trust API for that crate on the
earlier Certmesh, and [STACK-0001](STACK-0001-sylin-stack-canon.md) made
the embedded crates the seam through which other products reach Koi.

The second way costs the user. An embedded copy contends with the machine's
Koi for the same ports, mDNS registrations, DNS names and trust store, and it
appears in no status, dashboard or UI the user can open. Under
[ADR-048](048-certmesh-signed-roster.md) an embedded copy would hold a mesh
identity the user cannot see.
The composition layer, the serving layer, the dashboard and the build features
each carry a second host and a second set of rules for it.

## Decision

Koi runs only as its own program, never inside another. It runs in one of
three ways, and each does what its account may:

- **By hand.** Started from its file, Koi runs in the user's session, as the
  user, until it is stopped.
- **Installed for the user**, the default. Koi starts when the user logs on,
  with no administrator rights: a `systemd --user` service on Linux
  (`koi install --user`) and a logon start on Windows.
- **Installed for the whole machine.** Koi is a system service under an
  account of its own. The installer asks for this before it installs and
  never assumes it. On Windows a small piece running as Local System does
  only the machine-wide steps for the mesh, as a root path unit does on
  Linux.

`koi install` asks which of the two installs the person wants when no flag
says. `--force` takes the default, this user, without asking. A choice
other than the person's own account is carried through: Koi asks the
operating system to run it again with administrator rights (the UAC prompt
on Windows, `sudo` or `pkexec` on Linux), with the choice and the flags, and
never puts a secret on that command line. Declined, nothing is installed.

A Koi that runs as a user offers what needs no administrator, such as mDNS and
UDP. It runs no Certmesh: any program the user runs, a browser extension, an
installer or malware, could read its keys. When the user asks for something
that needs the whole machine, Koi says so and offers that install. A start
that finds Koi already running, for the whole machine or for the same account,
opens that Koi instead of starting another.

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
- A user can start Koi without administrator rights and get what needs none.
  More is one install away, offered at the moment it is needed.
- Certmesh, DNS on port 53 and the firewall need Koi installed for the whole
  machine. Whether Certmesh starts is decided by the account the process runs
  as: Koi's own account, or the system account where ADR-048's choice D1
  falls back to it. No option lets a user's Koi run Certmesh.
- Tests of Certmesh across running daemons run Koi under that account: in a
  Linux container, or on a CI machine with the service installed.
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

**2026-12-17, what runs as a user.** The owner ruled that Koi's capabilities
are progressive. Started by hand, Koi runs as the user; installed, it goes on
the user's account unless the user chooses the whole machine when asked; and
Windows gains the per-user install. A Koi that runs as a user runs no
Certmesh, since any program the user runs could read its keys. The title, the
decision and the consequences changed.

**2026-12-18, the install question and Windows.** The owner ruled that
`koi install` keeps asking unless `--force` is given, that a choice other
than the person's own account is carried through with the system's
elevation prompt instead of an error, and that Koi installed for the whole
machine on Windows runs as `NT SERVICE\koi` with a small Local System piece
for the machine-wide steps (ADR-048's plan, choice D1). The decision
changed.

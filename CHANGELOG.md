# Changelog

Current changes are recorded here for the next artifact. Each published release
retains its own notes at [GitHub Releases](https://github.com/sylin-org/koi/releases).
This file is not a claim that development source has been released.

## [Unreleased]

### Certmesh is replaced

- **Breaking** The earlier Certmesh is gone: the online CA and its key,
  enrollment, member certificates, the mTLS listener, the network ACME
  server, CA backup, restore and standby promotion, lock and unlock, request
  and admission files, and the admin token for mesh changes. Nothing carries
  over and nothing reads, converts or detects its state. If you may return
  to an earlier release, take its backup with that release first; then found
  a new mesh and add each machine again ([upgrading](docs/guides/upgrading.md)).
- What replaces it, provisional ([ADR-048](docs/adr/048-certmesh-signed-roster.md),
  [Certmesh guide](docs/guides/certmesh.md)): a mesh is a roster of machine
  keys that only the operator's keys can sign. `koi certmesh` founds a mesh
  with recovery words shown once, adds machines through a join window with
  one string each and one approval, removes them within a second on every
  connected member, recovers the mesh with the words on a fresh computer, and
  leaves with one command. Members find each other through mDNS, and each
  member's web applications open over HTTPS on the others through Koi's
  proxy, certificate files or a local ACME endpoint. Appliances that cannot
  run Koi can be guests with ACME certificates. No token changes a mesh:
  every change goes through a local socket as root or an administrator.
  Proven on Linux; not yet proven on Windows.
- **Breaking** `koi-embedded` is gone, with everything that existed only for
  it. Koi runs only as its own program; applications use its API
  ([ADR-049](docs/adr/049-koi-runs-only-as-a-service.md)).
- **Breaking** A Koi run as a user, by hand or installed for one user, runs
  no Certmesh. Its status says Certmesh needs Koi installed for the whole
  machine.
- `koi install` asks whether Koi is for this user (the default, no
  administrator) or for the whole machine (Certmesh, DNS on port 53 and a
  firewall rule for the peer port on private networks). `--user`,
  `--machine`, `--join` and `--no-firewall` answer it without asking. On
  Linux the machine-wide service now runs as its own account, `koi`.
- mDNS follows a known service to its new port or address under Avahi and
  keeps every address it resolves to; service records gain `addresses`
  (additive, `ip` stays the first, IPv4 preferred). On Windows a steady
  peer's record keeps every address instead of changing each second, and
  Bonjour follows a restarted peer to its new port (Bonjour has run only in
  unit tests).

### Changed

- An idle daemon keeps one catalog revision between source changes and
  deadlines. Catalog event streams close when the daemon shuts down.
  Runtime retries rejected changes and incomplete registrations.
- **Breaking** Health machines expose `last_seen` as a UTC timestamp in
  place of `last_seen_secs`. The CLI computes the age when rendering.
  Live catalog observations and watched proxy listeners omit `valid_until`.
  Timed probes still expire, and withdrawn or unavailable observations
  carry a ten-minute history deadline from the first loss.
- Services offers Open for one eligible web address, Choose for several and
  Copy for a TCP address. The browser and desktop recheck each selection.
  Pond only presents addresses backed by current mDNS observations.
- **Breaking** Catalog schema 2 replaces service-wide Open and Copy and the
  endpoint's browser flag with per-endpoint action decisions and a binding
  generation. Update the daemon and clients together. Existing installation
  identities and preferences stay at schema 1. See the [HTTP contract](docs/reference/http-api.md).
- Container health checks now follow the exact observed port binding. Replacing
  an instance retires its old destination and health result. Readiness paths
  no longer appear as application links.
- Rust callers constructing runtime `Instance` values should set `generation`
  to zero for the runtime to assign. Health's `replace_scoped_checks` takes
  `ScopedCheck` values with an observation ID and a check configuration.
  Validate prospective checks with `ScopedCheck::validate`.
  Standalone `ServiceHealth` values use `origin: None`. Older JSON without
  the new fields still decodes.
- Documentation now leads with the container-to-LAN task: label a container, open
  its application from another computer, and keep naming/state correct through
  lifecycle changes.
- ADR-046 and Epic 004 establish an operator preview followed by a trusted-service
  extension, with exact artifact evidence and independent user trials.
- Current documentation separates implemented capabilities, incomplete setup
  workflows, installable channels and scenario acceptance.
- Contributor/fleet entry points use one current epic and ledger. The default
  AI documentation bundle excludes research and retired navigation material.

These changes update documentation and its distribution tooling; they do not
claim new runtime functionality or release acceptance.

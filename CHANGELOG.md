# Changelog

Current changes are recorded here for the next artifact. Each published release
retains its own notes at [GitHub Releases](https://github.com/sylin-org/koi/releases).
This file is not a claim that development source has been released.

## [Unreleased]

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

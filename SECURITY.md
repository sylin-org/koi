# Security policy

Koi operates local discovery, naming, readiness checks, UDP bridging, and
private-space trust for networks administered by the machine owner. Finding a
service on a network does not make it authorized, reachable, or trusted.

## Report a vulnerability

Report privately using GitHub's repository Security Advisory reporting flow or
email hello@sylin.org with "koi security" in the subject. Include affected
version/source, impact, and a minimal sanitized reproduction. Do not put an
unfixed vulnerability, private key, recovery words, or daemon token in a public
issue.

Coordinate disclosure with the maintainer. There is no guaranteed response SLA.

## Security boundaries

- Management HTTP binds to loopback by default; every caller authenticates into
  a scoped capability grant (`CallerContext`).
- Koi runs only as its own program ([ADR-049](docs/adr/049-koi-runs-only-as-a-service.md)).
  Per-user installations never run Certmesh.
- Certmesh is an operator-signed post-quantum roster
  ([ADR-048](docs/adr/048-certmesh-signed-roster.md),
  [Certmesh security](docs/spec/certmesh-security.md)). No network token changes
  membership; every approval is local and cryptographically verified.
- OS trust-store, distrust, and name-rule mutations run only through a minimal
  elevated step that verifies cryptographic proof anchored to the
  administrator-recorded space pin.
- Failed trust checks never downgrade to plaintext HTTP or skipped validation.

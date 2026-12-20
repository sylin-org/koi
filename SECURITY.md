# Security policy

Koi operates local discovery, naming, readiness checks, UDP bridging, local HTTPS routing, and private-space trust for networks administered by the machine owner. Finding a service on a network does not make it authorized, reachable, or trusted.

## Report a vulnerability

Report privately using GitHub's repository Security Advisory reporting flow or email hello@sylin.org with "koi security" in the subject. Include affected version/source, impact, and a minimal sanitized reproduction. Do not put an unfixed vulnerability, private key, recovery words, or daemon token in a public issue.

Coordinate disclosure with the maintainer. There is no guaranteed response SLA.

## Security boundaries

- **Memory safety:** Every crate in the workspace (`koi`, `koi-wire`, `koi-roster`, `koi-k8s`) enforces `#![forbid(unsafe_code)]`.
- **Loopback-first management & sealed grants:** Management HTTP binds to `127.0.0.1:5641` by default. Every surface authenticates callers into a sealed `CallerContext` (`LocalOperator`, `PondReadOnly`, `AgentRead`, or `WorkloadBridge`) evaluated inside the kernel before caller filters or projections run.
- **Loopback vs. LAN HTTPS split:** On the TLS 1.3 SNI front-door (`https://koi.<machine>.<suffix>`), loopback connections route to the local Operator surface while LAN peer connections route exclusively to the read-only Pond surface (`Role::PondReadOnly`). Routes mapped with `--loopback-only` reject non-loopback connections before proxying.
- **Read-only AI agent surface (MCP):** Both `koi mcp-serve` and `POST /v1/mcp` enforce `Role::AgentRead` unconditionally; MCP tools can inspect state and run causal explanations, never mutate records or approve Certmesh trust.
- **Operator-signed post-quantum Certmesh ([ADR-048](docs/adr/048-certmesh-signed-roster.md)):** Machine identities use ML-DSA-65 keys that never leave the host. Recovery authority lives offline in a 24-word sheet. No network token changes membership; every admission or removal is cryptographically verified against the space pin and signed roster chain.
- **Home/Away onboarding protection:** LAN invite acceptance is gated by network posture. On public or untrusted networks (e.g., Windows `Public` profile or unrecognized gateway), LAN onboarding pauses automatically. Workstations default to `ask` (explicit local confirmation); `relaxed` homelab onboarding is an explicit opt-in flag (`--relaxed` / `--onboarding relaxed`).
- **Name-constrained local Web PKI:** Every space Web Root CA carries X.509 Name Constraints (`Permitted: .<suffix>`, default `.internal`). It cannot validly sign certificates for public internet domains, and per-machine authorities are further constrained to `<machine>.<suffix>`.
- **Progressive privilege ([ADR-049](docs/adr/049-koi-runs-only-as-a-service.md)):** Per-user installations require no elevation and never touch OS trust stores, split-DNS, port 53, or host firewalls. Whole-machine OS integration is explicit (`koi install --machine --apply`) and reversible (`koi uninstall --machine --apply --suffix <suffix>`).
- **No silent downgrade:** Failed TLS or Certmesh verification never downgrades to plaintext HTTP or skipped certificate validation.

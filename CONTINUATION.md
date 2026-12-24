# Koi contributor handoff

Start every change from an up-to-date `dev` checkout. Integrate code, documentation,
tests and workflow changes into `dev`. Only a release pull request from this
repository's `dev` branch may update `main`. See the [branch workflow](CONTRIBUTING.md#branch-workflow).

Start with [CONTRIBUTING.md](CONTRIBUTING.md) for build prerequisites and checks. [The architecture guide](docs/ARCHITECTURE.md) describes the four crates, the daemon's internal boundaries and the role of the fact tables. Read the [security policy](SECURITY.md) for the controls implemented in this pre-release.

## Operating boundaries

- [ADR-049](docs/adr/049-koi-runs-only-as-a-service.md) defines the service model. Unprivileged processes run without Certmesh. Per-user service definitions pass `--no-certmesh`. Consult the [installation matrix](docs/GUIDE.md#platform-support-and-maturity-matrix) before choosing an adapter.
- [ADR-048](docs/adr/048-certmesh-signed-roster.md) defines the roster design. Its target specifications include work that remains open. The [stack decisions](docs/adr/STACK-0001-sylin-stack-canon.md) cover runtime integration.
- Keep deployment inventories, operator identities, host addresses, credentials and rollback paths outside version control. For an existing installation, consult the operator's private handoff and any gitignored `local/NOTES.md` before touching services. Confirm the OS, CPU architecture and service manager on each approved target.
- Keep a known working keeper available during upgrades. Peers exchanging a JSON proof over 256 KiB both need the updated transport. It accepts roster proof messages up to 1 MiB during authenticated exchanges. Ordinary messages retain the 256 KiB limit. Confirm adopted roster versions and actual link states separately.
- Peer protocol v2 is a coordinated cutover. Upgrade keepers and members together and preserve journals. Port 5642 requires TLS 1.3 with `koi-peer/2`. There is no plaintext fallback. Wait for roster convergence and joined links before changing membership. The signed `control_only` flag isolates a single authenticated request from live sync. Check actual authority on both machines after any interrupted handover.

## Invariants worth testing

1. Persist a proposed route, view or DNS update before publishing the new state. A rejected save must leave memory, revisions and subsequent saves untouched. Exercise the failure with a directory at the target path on all platforms and with a locked file on Windows.
2. Match evidence to a specific endpoint and generation. Reject obsolete reports before updating the observer slot. Expire and refresh evidence in one batch without publishing an intermediate loss of readiness. Revisions advance per changed table.
3. Use route IDs to find the selected endpoint. A display name can have multiple owners. Keep DNS configuration, listener state, upstream readiness and client reachability separate.
4. Retain the latest snapshot even with zero watchers. Tokio watch channels provide `send_replace` and `send_modify` for this purpose.
5. Keep the Kubernetes adapter external. The [API reference](docs/API.md) covers query, watch and bounded readiness batches.

## Verification

Verify [automatic member calls](docs/design/automatic-member-routes.md) with the [Unix integration tests](crates/koi/src/surfaces/mesh/tests.rs). Check both directions, route withdrawal and roster expiry. The ordinary HTTPS upstream cannot establish caller identity, even when it sees loopback.

Read the [23 December integration review](docs/analysis/2026-12-23/README.md) for the tested baseline, packaging changes and outstanding deployment checks.

Run the [contributor checklist](CONTRIBUTING.md#verification-checklist) from the repository root. For a local comparison with the [original assessment](docs/analysis/2026-12-21/README.md), run the release benchmark with cached Cargo dependencies.

```sh
python docs/analysis/2026-12-21/readiness_bench.py .
```

The original daemon probe predates the elevation requirement. Its discovery and MCP steps work in an ordinary user session, but creating a space requires an elevated daemon. Use the isolated Rust integration tests for the complete loopback workflow without changing OS trust or an installed service.

```sh
cargo test --locked -p koi --test operational_independence
cargo test --locked -p koi --test persistence --test http_sse_e2e --test certmesh_peer_wire
```

For physical verification follow the [disconnected LAN procedure](docs/analysis/2026-12-21-operational-integrity/README.md#6-physical-machine-disconnected-lan-verification-procedure) on designated test machines. Record OS service startup, browser trust, restart, network loss, recovery and uninstall independently of automated results.

## Historical material

The [harvest index](docs/HARVEST.md) identifies archived prototypes. Links to retired files in the architecture decisions use commit-pinned source snapshots. With full Git history you can read the same files offline using `git show <commit>:<path>` from the repository root.

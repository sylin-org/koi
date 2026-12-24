# Koi after the fleet rollout · 23 December 2026

This snapshot describes the earlier review at `7aac471f`. Subsequent changes
addressed [hosts reconciliation](hosts-reconciliation.md), route explanations
and build identification. See the [guide](../../GUIDE.md) for current behavior.

**Verdict — fit for daily use on an owner-operated LAN.** I would publish a source preview for experienced operators. I would wait to recommend unattended installations on shared machines. The strongest reason to run Koi is that applications can share a private naming and machine identity system while retaining their own access rules. The clearest remaining weakness is that Koi can report a configured route while the operating system sends a client elsewhere.

Reviewed `main` at `7aac471f`. Read-only observations came from a Windows workstation running the deployed `6c914dfb` artifact, matched by file digest. The subsequent changes on main cover FreeBSD socket sharing, documentation and CI. The numbers below describe one observation window, not uptime or a capacity limit.

## What changed since the [first assessment](../2026-12-21/README.md)

| Question | Evidence today | Judgment |
| --- | --- | --- |
| Will a name survive a restart? | [Persistence tests](../../../crates/koi/tests/persistence.rs) cover operator intent. Session offers remain the publisher's responsibility. [FreeBSD](freebsd-mdns-sharing.md) showed that a recovered socket can still lack an advertisement. | A sensible ownership model. Recovery needs checking from another machine. |
| Can a client trust what it reached? | [Automatic member calls](../../design/automatic-member-routes.md) use the existing service name and TLS port. Both machines prove membership before a private handoff. A browser using ordinary HTTPS gets no machine identity. | Koi owns machine identity and routing. Applications own user identity and permission. Preserve that split. |
| Can an operator understand a failure? | Endpoint generations, stale coverage and explicit ambiguity have regression tests. A pasted HTTPS hostname still falls outside the [explanation lookup](../../../crates/koi/src/kernel/query.rs#L194). | The facts are richer than the answer a person gets. |
| Can the system stand alone? | The [loopback lifecycle test](../../../crates/koi/tests/operational_independence.rs) exercises two daemons without outside services. A heterogeneous physical fleet exercises some of the remaining steps. | The full [disconnected recovery exercise](../2026-12-21-operational-integrity/README.md#6-physical-machine-disconnected-lan-verification-procedure) remains the right acceptance test. |

## The same route from three perspectives

The workstation listed 20 roster entries including itself. Of 19 peer links, 15 were joined and four had no address. The 15 joined peers supplied 45 remote routes, one each for Koi, S² and S² MCP. Koi reported zero attention items.

| Read-only check | Result |
| --- | --- |
| S² fleet metrics selecting IDs | 16 distinct results including local, zero failures or skips |
| S² policy over local loopback and verified member calls | Local here, Mesh on all 15 remote calls |
| S² policy over ordinary HTTPS using Windows resolution | 14 LAN responses, one timeout repeated twice with an eight-second limit |
| Koi DNS queried directly with hosts lookup disabled | 45 of 45 answers matched the selected route address |
| Native Windows resolution | 43 of 45 matched. Two service names for the same peer returned its previous address. |
| Operator explanation by remote hostname and then endpoint ID | 0 of 45 names matched. All 45 IDs matched and were reported as `Not ready (condition: found)` at their respective addresses. |

For the timed-out service, the managed hosts block contained the old address even though the peer's own Koi name was current. Connecting to the selected address with the original hostname, normal certificate verification and TLS 1.3 returned HTTP 200 and LAN policy. This isolates the failure to ordinary name resolution. It does not establish how the stale entries were first written.

The [Windows adapter](../../../crates/koi/src/platform/windows.rs#L160) can discard a hosts update error after the split-DNS rule succeeds. The [coordinator](../../../crates/koi/src/surfaces/https.rs#L1022) then caches the requested snapshot as synchronized. The [shared writer](../../../crates/koi/src/platform/common.rs#L498) also treats a read failure as empty input. These are concrete reasons to change reconciliation even though the original failing operation was not captured.

## Engineering quality

- The four-crate layout is holding up. Protocol documents, wire contracts and Kubernetes integration remain separate from the daemon. [Boundary tests](../../../crates/koi/tests/architecture_boundaries.rs) catch common dependency mistakes through source checks. The [member integration test](../../../crates/koi/src/surfaces/mesh/tests.rs#L189) exercises two-way traffic, rejected proofs, stale membership, withdrawal and revocation under Unix.
- Retiring the viewer manifests and credentials simplified operations. Comparing the shared-viewer revision `1887cdb4` with this main across crate source directories yields 2,011 insertions and 3,372 deletions, including subsequent LAN changes. The more important saving is that a new target needs no second inventory or viewer secret.
- [CI for this revision](https://github.com/sylin-org/koi/actions/runs/51445851552) passed 129 Rust tests on Ubuntu and 127 on Windows, plus UI checks and Clippy. Both skipped the live Docker test. Native FreeBSD and joint S² checks are separate evidence. The two CI counts overlap.
- The [pre-release trust model](../../../SECURITY.md) assumes a trusted local machine. Local Operator access follows listener reachability, machine keys rely on filesystem protection, and the authenticated roster transport still uses plain TCP. The TLS member path has a different contract. These limits matter most on shared hosts and machines running third-party workloads.

## Priorities in order

1. **Make the OS answer converge.** Give one component ownership of desired names and separately track the results of each OS write. Preserve unrelated hosts entries, fail safely on read errors, and retry failed writes even on a quiet network. Exercise a peer address change, an interrupted update and a reboot. Require native resolution and a certificate-checked request to reach the new address without manual repair. Show drift while it persists.
2. **Explain the name people actually use.** Accept an exact route hostname or URL and follow the existing route-to-endpoint IDs under the caller's permissions. Distinguish advertised, untested, failed and stale. Show the last observation time. Keep ordinary queries free of network I/O and offer an explicit active check for DNS, TLS and the application. Test with a working member call and a stale native address at the same time.
3. **Prove independent recovery and limit local authority.** Run the physical offline drill from locally held release files, including keeper loss, recovery, reboot and removal. Verify which users and workloads can change machine state. Give operators an exact build identifier alongside the package version so mixed deployments can be diagnosed without comparing binaries manually.
4. **Prove the application contract travels.** Write a minimal second consumer outside the daemon. Have it handle local, ordinary LAN and verified member requests, a restart, and a member removal. Use that exercise to improve the public quick start. Keep telemetry, display capture, application permissions and fleet deployment in their respective applications.

For routine maintenance, follow the [code ownership review](lan-selection-and-code-ownership.md#next-cleanup-priorities). Prioritize shared offer ownership and matching network posture to the selected interface. Keep the current crate boundaries until a concrete integration requires a change.

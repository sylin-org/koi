# Validation surfaces

This index maps current interfaces to their guards. It does not carry campaign
history or certify the new preview. Exact results belong in
[proof receipts](launch/proof.md); candidate status belongs in
[readiness](launch/README.md) and [the ledger](../fleet/launch/LEDGER.md).

“Unknown since” means no current launch receipt is recorded here. A guard name
shows where validation exists, not that it was run in this documentation change.
Keep the five-column table parseable by scripts/lint-surfaces.sh.

| Surface | Exercised by | Last exercised | Guard | Notes |
| --- | --- | --- | --- | --- |
| Domain boundaries and dependency direction | Repository architecture tests | unknown since 2026-09-12 | crates/koi-common/tests/architecture.rs; CI | Preserve domain ownership and composition boundaries |
| mDNS publication, browse and provider routing | koi-mdns tests and native peer cases | unknown since 2026-09-12 | koi-mdns suite; native provider tests | Actual LAN peer required for platform capability claims |
| Runtime inventory and reconnect | koi-runtime tests and real Docker cases | unknown since 2026-09-12 | koi-runtime suite; runtime integration tests | Real runtime tests may require explicit environment execution |
| Container-derived lifecycle | Composition reconciliation tests and preview fixture | unknown since 2026-09-12 | koi-compose orchestrator and catalog runtime_probe tests, koi-health scoped_ownership test | Test existing containers, port reuse, late results, recreation and removal |
| Service catalog and freshness | Composition, SSE and client tests | 2026-12-15 | crates/koi-compose/src/cores.rs idle_daemon test, catalog.rs tests, koi-serve SSE and koi-client subscription tests | Schema 2 carries endpoint actions, generation and probe target. Quiet inputs retain one revision. Check expiry and ten-minute history eviction run without input. Withdrawal, same-port replacement and process restart invalidate old selections. |
| DNS resolution and delegation | koi-dns tests and ordinary second-client queries | unknown since 2026-09-12 | koi-dns suite | Koi's direct resolver query does not prove client DNS setup |
| HTTP authentication and route classes | Serving tests | unknown since 2026-09-12 | koi-serve suite; route/auth matrix | Classify aggregate reads, streams and unknown peers explicitly |
| Local operator IPC | Serving/local-control tests and installed clients | unknown since 2026-09-12 | koi-serve suite; native installed proof | Verify actual UID/SID authority and one intended daemon |
| CLI syntax and outcomes | CLI help/command tests and versioned quickstart | unknown since 2026-09-12 | koi-net suite | Examples must match the selected artifact |
| Health and reachability | Health tests and real application request | unknown since 2026-09-12 | koi-health suite | A published port or mDNS record does not prove app readiness |
| Proxy data plane | Proxy tests and independent client request | unknown since 2026-09-12 | crates/koi-proxy/src/data_plane_tests.rs | Verify real forwarding and listener lifecycle |
| OS trust installation | Trust tests and actual intended clients | unknown since 2026-09-12 | koi-trust suite; native trust proof | OS-store presence does not establish every client trust source |
| MCP and client SDKs | Transport/client contracts | unknown since 2026-09-12 | koi-mcp suite; Node/Python contracts | Skips and missing optional test dependencies remain explicit |
| UDP bridge | UDP protocol/lifecycle tests | unknown since 2026-09-12 | koi-udp suite | Advanced integration; no transparent compatibility assumption |
| Prometheus export | Serving export tests | unknown since 2026-09-12 | crates/koi-serve/src/prometheus_sd.rs tests | Schema compatibility needs real consumer proof for recipe claims |
| Certmesh links, roster and provisional /v1/certmesh | koi-certmesh suite and three-daemon Gate 2 tests | 2026-12-17 | crates/koi-certmesh suite; crates/koi/tests/certmesh_daemons.rs; scripts/lab/certmesh-mdns.sh | Provisional surface. Loopback daemons only; the mDNS rejoin and the LAN timing run in a container and on two real machines at the gate. See [evidence](plans/certmesh-roster-evidence.md). |
| Certmesh founding and approval (`koi certmesh`, local authority socket, `POST /v1/certmesh/prepare`, MCP `certmesh_status`/`certmesh_prepare`) | koi-certmesh suite, Gate 3 daemon tests and the founding container | 2026-12-18 | crates/koi/tests/certmesh_daemons.rs gate3 and r9 tests; crates/koi-mcp/src/server.rs no_tool_founds_or_approves_a_mesh; scripts/lab/certmesh-daemons.sh; scripts/lab/certmesh-found.sh; scripts/lab/certmesh-account.sh; scripts/lab/certmesh-windows-account.ps1 | Provisional. Certmesh runs only as the machine-wide service account and on Linux only root changes the mesh, so daemon tests run as root in a Linux container; the service as `koi` is the account container. No token approves. The security key is a software stand-in until row 0.4. The Windows service account is an owner kit. See [evidence](plans/certmesh-roster-evidence.md). |
| Certmesh removal, duties, grants and attention (`koi certmesh remove`/`duty`/`grant`/`ask`/`attention`, `GET /v1/certmesh/attention`, `/duties`, `/grants`, the operator UI's attention section) | koi-certmesh gate5 tests and Gate 5 daemon tests | 2026-12-18 | crates/koi-certmesh/src/node/tests.rs and links/tests.rs gate5 tests; crates/koi/tests/certmesh_daemons.rs gate5 tests; fuzz/fuzz_targets/operation.rs | Provisional. One grantable operation, `status`. A removal's "lapse by" time is read from what this machine knows; the window's end is shown in process with an injected clock, not on daemons. See [evidence](plans/certmesh-roster-evidence.md). |
| Certmesh loss and recovery (`koi certmesh recover`/`replace-words`/`operator add`/`operator retire`/`standby enable`/`standby retire`/`leave`, `GET /v1/certmesh/recovery`, peer-port kinds 13 to 17) | koi-certmesh recovery tests and Gate 6 daemon tests | 2026-12-18 | crates/koi-certmesh/src/recovery/tests.rs; crates/koi-certmesh/src/kept.rs and standby.rs tests; crates/koi/tests/certmesh_daemons.rs gate6 tests; scripts/lab/certmesh-recover.sh; fuzz/fuzz_targets/recovery.rs and messages.rs | Provisional. The words and a standby passphrase are typed into the command and never reach the service. Daemon tests run as root in a Linux container; recovery and leave also ran installed, as `koi`, in containers. The web root and the name rule that `leave` removes are Phase 7's. See [evidence](plans/certmesh-roster-evidence.md). |
| Shared UI and headless rendering | Renderer, serving and browser-transport tests | 2026-12-14 | crates/koi-ui/tests/render.rs, tests/home.rs, tests/devices.rs; crates/koi-serve/src/ui.rs; crates/koi-serve/assets/ui-transport.test.mjs | One HTTP(S) validator. Open, Choose and Copy use current addresses. Source and isolated Chrome tests only. See [endpoint action evidence](ux/action-proof.md). |
| mDNS inspector and bounded queries | Domain unresolved-observation/replay tests, authenticated adapter tests, shared renderer and real-DOM interaction probes | 2026-09-13 | koi-common/koi-mdns/koi-dashboard/koi-serve/koi-ui suites; browser smoke; native bridge tests | Source and isolated-browser checks only; [Restoration and review receipt](ux/mdns-inspector-proof.md); query outcomes, provider disagreements, cancellation, DAT and Pond redaction; native visual acceptance remains distinct |
| Shared renderer domain status imports | Exact dependency/type allowlist and negative source-guard fixtures | 2026-09-13 | crates/koi-common/tests/architecture.rs | [Receipt](ux/mdns-inspector-proof.md); source check only; Existing shared status DTOs only; domain cores/commands/modules/wildcards/aliases rejected; guard is not a security sandbox |
| About documentation handoff | Shared source-owned URL set and desktop new-window handler | 2026-09-13 | koi-ui About/URL checks; desktop protocol checks | Source/build check only; [Visual receipt](ux/visual-signature-proof.md); exact docs links use the validated browser opener, remote native windows denied; physical native click-through remains unclaimed |
| Install, upgrade and release channels | Installer contracts, hosted dry run and native install | unknown since 2026-09-12 | release workflow; installer tests | Public endpoint and post-publication download are required |
| CI change-scope selection | Scope classifier contract tests | unknown since 2026-11-05 | scripts/ci-scope.test.mjs; CI Change scope job | Only known documentation paths skip product jobs; mixed, unknown or unavailable comparisons and workflow_dispatch run the full matrix |
| Current documentation | Link/example checks and bundle generation | 2026-09-12 | surface lint; scripts/AiDocDist.ps1 -Validate | [L01 evidence](launch/documentation-proof.md); documentation-only acceptance |

## Updating a row

Change the row when its guard or accepted result changes. A date requires a
linked receipt for the actual source/artifact and case. Failed or incomplete
native proof must remain explicit. Never copy a prior artifact's pass into a
new candidate's acceptance.

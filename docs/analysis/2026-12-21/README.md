# Koi assessment · 21 December 2026

**Windows · `dev` at `9060f494` · `0.1.0-dev.0`**

**Verdict — ready for a supervised pilot.** I would use Koi in a development lab and hold off on recommending an unattended installation. The product is compelling when a person can give a local application a name, open it from a second device, and understand what changed when it stops working. The current build delivers substantial parts of that experience. It loses continuity across a daemon restart, an out-of-order probe result, and a change of client.

This review covers the [rebuilt workspace](../../HARVEST.md) at commit `9060f494`. The findings and line numbers refer to that revision.

## Product direction

**Koi has one job. Make local services reliably reachable by name and explain what is known about that connection.** Discovery, local DNS, certificates, routing and readiness each support that job. Workload scheduling, application management and hosted coordination belong outside Koi. An integration earns its place when it helps publish a local service or consume evidence about one, and the core should keep working when that integration disappears.

Self-reliance should be a release criterion. With the installation files already on hand, disconnect the LAN from the internet. Create a space, join a second machine, map an app, open it by name, restart both hosts and recover access using locally held material. The entire exercise should work without an account, public DNS, a hosted certificate issuer or an external control plane. Repeat with Docker, Kubernetes and MCP absent. This is a proposed acceptance test. The loopback checks below cover only part of it.

## What Koi does

Imagine Grafana running on a small server called `lab`. With a space set up, `koi map grafana 3000` gives it an address like `https://grafana.lab.internal`. Koi can route the connection to the app, publish the name to peers, and maintain the local certificates. Containers can opt in with a label. An operator or application can then ask what Koi has seen and subscribe to changes.

| Capability | What stood out | How far I verified it |
|---|---|---|
| Discovery and naming | mDNS/DNS-SD discovery, local DNS, shared UDP sockets and Docker/Podman events. An external Kubernetes bridge polls Services and EndpointSlices. | [Network tests](../../../crates/koi/tests/network_providers.rs) exercise real sockets. Container and cluster checks used fixtures or mocks. |
| Live inventory | Separates a logical service, a concrete endpoint, the running instance and evidence of health. A disconnected observer can report stale coverage. | [Query tests](../../../crates/koi/tests/kernel_linqr.rs) and direct API checks. This is the strongest part of the design. |
| Machine membership and HTTPS | Signed machine roster, invitations, recovery, peer reconnection, DNS projection and hostname-based TLS routing. | [Multi-node tests](../../../crates/koi/tests/two_daemon_mesh.rs) cover real loopback connections, rename, recovery and restart. I also fetched a test app through TLS using a private in-memory trust store. |
| Operator and developer interfaces | Local console, read-only LAN view, CLI, HTTP/SSE, Rust client and MCP. | The [UI tests](../../../crates/koi/tests/surfaces_ui_mcp.rs) check rendered content and APIs. I exercised the executable and transports directly. Browser usability remains untested. |

## What I would fix before broader rollout

**1. Make the install preview match the running service.** On Windows, `koi install` printed `Certmesh enabled: false` for per-user mode. The [preview and applied task](../../../crates/koi/src/platform/windows.rs#L93) both configure a peer listener, as does the [Linux user unit](../../../crates/koi/src/platform/linux/mod.rs#L642). [Daemon startup](../../../crates/koi/src/surfaces/cli.rs#L294) starts a Certmesh node unconditionally. [ADR-049](../../../docs/adr/049-koi-runs-only-as-a-service.md#L24) explicitly excludes Certmesh in user mode. Generate preview and execution from one plan, make the mode explicit at startup and test which listeners actually start. I inspected the generated commands and source, without installing a service.

**2. Preserve a working address across restart.** My isolated test served an app through `grafana.lab.internal` and returned HTTP 200 with hostname verification. After process termination and a restart using the same data directory, the built-in `koi` route returned. The `grafana` route disappeared. [Manual mappings](../../../crates/koi/src/surfaces/https.rs#L387) live in memory. Persist operator intent using the existing [state directory](../../../crates/koi/src/kernel/persist.rs), keep discovered bindings transient, and verify that an explicit unmap survives the next restart too. Describe temporary mappings explicitly if that lifetime is intentional.

**3. Reject late evidence before writing it.** A service on generation 1 passed a check. Replacement on the same port correctly reset readiness. Generation 2 then passed. A late success from generation 1 under the same observer changed the current service from responding to found. The [ledger](../../../crates/koi/src/kernel/intent.rs#L147) overwrites the endpoint and observer slot, then prunes the mismatched generation. The [existing test](../../../crates/koi/tests/kernel_linqr.rs#L176) sends the late result *before* the current pass. Test both orders, including a late failure, and require the current result and revision to survive unchanged.

**4. Make the same question work everywhere.** Two cases matter for real users.

- While the mapped route served traffic, `koi explain grafana` reported no visible service. An exact endpoint ID also failed for a registered service. The [UI sends a route prefix](../../../assets/ui/shared.js#L311) to a [lookup that matches service names and service IDs](../../../crates/koi/src/kernel/query.rs#L163). Give routes a stable identity and link them to an upstream, its last probe and the machine serving it. Show when several machines use the same prefix.
- With one service in the daemon, HTTP MCP reported **1** and `koi --url <same-daemon> mcp-serve` reported **0**. The [stdio command](../../../crates/koi/src/surfaces/cli.rs#L681) starts an empty kernel. Make it a client of the selected daemon, preserve scope, and report an unavailable daemon explicitly. Run parity tests against the actual executable.

## Engineering quality and scale

The four-crate layout is a meaningful simplification. A client can use the wire layer without pulling in the daemon. Protocol state can be tested with controlled clocks, the Kubernetes adapter stays outside the host, and [watch equality](../../../crates/koi/src/kernel/query.rs#L431) suppresses notifications when the visible answer and coverage stay the same. Keep those boundaries. The tests cover more than the happy path, including [partitions and reordered events](../../../crates/koi/tests/dst_simulation.rs) and [corrupted persisted state](../../../crates/koi/tests/persistence.rs#L112).

**The previous idle revision problem is addressed in the kernel.** On two release-build runs, 25 one-second clock advances produced zero new revisions at every tested size. The evidence had a 60-second lifetime. This measures revision behavior. Whole-daemon CPU consumption remains unmeasured.

**Updating every endpoint gets expensive.** With one service and one preexisting report per endpoint, I refreshed each success once in sequence. Only the clock advanced. These are total times for one full refresh through the kernel, excluding network I/O, initial population and subscribers.

| Endpoints | Run 1 | Run 2 |
|---:|---:|---:|
| 10 | 0.27 ms | 0.26 ms |
| 100 | 40.8 ms | 35.4 ms |
| 250 | 287 ms | 265 ms |
| 500 | 1.25 s | 1.28 s |
| 1,000 | 8.45 s | 8.00 s |

At 1,000 endpoints this exceeds the [default five-second probe interval](../../../crates/koi/src/network/health.rs#L32). This workload is a planning signal for large installations. It does not establish a hard capacity limit. Each [report rebuilds the tables](../../../crates/koi/src/kernel/intent.rs#L211) and each endpoint scans the evidence. The [Kubernetes bridge](../../../crates/koi-k8s/src/lib.rs#L339) already submits reports individually. Batch one snapshot of reports, index evidence by endpoint and generation, then repeat the measurement before pursuing more complex changes.

## Where I would invest

**First, make one local app dependable from a second device.** Start with developers and homelab operators who already run a few containers. Put a single worked example at the top of the README, including the missing step of founding or joining a space. Time the journey from a clean install to a successful browser visit on another machine. Repeat after a host reboot, a container replacement, a port change and a network interruption. Check that removal cleans up only what Koi added. Publish the results by platform before adding another adapter.

**Second, make diagnosis the reason to keep Koi installed.** The [console](../../../assets/ui/shared.js#L283) currently labels a local route “HTTPS READY” based on split-DNS configuration. Show what was actually verified, where and when. A useful answer could say “The name resolves on lab. TLS is listening. The app on port 3000 failed its last check. No other device has tested this route.” Offer a second-device check and surface the same evidence in the CLI, web console and read-only MCP. A person should be able to diagnose a stopped app without reading daemon logs.

**Third, publish a small integration contract.** The [stack decision](../../../docs/adr/STACK-0001-sylin-stack-canon.md) calls for versioned API artifacts. I found the Rust client and guide but no tracked OpenAPI artifact in this checkout. Start with offer replacement, readiness, query, watch and explain. Publish executable examples for replacement, observer loss, stale evidence and reconnect. Use an external client to validate the contract. This serves other applications without adding orchestration to Koi.

## Verification and limits

- Windows workspace tests passed with **92 passed, 0 failed, 1 ignored**. The [ignored test](../../../crates/koi/tests/container_integration.rs#L870) requires a live Docker daemon and host Koi. Strict Clippy passed. `cargo fmt --all -- --check` reported differences in 45 files. The [CI workflow](../../../.github/workflows/ci.yml) runs tests and Clippy on Ubuntu and Windows for pull requests and pushes to `main`.
- The [workflow probe](assessment_probe.py) starts isolated child processes, uses loopback and temporary storage, and simulates process loss on Windows. It does not install a system certificate. The [timing probe](readiness_bench.py) compiles against the checked-out release library with Cargo's offline dependencies.
- I did not install a service, modify OS trust, run a real cluster, test a second physical device or review the cryptographic implementation. Those limits matter for deployment decisions.

## Reproduce the results

Run these commands from the repository root in PowerShell with Python 3, the Rust toolchain and the locked dependencies in the Cargo cache. An offline build needs a prepopulated Cargo cache. To prepare one on a connected build machine, run `cargo fetch --locked`.

```powershell
$analysis = '.\docs\analysis\2026-12-21'
cargo build --locked --offline -p koi --bin koi
python "$analysis\assessment_probe.py" .\target\debug\koi.exe
python "$analysis\readiness_bench.py" .
```

The workflow probe prints the observed readiness, MCP service counts, HTTPS response and routes before and after restart. Compare the output with the findings above. The benchmark prints the idle revision change, median time per report and total refresh time for each size. Run it twice to repeat the comparison.

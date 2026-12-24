# Koi integration review · 23 December 2026

**Recommendation — integrate the rebuild as one commit. Keep unattended rollout on hold.** The source-only transition was accepted and the Windows and Linux test suites passed locally. The three high-priority failures from the [operational review](../2026-12-21-operational-integrity/README.md) now have regression coverage. One remaining UI case surfaced during this review and is fixed in the candidate.

Reviewed `dev` at `5931413d` against the [original assessment](../2026-12-21/README.md) at `9060f494` and the follow-up after `00803838`. The tested candidate at `b43bed73` includes `main` at `b09f0f32`, the pending roster transport fix and the review changes below.

## What improved

| Prior concern | Result on the candidate |
| --- | --- |
| Failed writes could reappear on restart | [Persistence tests](../../../crates/koi/tests/persistence.rs) force route writes to fail, exercise a later valid change and restart, and cover DNS and saved views. Rejected changes stay out of memory and durable state. Invalid input and storage failure produce distinct HTTP responses. |
| A healthy sibling could hide a failed endpoint | [Query tests](../../../crates/koi/tests/kernel_linqr.rs) and an independent daemon probe agreed. With a healthy service on port 8080 and a 503 on 8081, explaining 8081 reported that port as unavailable. A late report for the old generation left readiness and revision unchanged. HTTP and stdio MCP returned the same count. |
| Two sources could share a name | The [HTTP tests](../../../crates/koi/tests/http_sse_e2e.rs) exercise competing routes and changed health paths. The daemon reported ambiguity when asked by name alone. The UI now waits for the routed endpoint even when another endpoint is healthy. |
| Readiness updates were expensive | The wire client splits submissions into batches of at most 512. The [Kubernetes adapter](../../../crates/koi-k8s/tests/k8s_bridge_e2e.rs) uses the batch path. Expiry and refresh publish together. Batch and individual final snapshots agree under controlled clocks. |
| Service configuration and docs disagreed | Per-user definitions disable Certmesh. The unprivileged daemon returned 503 for unavailable Certmesh operations. The [guide](../../GUIDE.md#platform-support-and-maturity-matrix) separates platform support levels. |
| Operation without outside services | The [isolated lifecycle test](../../../crates/koi/tests/operational_independence.rs) covers two nodes, local trust, HTTPS, restart, recovery, unmapping and cleanup on loopback. OS resolver changes, real trust stores and physical reboots still need a disconnected LAN test. |

## Changes made during integration

- **Corrected a false positive in the console.** Route and endpoint updates can arrive separately. With a route present and its endpoint still missing, the catalog showed a successful upstream by borrowing the service verdict. The [new regression test](../../../tests/ui/route-health.test.cjs) failed before the fix. It now verifies missing, down and healthy states in order, plus the exact explanation target. It runs the real catalog renderer with a minimal DOM in Node.
- **Included the pending [Certmesh transport change](../../../crates/koi/src/certmesh/transport.rs).** A [19-member regression](../../../crates/koi/tests/certmesh_peer_wire.rs) exercises both initial contact and an established link. Only authenticated roster exchanges admit JSON messages up to 1 MiB. The ordinary and pre-authentication limit remains 256 KiB. Both peers must support the larger size for a proof above the old limit.
- Limited the wire crate's error derive dependency to its optional client. Added the UI checks to CI, kept operator details out of current contributor instructions and test fixtures, and repaired historical design links.

## Verification on Windows

The original 94 passing Rust tests grew to **107 passed, zero failed, one ignored**. The ignored test requires live Docker. The Kubernetes harness used a mock. The Node regression passed. Formatting, strict Clippy, both JavaScript syntax checks and the wire build with the client disabled passed. Cargo used cached dependencies offline.

| Single-report sweep | 21 December, original | 23 December, run 1 | 23 December, run 2 |
| --- | ---: | ---: | ---: |
| 100 endpoints | 35–41 ms | 5.96 ms | 6.22 ms |
| 500 endpoints | 1.25–1.28 s | 145 ms | 148 ms |
| 1,000 endpoints | 8.00–8.45 s | 613 ms | 606 ms |

The [release benchmark](../2026-12-21/readiness_bench.py) refreshes each existing report individually in the kernel. At 1,000 endpoints the sweep is about 13 times faster than the original and close to the 623–628 ms already measured after indexing. Idle revisions stayed flat at every size. This isolates kernel work and excludes network I/O, listeners and initial population.

In two additional debug daemon probes, 256 individual loopback requests took 1.16–1.24 seconds. One batch took 2.7–16 ms. Each individual request opened a connection, so this comparison includes connection overhead. It supports using the batch API and gives no production capacity estimate.

Reproduce the automated checks from the checkout with cached dependencies.

```sh
cargo fmt --all -- --check
cargo test --workspace --locked --offline --no-fail-fast
cargo clippy --workspace --locked --offline --all-targets -- -D warnings
cargo check -p koi-wire --locked --offline --no-default-features
node --check assets/ui/shared.js
node --check assets/ui/operator.js
node --test tests/ui/route-health.test.cjs
python docs/analysis/2026-12-21/readiness_bench.py .
```

## Local Linux verification

On Debian 13 x86_64 with Rust 1.100.1, **106 tests passed, zero failed and one was ignored**. The ignored case requires a live Docker host. The client-free wire build also passed. The run used a Git archive of the squashed candidate, a cached Rust image and cached dependencies with container networking disabled. This exercises Linux behavior independently of GitHub. The local Linux image lacked Clippy, rustfmt and Node, so those checks ran on Windows only.

## Live follow-up on 23 December

On a Debian 13 member, a five-minute baseline immediately before the update recorded 53 systemd-resolved reloads and 53 cache flushes. Koi's service group was launching the reloads. Changes to the managed hosts block triggered rewrites of the same suffix rule. A failed reload could also be recorded as a completed fallback.

The [Linux adapter](../../../crates/koi/src/platform/linux/mod.rs) now compares the rendered rule, replaces it atomically when changed and retains a pending marker until reload succeeds. The coordinator retries failures after 15 seconds. In an isolated container the first reload deliberately failed. Koi recovered without new traffic. Repeated maps, withdrawals and a restart caused zero additional reloads.

The [mDNS engine](../../../crates/koi/src/network/mdns.rs) had also accepted loopback addresses for shared LAN names. Local upstreams and LAN routes then displaced each other. The publisher now announces LAN offers directly and lets the HTTPS front door advertise its own routes. The receiver rejects unusable addresses from older peers, handles sibling withdrawals and expires stale records.

After the update the same host recorded **zero reloads and zero cache flushes in five minutes**. The drop-in stayed unchanged. All 19 remote routes retained their names and addresses across 591 observations. A separate application restart during this window restored its ephemeral offers without disturbing the resolver. This measures stability over the sample, not CPU usage or DNS response time.

Windows Schannel curl required a revocation check for three tested origins. PowerShell 7 obtained HTTP 200. Requiring revocation on the same .NET client produced `RevocationStatusUnknown`. The [client guide](../../GUIDE.md#windows-certificate-checks) describes the limitation. The API and console now report it independently of local root installation. No certificates or client policies were changed.

The subsequent [lifecycle stream](../../API.md#status-and-diagnostics) was tested locally, separately from the deployed resolver build. Two Linux process launches returned distinct identifiers and both sent a stopping event before exiting on SIGTERM. A reconnect to the same instance retained its identifier. The last local workspace run passed 112 Windows and 111 Linux Rust tests, with one live Docker test ignored on each, and both UI tests passed.

## Merge and deployment decisions

**Suggested PR title — Adopt the four-crate Koi rebuild and verify local service recovery**

The candidate resolves nine conflicts and retains the unsigned Windows policy. It replaces the 18-member `1.0.0-rc.2` workspace with the four-crate `0.1.0-dev.0` source pre-release. The legacy embedded API, installer scripts, packaging and release, publish and QA workflows disappear. The current CI workflow checks Windows and Linux. Consumers of the old crates and installation commands need a migration plan.

1. **For integration**, use the prepared squash based directly on `b09f0f32`. This keeps intermediate development commits containing operator notes out of main's ancestry. History already published on dev is unchanged. The [GitHub workflow](../../../.github/workflows/ci.yml) runs on pull requests and pushes to main. Its hosted checks remain unverified.
2. **Before deploying**, resolve the Windows Defender quarantine incident and verify the intended artifact and service startup on a controlled system. Retain a working keeper and a tested rollback path. Verify actual peer links and roster adoption separately during mixed-version upgrades.
3. **Before recommending unattended use**, run the [physical disconnected LAN procedure](../2026-12-21-operational-integrity/README.md#6-physical-machine-disconnected-lan-verification-procedure) with two machines. Include browser trust, reboot, local recovery and cleanup. Keep the [pre-release security limits](../../../SECURITY.md) explicit.

The most valuable next investment is a repeatable disconnected upgrade and recovery exercise. It tests the promise that a second machine can still open the same name after failure, using only what the operator has locally. Keep optional integrations outside that path.

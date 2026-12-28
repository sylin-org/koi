# Koi 2.3.1 architectural assessment

**Decision proposed** — Keep the modular monolith. Make each product decision once, at the narrowest boundary that can enforce it for all callers. Start with service installation and provider observations. Fix the independent client contract failure in parallel.

Reviewed `dev` at `295f87e8755d16becec65f6b9a50e7ebb4465d2c`. This is a design proposal. No ADR, production behavior, published contract, working test or installed service was changed.

[Verdict](#1-verdict) · [System map](#2-current-architecture) · [Findings](#3-findings-register) · [Parity](#4-behavioral-parity) · [Execution paths](#5-execution-paths-and-consolidation) · [Design](#6-target-architecture) · [Alternatives](#7-decisions-and-change-experiments) · [Tests](#8-enforcement) · [Roadmap](#9-migration-roadmap) · [Keep](#10-preserve-these-boundaries) · [Evidence](#11-evidence-and-limits)

## 1. Verdict

Koi has good examples of the architecture we want. A new query surface can reuse authorization, request preparation and a revisioned snapshot. A new service installer faces a different situation. It must decide which binary to run, what to copy, whether a preview is executable, what to remove and how to report a failed step. Implementing the existing trait leaves those decisions open.

The diagnosis is **strong for installation, mixed for discovery and client conformance, weak as a project-wide generalization**. There is no evidence here about developers' motives. The recurring problem is that a caller and an implementor can each decide the same thing. In other places a boundary discards information the next layer needs.

| Decision | Evidence | What to do first |
|---|---|---|
| Make executable ownership independent of the service manager | Existing-file checks range from digest verification to deletion by pathname | Specify the remove/retain/refuse matrix before extending package support |
| Make preview and apply agree | A synthetic OpenRC or runit preview can lose automatic trust without acquiring the requested service identity | Reject unsupported combinations before rendering or changing state |
| Test shipped clients directly | A valid member line passes the independent Python checker and fails in both shipped JavaScript copies and the Python SDK | Run the published fixture against each exported parser |
| Keep failed discovery distinguishable from authoritative withdrawal | Broken JSON and a valid empty directory produce the same loader result | Decide the withdrawal policy and preserve evidence of failure even when withdrawing |
| Retain existing successful patterns | Shared grants, revision publication, recorded binaries, journal commit and socket ownership | Extend their tests and reuse their mechanisms |

**First architectural change.** Make selecting the binary, resolving service options and authorizing effects a single use case. Demonstrate it with systemd and runit, whose lifecycles differ. Require the same ownership tests of both. Do not enable additional package formats merely because the interface can represent them.

## 2. Current architecture

```text
 CLI / web UI / MCP / HTTP + SSE / local member IPC
                 │
                 ▼
 surfaces ───────┬── coordinates runtime, caller context, routes and trust work
                 ├── platform ── native services, CA stores, resolvers, firewall
                 ├── workloads ─ OCI and file inventories
                 ├── network ─── DNS, mDNS, probes, UDP and TLS listeners
                 ├── certmesh ── node, journal, transport ── koi-roster
                 └── kernel ◄─── grants, intent, clocks, facts, persistence
                         │
                   koi-wire contracts ◄── clients, external koi-k8s over HTTP
```

Arrows summarize responsibility. Each domain may depend on the kernel. The four peer domains cannot import each other or surfaces. The test checks Rust paths, including grouped imports. It cannot detect two legal callers enforcing incompatible semantics. See [`crates/koi/tests/architecture_boundaries.rs:93`](../../crates/koi/tests/architecture_boundaries.rs#L93), [ADR-049](../adr/049-koi-runs-only-as-a-service.md), [architecture](../ARCHITECTURE.md) and [contributor invariants](../../CONTRIBUTING.md#architectural-invariants).

### Ownership and coverage

| Area | Actual decision and effect owners | Assessment |
|---|---|---|
| Composition, configuration and service lifecycle | [`surfaces/cli/args.rs:150`](../../crates/koi/src/surfaces/cli/args.rs#L150) parses intent. [`surfaces/cli/mod.rs:78`](../../crates/koi/src/surfaces/cli/mod.rs#L78) also chooses behavior. [`platform/common.rs:154`](../../crates/koi/src/platform/common.rs#L154) probes and [`platform/mod.rs:273`](../../crates/koi/src/platform/mod.rs#L273) selects an adapter. [`surfaces/cli/serve.rs:3`](../../crates/koi/src/surfaces/cli/serve.rs#L3) assembles runtime handles. | Duplicate decisions and incomplete completion reporting, A01–A05 and A10 |
| Workload discovery, sensors and publication | [`workloads/oci.rs:701`](../../crates/koi/src/workloads/oci.rs#L701), [`workloads/dropin.rs:281`](../../crates/koi/src/workloads/dropin.rs#L281) and [`network/mdns.rs:820`](../../crates/koi/src/network/mdns.rs#L820) translate different evidence. [`kernel/mod.rs:259`](../../crates/koi/src/kernel/mod.rs#L259) authorizes, [`kernel/intent.rs:343`](../../crates/koi/src/kernel/intent.rs#L343) replaces. [`crates/koi-k8s/src/lib.rs:373`](../../crates/koi-k8s/src/lib.rs#L373) uses the public API. | Shared owner model, divergent observations, A07–A08 |
| State, query and notifications | [`kernel/store.rs:64`](../../crates/koi/src/kernel/store.rs#L64) owns per-table changes, [`kernel/query.rs:158`](../../crates/koi/src/kernel/query.rs#L158) query preparation, [`kernel/grant.rs:186`](../../crates/koi/src/kernel/grant.rs#L186) access rules and [`kernel/persist.rs:223`](../../crates/koi/src/kernel/persist.rs#L223) durable file operations. | Preserve. Enforce ordering through common tests, A11 |
| Access, HTTP, CLI, UI and MCP | [`surfaces/http/middleware.rs:154`](../../crates/koi/src/surfaces/http/middleware.rs#L154) guards requests, [`surfaces/http/error.rs:49`](../../crates/koi/src/surfaces/http/error.rs#L49) maps typed failures, [`surfaces/mcp.rs:256`](../../crates/koi/src/surfaces/mcp.rs#L256) narrows access. UI transport lives in [`crates/koi/assets/ui/transport.js:3`](../../crates/koi/assets/ui/transport.js#L3). | Shared decisions with transport-specific edge cases, A06 and A12 |
| Network and workload reachability | [`network/health.rs:156`](../../crates/koi/src/network/health.rs#L156) reports evidence, [`network/udp.rs:225`](../../crates/koi/src/network/udp.rs#L225) tracks bindings, [`surfaces/https/reconcile.rs:26`](../../crates/koi/src/surfaces/https/reconcile.rs#L26) projects routes, [`surfaces/cli/bridge.rs:7`](../../crates/koi/src/surfaces/cli/bridge.rs#L7) owns bridge listeners. | Strong local ownership. Inspect unavailable discovery and shutdown, A08 and A10 |
| Membership and certificates | [`crates/koi-roster/src/roster/store.rs:219`](../../crates/koi-roster/src/roster/store.rs#L219) owns roster transitions. [`certmesh/node/journal.rs:282`](../../crates/koi/src/certmesh/node/journal.rs#L282) persists accepted candidates. [`certmesh/transport/renewal.rs:99`](../../crates/koi/src/certmesh/transport/renewal.rs#L99) coordinates stamp publication. [`surfaces/https/coordinator.rs:153`](../../crates/koi/src/surfaces/https/coordinator.rs#L153) rotates serving material. | Keep authority separate from transport, local trust installation and file export |
| Host integration and recovery | [`surfaces/https/worker.rs:163`](../../crates/koi/src/surfaces/https/worker.rs#L163) coordinates desired space, audit and repair. [`platform/departure.rs:8`](../../crates/koi/src/platform/departure.rs#L8) verifies removal. [`platform/linux/bundle.rs:67`](../../crates/koi/src/platform/linux/bundle.rs#L67) handles managed bundle contents. | Implementation knowledge leaks into coordination, A09 |
| External contracts and distribution | [`crates/koi-wire/src/member.rs:24`](../../crates/koi-wire/src/member.rs#L24), [`tests/conformance/polyglot_client.py:74`](../../tests/conformance/polyglot_client.py#L74), SDKs, npm copy, [`packaging/release.py:20`](../../packaging/release.py#L20), release matrix and native package definitions | Confirmed parser mismatch and maintenance risk, A06 and A13 |

The assessment traces representative code in all four Rust crates and the supporting UI, SDK, packaging and CI paths. It does not claim line-by-line coverage. Evidence limits and repeatable checks appear in section 11.

## 3. Findings register

High means an existing path can misrepresent a consequential operation, remove an unmanaged resource, or break a published contract. Medium indicates a bounded correctness or maintenance risk. Low means present controls materially limit the risk. Confidence describes evidence of the behavior, independently of the potential impact. No critical incident was observed.

### A01 · Ownership and destructive cleanup · High · Source-confirmed

[`platform/linux/openrc.rs:285`](../../crates/koi/src/platform/linux/openrc.rs#L285) checks the stored digest and keeps an unrecorded executable. [`platform/linux/runit.rs:291`](../../crates/koi/src/platform/linux/runit.rs#L291) removes the service directory recursively and the binary by path. [`platform/freebsd.rs:383`](../../crates/koi/src/platform/freebsd.rs#L383) also removes by path. [`platform/linux/mod.rs:779`](../../crates/koi/src/platform/linux/mod.rs#L779) removes systemd registration and leaves the executable. [`platform/macos/launchd.rs:130`](../../crates/koi/src/platform/macos/launchd.rs#L130) verifies both job contents and executable before stopping. [`platform/linux/nixos.rs:436`](../../crates/koi/src/platform/linux/nixos.rs#L436) edits an import, rebuilds and then removes the binary.

Different installation forms justify different removal actions. File existence alone cannot indicate who installed a binary or what else was added to a service directory. A manually replaced executable can be lost on one path and retained on another. OpenRC also removes service configuration before checking a changed binary, so a late refusal can follow partial cleanup. No real removal was run.

**Owner and check.** A shared resource policy should separately classify executable, registration, managed configuration and private state. Verify each before dependent destructive effects. Test an unmanaged file, edited script, foreign directory entry, changed digest, missing receipt and repeat uninstall. Preserve unknown resources and report conflicts. A matching digest is evidence of matching bytes, never sole authority to unlink an arbitrary path.

### A02 · Binary selection follows installer identity · Medium · Source-confirmed

[`platform/linux/mod.rs:48`](../../crates/koi/src/platform/linux/mod.rs#L48) recognizes the exact running path `/usr/bin/koi`. [`surfaces/cli/mod.rs:101`](../../crates/koi/src/surfaces/cli/mod.rs#L101) restricts the alternate-path check to `linux-default`. OpenRC and runit use the base standalone location via [`platform/linux/openrc.rs:86`](../../crates/koi/src/platform/linux/openrc.rs#L86) and [`platform/linux/runit.rs:78`](../../crates/koi/src/platform/linux/runit.rs#L78). The path convention does not query a package database. Native package support can legitimately be restricted to particular distributions. It should be explicit whether using a package in place is supported, rather than silently deriving a copy policy from the supervisor.

**Owner and check.** Resolve source provenance, allowed destination and conflicts separately from service registration. Exercise package-only, standalone-only, both present, same-file, arbitrary download, read-only and external-manager cases. Keep the existing exact-path restriction for privileged service definitions. No general execution from a download path.

### A03 · Preview and execution independently resolve the service · High · Reproduced at renderer level

[`platform/install.rs:50`](../../crates/koi/src/platform/install.rs#L50) holds display text. [`surfaces/cli/mod.rs:138`](../../crates/koi/src/surfaces/cli/mod.rs#L138) permits a Linux machine preview with `--service-user` and calls [`platform/linux/mod.rs:1004`](../../crates/koi/src/platform/linux/mod.rs#L1004). The helper replaces a systemd section if present, toggles automatic trust independently and returns success. In a synthetic test it inserted the user for systemd only. OpenRC and runit lost automatic trust without gaining the requested user. The CLI refuses direct apply for this flag, limiting the impact to advice and manually used output. Its generic follow-up command omits the requested identity ([`surfaces/cli/mod.rs:214`](../../crates/koi/src/surfaces/cli/mod.rs#L214)).

More broadly, apply receives scope, source and onboarding again ([`platform/mod.rs:222`](../../crates/koi/src/platform/mod.rs#L222)). It regenerates the unit from disk state, including an existing seal ([`platform/linux/mod.rs:273`](../../crates/koi/src/platform/linux/mod.rs#L273)). Preview adds seal settings based on requested flags ([`surfaces/cli/mod.rs:120`](../../crates/koi/src/surfaces/cli/mod.rs#L120)). A reinstall can therefore have a preview blind spot. Reading current state is necessary. Maintaining two resolution paths is avoidable.

**Owner and check.** Resolve one structured service specification. Return explicit automatic, manual-only, externally managed or unsupported dispositions. Render flags from fields. Assert the identity, arguments, permissions and credential inputs in the preview equal those sent to a recording executor. Reject an invalid combination before altering trust flags.

### A04 · Protection and preflight cross the CLI boundary · Medium · Source-confirmed

The CLI checks Guix, the package path, systemd presence and protected options, then can provision a seal and persist a token marker before the adapter completes ([`surfaces/cli/mod.rs:94`](../../crates/koi/src/surfaces/cli/mod.rs#L94), [`surfaces/cli/mod.rs:161`](../../crates/koi/src/surfaces/cli/mod.rs#L161)). [`platform/profile.rs:32`](../../crates/koi/src/platform/profile.rs#L32) and [`platform/seal.rs:153`](../../crates/koi/src/platform/seal.rs#L153) maintain separate support matches. [`platform/profile.rs:24`](../../crates/koi/src/platform/profile.rs#L24) rewrites an already rendered command using a substring. [`platform/mod.rs:222`](../../crates/koi/src/platform/mod.rs#L222) centrally enforces elevation but does not own this whole preflight.

Persisting protection early can be essential to safe failure. The uncertainty is what was completed and how to resume after a later failure. Move the decision to a common planner. Keep privileged provisioning, Certmesh checks and OS effects in their current legal dependency directions. Test interruption after marker persistence and retry without weakening protection.

### A05 · Completion is encoded in strings · High · Reproduced helper, source-confirmed CLI

[`platform/common.rs:1002`](../../crates/koi/src/platform/common.rs#L1002) converts a failed operation into a warning string. [`platform/windows.rs:471`](../../crates/koi/src/platform/windows.rs#L471) uses this even for scheduled-task removal. [`platform/mod.rs:252`](../../crates/koi/src/platform/mod.rs#L252) does the same for DNS and trust cleanup. [`surfaces/cli/mod.rs:267`](../../crates/koi/src/surfaces/cli/mod.rs#L267) announces removal and prefixes every returned line with `[OK]`. The probe demonstrated the warning shape. The CLI formatting is visible in source. No task was removed.

Continuing independent cleanup is sensible. Losing the distinction between failed, skipped and complete is avoidable. Return typed per-resource outcomes, preserve the underlying error, and reserve complete success for verified required effects. Test a failed unregister followed by successful independent cleanup, including the final CLI text and exit status.

### A06 · Contract checks exercise a different client · High · Reproduced in Python and JavaScript, Go source-confirmed

The first valid [member fixture](../spec/conformance/member.json) and [`crates/koi-wire/src/member.rs:28`](../../crates/koi-wire/src/member.rs#L28) use lowercase `member`, strict framing and validated fields. [`sdk/python/koi_client.py:33`](../../sdk/python/koi_client.py#L33), [`sdk/node/koi-client.mjs:19`](../../sdk/node/koi-client.mjs#L19), [`packaging/npm/lib/koi-client.mjs:19`](../../packaging/npm/lib/koi-client.mjs#L19) and [`sdk/go/koi.go:37`](../../sdk/go/koi.go#L37) look for uppercase `MEMBER`, normalize whitespace and check ID length. The npm test at [`packaging/npm/test/launcher.test.js:172`](../../packaging/npm/test/launcher.test.js#L172) asserts an uppercase `LOCAL` example. [`tests/conformance/polyglot_client.py:74`](../../tests/conformance/polyglot_client.py#L74) has its own parser.

The published member line returned no parsed object in Python and both JavaScript files. Changing only the action to uppercase produced an object. The independent conformance function passed the same fixture file. The SDK README explicitly advertises this contract. A deliberately smaller API could omit connect/accept helpers, but it must parse the daemon's member output. This is evidence of interoperability failure, with no demonstrated authentication bypass. Parsing syntax alone never establishes the identity of the sender.

**Owner and check.** Keep a single normative grammar and shared positive and negative vectors. Run each distributed implementation against the subset it promises. Ship one Node implementation from a single source or fail packaging on drift. Evaluate legacy uppercase examples explicitly before changing compatibility. Exercise malformed framing, bytes, labels and IDs through the exported functions, independently of transport authentication.

### A07 · Inventory acquisition and publication lose different failures · High · Reproduced loader, source-confirmed publication paths

[`workloads/dropin.rs:169`](../../crates/koi/src/workloads/dropin.rs#L169) maps missing, unreadable or inadmissible directories to an empty vector, skips unreadable or invalid files and limits a sorted list to 128 entries. The watcher at [`workloads/dropin.rs:298`](../../crates/koi/src/workloads/dropin.rs#L298) replaces offers, ignores the result and separately requests available coverage. A truncated file in the probe behaved like an empty directory. [`kernel/intent.rs:378`](../../crates/koi/src/kernel/intent.rs#L378) removes an owner on successful empty publication. A parse failure can therefore look like withdrawal. Explicit deletion may reasonably require immediate withdrawal. That decision needs its own evidence.

[`workloads/oci.rs:737`](../../crates/koi/src/workloads/oci.rs#L737) reports acquisition failure and keeps inventory, yet [`workloads/oci.rs:856`](../../crates/koi/src/workloads/oci.rs#L856) discards a failed kernel replacement. [`kernel/intent.rs:350`](../../crates/koi/src/kernel/intent.rs#L350) can reject more than 2,048 indexed offers for an owner. A previous snapshot can survive a rejected update without that error reaching the watcher. [`crates/koi-k8s/src/lib.rs:383`](../../crates/koi-k8s/src/lib.rs#L383) reports fetch failure over HTTP and propagates replacement errors. These sources have different lifetimes and authority. Identical retention would be unsafe.

**Owner and check.** Providers report completeness, errors and explicit removal. A kernel-facing helper applies the appropriate source policy through the existing authorized intent path and returns the actual publication result. Never issue an unconditional healthy update after rejection. Replay valid → malformed → valid → removed, partial scans and a capacity rejection. Assert coverage, routes, revisions and recovery. Keep the last observed inventory distinguishable from eligibility to serve traffic.

### A08 · Failed interface enumeration looks like a successful empty scan · Medium · Source-confirmed

[`platform/mod.rs:137`](../../crates/koi/src/platform/mod.rs#L137) defaults to an empty list. [`platform/linux/mod.rs:816`](../../crates/koi/src/platform/linux/mod.rs#L816) also returns an empty list when enumeration fails. [`surfaces/cli/bridge.rs:24`](../../crates/koi/src/surfaces/cli/bridge.rs#L24) computes stale listeners by set difference and shuts them down. Unsupported capability, no bridges and a failed read lose their distinct meanings. A transient failure can cause listener churn. Blindly retaining bindings on a reassigned interface could have worse consequences.

**Owner and check.** Return a typed scan result. The bridge coordinator owns reconciliation and fail-closed exposure decisions. Bind only verified interfaces under workload authority. Expose uncertainty, retry with a bound, and explicitly close unverified exposure when required. Test stale interface, same address on a new interface, failed scan, recovery and shutdown. No actual interface was changed.

### A09 · DNS scheduling depends on a display string · Medium · Source-confirmed

[`platform/mod.rs:115`](../../crates/koi/src/platform/mod.rs#L115) returns a string. [`surfaces/https/dns_sync.rs:162`](../../crates/koi/src/surfaces/https/dns_sync.rs#L162) uses matching hosts as a shortcut and line 180 switches the next audit behavior on `"systemd-resolved"`. [`surfaces/https/worker.rs:208`](../../crates/koi/src/surfaces/https/worker.rs#L208) also forces native rechecks when port 53 is configured. This second path matters. The review does not establish that Windows NRPT or macOS resolver repair is missing. The issue is that renaming a label can alter execution and a new native mechanism requires knowledge in a generic worker.

[`platform/departure.rs:31`](../../crates/koi/src/platform/departure.rs#L31) also selects managed bundle retirement by adapter ID. Specialized exact-anchor handling is necessary. Give the selected implementation the expected identity and require verified retirement. Return a DNS effect record with method for display, hosts verification, and an explicit native recheck obligation. Keep serialization, deadlines and supersession in the worker. Test renamed labels, pending reload, new desired records during retry and independently managed roots.

### A10 · Shutdown budgets compose poorly · Medium · Source-confirmed timing model, inferred operational impact

[`surfaces/cli/serve.rs:312`](../../crates/koi/src/surfaces/cli/serve.rs#L312) starts stopping, aborts tick tasks and then waits sequentially on several independent timeouts. With all optional branches present their nominal sum is 3 + 5 × 4 + 2 × OCI watcher count + 2 + 3 seconds. The actual active subset varies and many tasks finish concurrently. [`platform/linux/mod.rs:958`](../../crates/koi/src/platform/linux/mod.rs#L958) and [`platform/linux/nixos.rs:106`](../../crates/koi/src/platform/linux/nixos.rs#L106) configure 15 seconds. Individual timeout results are discarded. This arithmetic identifies a missing global deadline, not a measured slow shutdown.

**Owner and check.** The composition root should signal all eligible owners promptly, join in dependency order against one remaining budget and report named overruns. Keep resource-specific cancellation with each handle. Preserve the ability to finish critical durable work. With a fake clock, stall one worker, add watchers and verify bounded exit, port release, final status and remaining tasks.

### A11 · Similar durable mutations need the same law · Low · Source-confirmed duplication, no failure found

[`surfaces/https/route_store.rs:106`](../../crates/koi/src/surfaces/https/route_store.rs#L106), [`network/dns.rs:134`](../../crates/koi/src/network/dns.rs#L134) and [`kernel/mod.rs:125`](../../crates/koi/src/kernel/mod.rs#L125) each stage changes, save, then publish. The different locks, ordering and projections are justified. Existing failure tests at [`crates/koi/tests/persistence.rs:389`](../../crates/koi/tests/persistence.rs#L389) and [`crates/koi/tests/persistence.rs:836`](../../crates/koi/tests/persistence.rs#L836) are valuable. A universal repository abstraction would hide lock ownership and risk changing semantics.

**Owner and check.** Share a test scenario for rejected save → unchanged live view and revision → successful unrelated mutation → restart. Keep individual commit mechanisms. Consolidate the two route mutation bodies locally only if this reduces lock-order duplication without moving disk I/O into readers.

### A12 · Authenticated UI framing lacks an explicit pending bound · Medium · Source-confirmed difference, inferred resource risk

[`crates/koi/assets/ui/transport.js:11`](../../crates/koi/assets/ui/transport.js#L11) delegates anonymous subscriptions to EventSource and implements authenticated streaming over fetch. The latter accumulates decoded text until a blank line. [`crates/koi-wire/src/client/sse.rs:8`](../../crates/koi-wire/src/client/sse.rs#L8) bounds an unfinished Rust frame at 4 MiB. Browser and typed Rust streams may carry different messages. Identical limits are not automatically correct. A long unterminated authenticated event has no visible application bound in this UI loop.

**Owner and check.** Define a per-stream byte budget from real maximum UI payloads. Test split Unicode, split delimiters, oversized unfinished frames, cancellation and bounded re-subscription. Keep native EventSource where appropriate. No memory exhaustion experiment was attempted.

### A13 · Release targets have multiple representations · Low · Source-confirmed maintenance risk

The build matrix at [`.github/workflows/release.yml:77`](../../.github/workflows/release.yml#L77), archive set at [`packaging/release.py:23`](../../packaging/release.py#L23) and npm resolution at [`packaging/npm/bin/install.js:48`](../../packaging/npm/bin/install.js#L48) each represent i686 support. Runner configuration, archive identity and host detection differ legitimately. All three currently agree on the static target. Preserve native detection and compare the produced, packaged and selectable target sets in a test. Include intentional differences as explicit exclusions. Introduce a generated catalog only if drift warrants it.

## 4. Behavioral parity

### Whole-machine lifecycle

These are source observations. “External” means another manager owns the operation. The table does not assert live support on this workstation.

| Implementation | Executable selection | How the service is registered | Removal behavior observed | Protection preview |
|---|---|---|---|---|
| Standard systemd | Exact package path or standalone | Unit and systemctl | Unit removed, executable retained | Token and seal, manual service identity |
| Immutable Linux | Writable candidate with relabel hook | Reuses systemd workflow | Delegates to base | Token and seal |
| OpenRC | Standalone | init script and supervisor | Receipt checked after service removal | Token/seal unsupported, identity preview misleading |
| runit | Standalone | run script and enable link | Directory and binary by path | Same preview issue |
| FreeBSD | Adapter path | rc.d and sysrc | Script and binary by path | Automatic protected profile unsupported |
| macOS | Managed location | launchd job | Verifies job and binary first | Separate native contract |
| Windows | Machine executable | Scheduled task | Task and integration attempts reported as text | Machine token and platform sealing |
| NixOS | Dedicated path | Module, import and rebuild | Rebuild before path removal | Declarative configuration requires separate review |
| Guix | System profile | External Shepherd configuration | Imperative lifecycle refused | External |

Additional sources: [`platform/linux/immutable.rs:154`](../../crates/koi/src/platform/linux/immutable.rs#L154), [`platform/windows.rs:330`](../../crates/koi/src/platform/windows.rs#L330), [`platform/linux/nixos.rs:357`](../../crates/koi/src/platform/linux/nixos.rs#L357), [`platform/linux/mod.rs:606`](../../crates/koi/src/platform/linux/mod.rs#L606) and [`platform/macos/launchd.rs:182`](../../crates/koi/src/platform/macos/launchd.rs#L182). Per-user mode is a separate dimension. Preserve its limited scope and manual startup where no user supervisor is available. The cross-platform [guide](../GUIDE.md) distinguishes supported and experimental paths.

### Observations, delivery and failure

| Source or consumer | Successful path | Failure or absence | Shared guarantee or gap |
|---|---|---|---|
| OCI | Inventory → owner snapshot | Disconnect retains with unavailable coverage | Kernel replacement rejection discarded |
| Drop-ins | Files → owner snapshot | Invalid files skipped, scan can appear empty | Cannot express incomplete input |
| Kubernetes | Service and slice projection → HTTP | Fetch error reported, publish failure propagated | Keep external and preserve evidence TTL |
| mDNS | Cache projection and offers | Separate coverage signal and publication error handling | Lease and goodbye semantics must remain local |
| Bridge discovery | Interface set → listener diff | Error maps to empty | Cannot distinguish uncertainty from removal |
| Query, watch, MCP | Validate a request under a caller grant | Denied requests and narrower MCP access | Strong shared model, preserve role differences |
| Rust IPC | Canonical member line | Reject invalid frame | Shared grammar fixtures |
| Python, Node, npm, Go | Separate parser implementations | Valid lowercase member line rejected | Go source only, other three executed |

## 5. Execution paths and consolidation

| Journey | Input → decision → effect → observation | Failure, reversal and consolidation |
|---|---|---|
| Machine install and upgrade | CLI resolves scope and profile → adapter plans → CLI can persist protection → adapter resolves binary and writes registration → native start and report | Stopping, copying, sealing or starting can complete separately. Capture completed effects and verify the active command. Package upgrade and daemon restart remain distinct. |
| Uninstall | CLI resolves suffix → platform checks elevation → adapter stops and removes → optional trust and DNS cleanup → text output | Move ownership checks ahead of destructive effects, retain private state, expose partial completion. Separate service removal from binary deletion. |
| Discovery to readiness | OCI, drop-in or Kubernetes observation → authorized owner → [`kernel/intent.rs:343`](../../crates/koi/src/kernel/intent.rs#L343) → [`network/health.rs:156`](../../crates/koi/src/network/health.rs#L156) → [`kernel/intent.rs:519`](../../crates/koi/src/kernel/intent.rs#L519) → projection | Generation changes invalidate old evidence before observer mutation. Preserve event, lease and snapshot differences. Propagate failures before asserting health. |
| Query and watch | [`surfaces/cli/mod.rs:387`](../../crates/koi/src/surfaces/cli/mod.rs#L387) or HTTP → [`surfaces/http/mod.rs:512`](../../crates/koi/src/surfaces/http/mod.rs#L512) or [`surfaces/http/sse.rs:62`](../../crates/koi/src/surfaces/http/sse.rs#L62) → shared validation and preparation → snapshots or changes. [`surfaces/mcp.rs:301`](../../crates/koi/src/surfaces/mcp.rs#L301) also calls the kernel. | Keep narrowing in MCP, ownership filtering in grants and stream termination in the transport. Compare equivalent grants, never assume Operator and Pond return the same rows. |
| Persistent mutation | [`surfaces/http/routes.rs:113`](../../crates/koi/src/surfaces/http/routes.rs#L113) offloads work → candidate under mutation lock → versioned write → committed snapshot → coordinator notification | On rejected save, publish nothing. Delete and restart must agree. Reuse behavioral tests across routes, DNS and views. |
| Route and local trust | [`surfaces/https/reconcile.rs:26`](../../crates/koi/src/surfaces/https/reconcile.rs#L26) selects routing → coordinator binds or swaps TLS → trust worker applies root and desired records → hosts and native audits | Withdrawal, root departure and resolver changes can lag differently. Preserve separate readiness facts and verify only owned integration. |
| Membership and renewal | Roster candidate → [`certmesh/transport/renewal.rs:6`](../../crates/koi/src/certmesh/transport/renewal.rs#L6) → durable journal → runtime publication. Served leaf rotation uses remaining lifetime. [`surfaces/cli/cert_sync.rs:108`](../../crates/koi/src/surfaces/cli/cert_sync.rs#L108) uses a suggested renewal window and writes before reload. | Preserve distinct keeper, HTTPS and exported certificate lifecycles. A failed write must never trigger a consumer reload. Keep roster authority isolated. |
| Listener and shutdown | CLI creates scoped servers → bridge coordinator reconciles addresses → [`surfaces/http/mod.rs:179`](../../crates/koi/src/surfaces/http/mod.rs#L179) signals shutdown → owners drain → administration gets process exit | Preserve subscriber identity and socket generation checks. Give outer shutdown a deadline and report timeouts. |
| Distribution to consumer | CI builds a target → archive naming and digest → npm chooses a target → launcher or SDK consumed | Compare target sets and exercise delivered parsers. An independent checker remains useful as an oracle. |

**Historical evidence.** `071b7976` introduced scoped launchd ownership and `f75e364d` extended recorded installation to OpenRC. The reusable mechanism in [`platform/common.rs:764`](../../crates/koi/src/platform/common.rs#L764) works, yet adoption is optional. `9db428b2` added the packaged Linux behavior to one path. Conversely, `751b8c57` centralized service arguments in [`platform/common.rs:703`](../../crates/koi/src/platform/common.rs#L703), so the common user/machine flags reach several renderers without repeating policy. The SDK introduction in `483da3d5` and npm work in `186fbf36` show where separately distributed copies entered the tree. These are change points, not evidence of motivation.

## 6. Target architecture

**Generic invokers, specific implementors.** Keep Koi's existing crates. Introduce a boundary around a decision only where two implementations must obey the same rule. Retain `PlatformAdapter` as the host selection point during migration. Its current 15 methods cover unrelated responsibilities including posture, executable selection, trust, DNS, installation and bridge discovery. There is no need for 15 new traits.

```text
CLI parses InstallIntent                 composition selects host mechanisms
            │                                           │
            ▼                                           ▼
surfaces coordinates journal readiness        platform observes HostFacts
            └──────────────────┬────────────────────────┘
                               ▼
              platform resolves a typed installation
                 │               │               │
             manual only     executable       unsupported
             instructions       │                reason
                         ┌───────┴────────┐
                    render preview    recheck facts
                                          │
                                execute approved effects
                                native registration + checks
                                          │
                                per-resource outcomes
                                          │
                                  CLI presentation
```

### Service lifecycle

An installation request includes scope, source, desired onboarding, service account and protection. Derive the effective profile from persisted protection plus validated intent. Host evidence includes writable roots, exact source and destination identity, supervisor availability, supported options and existing registration. Represent unavailable evidence explicitly. A non-elevated preview that cannot inspect state must qualify its answer.

| Responsibility | Single proposed owner | Narrow implementation responsibility |
|---|---|---|
| Which resource may change? | Resource policy inside platform installation | Read verified metadata, native package facts and receipts from approved locations |
| What command should run? | Structured service specification derived once | Encode argv and paths for unit, script, task or plist with native quoting |
| Can this run automatically? | Planner combines requested scope with support and evidence | Report supported modes and prerequisites, including declarative-only |
| What must happen first? | Lifecycle coordinator orders preflight, preparation, registration and verification | Keep native stop/reload/rebuild constraints together in the appropriate implementation |
| Is this successful? | Typed outcome aggregates required and optional effects | Report active registration, expected executable, failures and unresolved work |
| How is it displayed? | CLI and diagnostics | Translate domain outcomes without parsing strings |

Illustrative Rust-style pseudocode, deliberately independent of new dependencies:

```rust
enum Placement {
    PackageInPlace(ApprovedPath),
    ManagedCopy { destination: ApprovedPath, receipt: ReceiptPath },
    External(Manager),
}
enum Resolution {
    Automatic(ResolvedInstall),
    Manual(Instructions),
    Unsupported(Reason),
}
enum EffectStatus { Applied, AlreadySatisfied, Retained(Reason), Failed(Cause), Pending(Reason) }

fn install(intent, mode, host, journal) -> Outcome {
    let facts = host.observe(&intent)?;
    let plan = match resolve(intent, facts)? {
        Automatic(plan) => plan,
        Manual(instructions) => return manual(instructions),
        Unsupported(reason) => return rejected(reason),
    };
    if mode == Preview { return describe(&plan); }
    require_authority(&plan)?;
    host.recheck(&plan.preconditions)?;
    prepare_protection(&plan, journal)?;
    execute_and_verify(&plan, host)
}
```

This is a use-case description. Keep the journal-aware call in surfaces, with a platform planner that has no Certmesh import. The host argument represents narrow existing operations or concrete functions. Introduce a trait only where a substitutable effect is needed. Avoid serializing a user-editable privileged instruction list. Across separate CLI invocations, resolve fresh facts using the same function. Within one invocation, execute the resolved plan and reject stale preconditions. Recheck identity at the actual effect boundary.

**Worked case.** An administrator asks to configure a package-supplied executable under runit. Today the runit installer selects its usual standalone destination. Under the proposal the package fact is resolved before dispatch. If the package/supervisor combination is supported, reference the approved executable in the run script, omit the copy and leave it on uninstall. If support is unknown, return a specific unsupported or manual disposition before any copy. Neither case requires altering runit's native enable link semantics. The same ownership function applies to systemd.

**Removal and recovery.** Build a separate removal plan from current evidence. Check everything possible before stopping services. Existing installs without receipts remain unproven. Prefer preserving and reporting them over inventing retroactive ownership. A receipt is metadata, not a backup copy. Record successful durable effects, retain protective state and allow safe retry of incomplete steps. Do not undo user changes, remove unrelated directory contents or silently downgrade security. Service removal, executable removal, trust removal and deletion of private data are separate decisions.

### Observations and integration

Use a source-specific result that can represent a complete snapshot (including zero rows), incomplete input with diagnostics, failure to observe, or explicit withdrawal. A caller should never infer all four from `Vec::new()`. Keep authority and revisions in the kernel. Keep the distinction between desired routes, readiness evidence, active listeners and observed reachability. Use existing coverage on the wire where adequate. A new public status requires a separate compatibility decision.

For DNS, an internal result can report method, verified hosts change and whether native revalidation is needed. Format the method name at the boundary. For trust, supply expected anchor identity to the platform and verify the postcondition. Keep independent trust sources visible. For bridges, reconcile confirmed addresses and uncertain reads under explicit listener policy. These use cases share a principle, not a universal state machine.

## 7. Decisions and change experiments

| Change | Today | Proposed edit sites | Cost or reason to decline |
|---|---|---|---|
| Add another Linux supervisor | Extend detection and selection, implement or delegate 15-method platform surface, handle plan/apply/remove, review CLI allowlists and options | Native renderer, registration lifecycle, capability registration and conformance fixtures. Reuse binary policy, profile, report and common Linux integration | Explicit capability maintenance. Keep native differences, including lack of user services |
| Change removal guarantee to preserve modified executables | Inspect at least systemd, OpenRC, runit, FreeBSD, launchd, NixOS and Windows lifecycle paths | One resource decision function plus evidence acquisition per storage mechanism and one shared test matrix | Needs a deliberate legacy-install policy. Defaulting to deletion would lose data |
| Correct false success on cleanup | Individual callers mix strings, exceptions and `Result` | Common step status and CLI summary, convert concrete effect boundaries | Exit status changes can affect automation. Document required vs optional cleanup |
| Remove runit support in a hypothetical future | Remove detection, class selection, lifecycle, tests, matrix and user guidance | Remove capability registration, native implementation and corresponding fixtures/docs. No ownership branch changes | Public support changes still require release communication |
| Change member grammar | Rust, three language clients, npm copy, standalone conformance parser and tests can evolve separately | One versioned grammar fixture, each supported parser and one Node packaging source. Run shared vectors against the outputs | Language parsers remain necessary. A Rust runtime dependency would defeat the lightweight clients |

**Alternatives evaluated.** Patching the individual runit deletion is a reasonable immediate containment step, but leaves FreeBSD and the next installer relying on independent decisions. Increasing the existing trait with more policy methods preserves this weakness. A pure placement/removal decision plus a small native registration boundary can be tested without a host. A global plugin registry would introduce dispatch and configuration complexity without solving ownership. Keep static host selection.

Similarly, reusing one transaction wrapper across views, routes, DNS and the membership journal would mix unrelated locking and authority rules. Share behavioral tests first. Revisit code sharing only if an identical local transition remains after comparing those obligations.

## 8. Enforcement

Each family needs a contract with a recording implementation and real fixture tests. The recorder tracks requested actions, resource identities and ordering. It must support failure injection before and after each effect. A passing renderer snapshot alone cannot establish service behavior.

| Contract | Fixture and expected result | Forbidden result or negative control |
|---|---|---|
| Placement | Package present alone → exact approved path. Standalone source → recorded approved destination. Both present → conflict. | No second copy or unapproved service path. No package deletion |
| Identity and scope | Unprivileged machine account requested on each adapter → supported exact identity, manual instructions or rejection. User install → no machine integration. | No root script presented as a user service, no copied generic apply advice for manual plans |
| Protection | Prior token and sealed state + reinstall → effective profile reflected in both preview and execution | No silent weakening, no provisioning after rejected preflight |
| Teardown | Edited file, unowned extra file, stale receipt and absent registration → explicit retained/conflict/already-satisfied outcomes | No recursive deletion of unverified content. No false success on unregister failure |
| Interrupted install | Fail after stopping, copying, registering and starting, then retry separately | No repeated destructive effect, private-state loss or claimed verified start before inspection |
| Providers | Complete empty, broken file, transient read error, successful recovery, rejected capacity update | No false healthy state. No reuse of stale readiness after generation changes |
| Native DNS and trust | Matching hosts with native repair pending, disappeared anchor, conflicting root, changed desired set while retrying | Changing display text cannot alter the schedule. Independent anchors remain untouched |
| Queries | Same caller and request via HTTP and first watch snapshot, then narrower MCP context | No extra rows from a reduced grant. Equal policy does not imply equal permissions |
| Durable mutation | Reject candidate write, inspect memory and revision, commit another update, restart | Previously rejected change absent from both memory and disk |
| Lifecycle | Fake clock, stalled listener, repeated shutdown, last UDP subscriber drops during rebinding | No release of a newer generation, no invisible timeout, bounded overall drain |
| Distribution | Published fixture through Rust, each public SDK and packed npm entry, then invalid cases. Check target-set mapping. | A parallel parser passing cannot substitute for the delivered client |
| UI stream | Frame split on UTF-8 boundary, missing terminating delimiter, close during retry | Bounded buffering, no callback or reconnect after cancellation |

Keep the dependency tests. After migration, add a narrow review check for semantic dispatch by adapter ID in CLI installation and by display strings in DNS scheduling. Allow formatting, selection and diagnostics. Prefer typed APIs that remove the opportunity for dispatch over a broad source-text ban. Exercise native quoting, permissions, restart, package upgrade and removal in disposable OS environments before expanding support.

## 9. Migration roadmap

The work below is proposed. The tested code still has the behaviors in section 3. Effort is relative to this repository. Stop after any completed slice if further abstraction has no demonstrated benefit.

| Order and findings | Change and affected code | Dependencies, size and compatibility | Acceptance and safe stopping point |
|---|---|---|---|
| 0 · Baseline | Add characterization tests around `platform/install`, CLI previews, observer results and public fixtures. Name intentional differences. | Small. No behavior change. | Existing outputs captured. Tests distinguish current failures from desired guarantees. No production dependency on a fake. |
| 1a · A06 | Correct member grammar in SDKs, expose only promised variants, derive or compare npm distribution. Exercise exported APIs in CI. | Independent, medium. Decide documented legacy syntax. | Canonical member vector accepted, invalid subset rejected in each delivered SDK. Revert clients together if needed, retain fixtures. |
| 1b · A01, A03, A05 | Contain path-only deletion, reject identity transformations on unsupported targets, report required removal failures accurately. | Small independent fixes after baseline. Document changed CLI outcome and retained legacy files. | Test changed files and unowned directory contents, invalid preview and failed task removal. Preserve safe refusal even if deeper work stops. |
| 2 · A01–A04 | Add pure placement, ownership and effective-profile decisions in `platform/install.rs`. Keep the existing trait facade. | Medium. Requires explicit ownership and protection rules. | Table cases for path conflicts, unsupported account, prior state and manual-only execution. Compare old and new previews as tests only. |
| 3 · A01–A05 | Convert systemd then runit to the resolved specification and typed outcomes. Keep native registration in each adapter. | Large. Depends on 2. Ship each adapter as a complete vertical change. | Common recorder passes. Test native start, restart, failed activation and removal. Delete redundant render/apply selection for each converted path. |
| 4 · A01–A05 | Move OpenRC, immutable Linux, FreeBSD, Windows and macOS through applicable shared decisions. Keep Guix and NixOS dispositions explicit. | Large in aggregate, separate adapter changes. Preserve native manager restrictions. | Each implementation passes applicable contracts. Remove superseded CLI allowlists and string rewrites. Revert a complete implementation slice if needed. |
| 5 · A07–A08 | Change drop-in scan result and publication handling, then OCI, then bridge observation. Reuse existing kernel intents and grants. | Medium, independent of service refactor. Confirm withdrawal semantics first. | Valid, partial, removed and denied/rejected sequences tested. Recovery has no false availability or stale exposure. Keep public wire stable. |
| 6 · A09–A10 | Return typed DNS audit obligation, move exact-anchor retirement behind the host boundary. Separately introduce a shared shutdown deadline. | Medium per change. Preserve native reload semantics and supervisor limits. | Drift and supersession tests pass. Deadline tested with multiple owners. Revert scheduling independently of trust changes. |
| 7 · A11–A13 | Extend failure-law tests, bound authenticated UI events using measured payloads and compare distribution targets. | Small independent work. Defer new storage abstractions and code generation. | No lost revision or swallowed write. UI abort and oversize cases pass. Intentional release exclusions are visible. |

Immediate correctness work can proceed independently of the deeper migration. Existing installation formats should be read conservatively. Avoid dual writers, permanent compatibility layers or automatic changes to operator-owned resources. Reverting a code change must not require deleting credentials, receipts or journals.

## 10. Preserve these boundaries

- Keep the standalone service and the external Kubernetes bridge. Neither needs another in-process extension framework.
- Keep typed grants, per-request validation and monotonic narrowing. Do not grant a generic invoker ambient operator rights.
- Keep fact snapshots and event streams distinct. Repeated observations can matter even when state is unchanged.
- Preserve observer and endpoint generation checks, scoped ownership and separate notions of evidence, readiness and network reachability.
- Keep ordered persistence and native lock discipline. Roster transition rules belong in the runtime-independent roster crate. Adapters must not decide membership.
- Preserve native startup, quoting, certificate store semantics, resolver reload, filesystem permissions and declarative activation. Share policy without approximating every host as systemd.
- Preserve bounded queues and explicit handle ownership, including [`network/udp.rs:360`](../../crates/koi/src/network/udp.rs#L360) and [`network/health.rs:148`](../../crates/koi/src/network/health.rs#L148). Consolidate completion reporting before reworking concurrency.

## 11. Evidence and limits

### Reproducibility

The checkout and remote `dev` both resolved to the baseline above at the start. The two existing untracked analyses at the older 2.3.0 revision were left untouched. Main evidence came from source, relevant Git history and focused local checks. The Rust and JavaScript tests ran on Windows in an isolated archive of the tracked revision using a dedicated Cargo target. Cargo ran offline with the lockfile frozen. No native service installation, live fleet changes or release operations were attempted.

| Executed checks | Passed | What they establish |
|---|---:|---|
| Architecture boundaries, persistence, grants, workload authentication and state machines | 38 | Structural boundaries, failed writes, restart and selected access/lifecycle contracts |
| Filtered daemon library tests for platform, profile, intent, drop-ins and DNS synchronization | 19 | Representative native rendering, drift recovery and behavioral checks selected by name |
| Library tests across koi-k8s, koi-wire and koi-roster | 46 | Selected dependency configuration and library behavior |
| Contract conformance and OCI integration | 4 | Published fixture replay, API coverage and mock inventory lifecycle |
| UDP, CLI validation and HTTPS filtered library tests | 18 | Socket lifetimes, input checks, routing and coordinator changes |
| npm launcher and UI tests | 23 | Package selection, client exports, UI behavior and authenticated stream handling |
| Additional isolated Rust characterization probes | 4 | Observed account rendering, loader ambiguity, warning shape and digest verification |

**148 existing tests passed** (125 Rust, 23 JavaScript). The four temporary Rust probes passed by asserting the observed behavior, including undesirable behavior. Direct cross-language fixture observations are separate. This is a focused run, not the complete workspace or OS matrix.

Commands from the archive root, with `CARGO_NET_OFFLINE=true`, `CARGO_PROFILE_TEST_DEBUG=0` and `CARGO_INCREMENTAL=0`:

```text
cargo test --frozen -p koi-daemon --test architecture_boundaries --test persistence --test verify_grants --test workload_auth --test state_machines -- --test-threads=1
cargo test --frozen -p koi-daemon --lib -- https::dns_sync::tests workloads::dropin::tests platform::profile::tests platform::tests kernel::intent::tests --test-threads=1
cargo test --frozen -p koi-k8s -p koi-wire -p koi-roster --lib -- --test-threads=2
cargo test --frozen -p koi-daemon --test contract_conformance --test workloads_oci -- --test-threads=1
cargo test --frozen -p koi-daemon --lib -- network::udp::tests surfaces::cli::validation_tests surfaces::https::tests --test-threads=1
node --test packaging/npm/test/launcher.test.js tests/ui/*.test.cjs
```

### Client reproducer for A06

Run from the repository root. These calls read local files only. Expected on this revision: Python prints `None True`, both JavaScript modules print `null member`, and the separate Python fixture check completes successfully. A corrected client should recognize the original valid line.

```powershell
python -B -c "import json,runpy; p=runpy.run_path('sdk/python/koi_client.py')['parse_koi2_preface']; s=json.load(open('docs/spec/conformance/member.json'))['valid'][0]['line']; print('Python',p(s),p(s.replace('member','MEMBER')) is not None); runpy.run_path('tests/conformance/polyglot_client.py')['verify_member_fixture']()"
node --input-type=module -e "import fs from 'node:fs'; const s=JSON.parse(fs.readFileSync('docs/spec/conformance/member.json')).valid[0].line; for (const path of ['./sdk/node/koi-client.mjs','./packaging/npm/lib/koi-client.mjs']){const {parseKoi2Preface:p}=await import(path); console.log(path,p(s),p(s.replace('member','MEMBER'))?.kind)}"
```

### Isolated characterization probes

For exact reproduction insert these four functions inside the existing `platform::tests` module in a disposable copy of [`platform/mod.rs:303`](../../crates/koi/src/platform/mod.rs#L303). Run `cargo test --frozen -p koi-daemon --lib platform::tests::review_ -- --nocapture --test-threads=1`. The fixture deliberately applies the same transformation as the CLI. The formatting probe uses the CLI template and does not invoke an actual uninstall.

<details>
<summary>Four Rust probes used for this review</summary>

```rust
#[test]
fn review_service_identity() {
    for init in [LinuxInitSystem::Systemd, LinuxInitSystem::OpenRc, LinuxInitSystem::Runit] {
        let mut host = linux_probe("fixture", "Fixture");
        host.init_system = init;
        let adapter = select_adapter(&host);
        let plan = adapter.plan_install(InstallScope::Machine, false);
        let text = linux::unprivileged_service_unit(&plan.unit_or_task_preview, "reviewuser").unwrap();
        assert_eq!(text.contains("User=reviewuser"), adapter.id() == "linux-default");
        assert!(text.contains("--no-auto-system-trust"));
        println!("{} account inserted = {}", adapter.id(), text.contains("reviewuser"));
    }
}

#[test]
fn review_dropin_observations() {
    use crate::workloads::dropin::load_dropin_offers;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let read = || load_dropin_offers(dir, "fixture").len();
    assert_eq!(read(), 0);
    let path = dir.join("app.json");
    fs::write(&path, r#"{"name":"app","port":8100}"#).unwrap();
    assert_eq!(read(), 1);
    fs::write(&path, "{").unwrap();
    assert_eq!(read(), 0);
    assert!(load_dropin_offers(&path, "fixture").is_empty());
    assert!(load_dropin_offers(&dir.join("missing"), "fixture").is_empty());
}

#[test]
fn review_warning_shape() {
    let mut steps = Vec::new();
    common::report_step(&mut steps, "Remove service".into(),
        Err(SystemTrustError::Unsupported("fixture".into())));
    assert!(steps[0].contains("Warning"));
    println!("CLI template -> [OK] {}", steps[0]);
}

#[test]
fn review_receipt() {
    let tmp = tempfile::tempdir().unwrap();
    let file = |name: &str| tmp.path().join(name);
    fs::write(file("source"), b"initial").unwrap();
    assert!(common::install_recorded_binary(&file("source"), &file("dest"),
        tmp.path(), &file("receipt")).unwrap());
    common::verify_binary(&file("dest"), &file("receipt")).unwrap();
    fs::write(file("dest"), b"replaced").unwrap();
    assert!(common::verify_binary(&file("dest"), &file("receipt")).is_err());
    assert_eq!(fs::read(file("dest")).unwrap(), b"replaced");
}
```

</details>

### Open decisions and limits

1. **Legacy ownership.** Should users be offered explicit adoption of an existing unrecorded copy? Preserve by default until that decision is made. Which new native package/supervisor combinations will actually be distributed is separate.
2. **Partial configuration.** Decide whether an invalid drop-in withdraws its prior route, temporarily quarantines it or retains bounded diagnostic evidence. Avoid serving stale intent merely to preserve availability.
3. **Compatibility.** Establish whether any consumer uses the uppercase SDK examples. Check old clients before changing parser behavior, CLI exit status or machine-readable output. Define frame budgets per UI stream.
4. **Native verification.** Synthetic Linux plans do not prove installed account, quoting, task permissions, daemon reload, service activation, DNS drift repair or upgrade behavior. Use disposable native environments for Windows, systemd, OpenRC, runit, FreeBSD, macOS, NixOS and Guix before advertising parity. Test externally managed cases by verifying refusal and instructions.
5. **Remaining evidence.** Go was unavailable on PATH, so Go behavior is source-confirmed only. No timing stress, full browser session, actual package upgrade, release build, fleet drill or exhaustive concurrency exploration was performed. The shutdown calculation is a budget comparison. The UI concern is a code-level bound, with no measured production incident. No claim is made about every dependency or protocol property.

The proposed stopping condition for this initiative is behavioral. A change to an ownership or publication rule should have one obvious implementation site and a shared test that fails for every nonconforming path. A new supervisor should contribute its native mechanics and supported modes without reproducing those decisions.

# Koi Operational Integrity Follow-Up · 21 December 2026

**Windows (`rustc 1.100.1`, Python `3.14.7`) · `dev` at `630e1a5a` (built on `00803838`) · `0.1.0-dev.0`**

This follow-up records the verification, root causes, fixes, regression tests, before-and-after measurements, remaining limitations, and owner-decision items for the **Operational Integrity** pass after the [initial 21 December 2026 assessment](../2026-12-21/README.md) and commit `00803838`.

The objective of this pass is a smaller gap between what Koi promises and what Koi can demonstrably guarantee — without expanding product scope, relaxing `#![forbid(unsafe_code)]`, or weakening bounded-context separation.

---

## 1. Findings Confirmed and Root Causes

Every finding raised in the follow-up review was **independently confirmed by code inspection and behavioral reproduction** prior to editing:

| Priority | Finding | Status | Confirmed Root Cause |
| :--- | :--- | :--- | :--- |
| **P0** | Non-transactional operator route persistence | **Confirmed** | `HttpsPondHandle::put_route` and `remove_route` (`crates/koi/src/surfaces/https.rs`) mutated `self.operator_routes` *before* calling `persist_operator_routes()`. A failed `StateDir::write_versioned` left the rejected mutation in memory so any later valid mutation persisted and published it. `http.rs` also mapped all route errors (`Result<_, String>`) to HTTP `400 Bad Request`, conflating validation errors with I/O failures. Separately, the Windows staged rename fallback in `kernel/persist.rs` checked `target.exists()` instead of `target.is_file()`. |
| **P0** | Endpoint-specific `explain` substituted healthy sibling verdicts | **Confirmed** | `QueryEngine::explain()` (`crates/koi/src/kernel/query.rs`) filtered `eps` to the requested `endpoint_id`, but still derived `verdict` from `svc.ready` / `svc.primary_url` and set `target` to `svc.name`. Offer lookup also matched `(owner, generation, port)` instead of exact `o.endpoint_id`, and the loopback locality check eagerly populated `next_action` before checking readiness failures — masking actual HTTP 503 failure actions. |
| **P0** | Display-name-based route attribution & silent name collision | **Confirmed** | `IngressRouteRow` (`crates/koi/src/surfaces/https.rs`) carried no `service_id` or `endpoint_id`. `assets/ui/shared.js` guessed route readiness by matching `s.name.toLowerCase() === r.prefix.toLowerCase()` and sent display names (`svc.name` / `mr.prefix`) to `/v1/explain`. Operator-route offer `generation` omitted `entry.path`, so changing a route's health path did not invalidate prior readiness evidence. `QueryEngine::explain()` silently picked `matching_services[0]` when multiple visible services shared a display name. |
| **P1** | Readiness batching incomplete end-to-end | **Confirmed** | `crates/koi-wire/src/client.rs` had no `report_readiness_batch` method; `K8sBridge::reconcile_once` (`crates/koi-k8s/src/lib.rs`) looped `client.report_readiness` individually per service; `POST /v1/evidence/readiness/batch` lacked an explicit batch-size bound; and `IntentLedger::report_readiness_batch` called `evict_expired_locked` (publishing an intermediate expired snapshot) before applying fresh incoming reports in the same call. |
| **P1** | Documentation / runtime drift | **Confirmed** | `docs/GUIDE.md` still stated per-user installations provided TLS on `:5644` even though all five platform adapters correctly pass `--no-certmesh` and bind only `127.0.0.1:5641`. Durable `routes.json` semantics, ephemeral mode without `--data-dir`, `POST /v1/evidence/readiness/batch`, rename endpoints, exact diagnostic targeting, and supported vs. experimental platform status were missing or outdated. |
| **P1** | Reproducible offline operational independence check | **Confirmed** | Existing tests covered pieces of the lifecycle (`two_daemon_mesh.rs`, `persistence.rs`), but there was no single end-to-end disconnected-LAN lifecycle test verifying dual-daemon restart, app replacement, failure/recovery diagnostics, explicit unmap persistence, and non-destructive hosts cleanup together, nor a companion physical-machine runbook. |

---

## 2. Changes Implemented and Guarantees Established

### P0 — Transactional Route Persistence (`507ebab7`)
- **Changes:**
  - Replaced separate `operator_routes` / `state_dir` locks in `crates/koi/src/surfaces/https.rs` with `OperatorRouteStore` using a strict two-level lock hierarchy (`mutation_lock` → `committed`): mutations serialize across validate → clone candidate → `StateDir::write_versioned` → swap `committed` → `routes_tx.send_modify`, while coordinator reads briefly clone `committed` without ever blocking on disk I/O.
  - Introduced typed `RouteError::{Invalid(String), Persist(PersistError)}` and mapped `Invalid` → HTTP `400 Bad Request` and `Persist` → HTTP `500 Internal Server Error` in `crates/koi/src/surfaces/http.rs`.
  - Wrapped route mutations in `tokio::task::spawn_blocking` inside the Axum handlers so filesystem `sync_all`/rename never blocks Tokio workers and client disconnects cannot cancel a mutation mid-commit.
  - Restricted the Windows staged rename fallback in `crates/koi/src/kernel/persist.rs` to `target.is_file()` so replacing a directory fails cleanly on all platforms.
- **Guarantees established:**
  - Rejected creates, replacements, and deletes never alter authoritative in-memory state, never bump `routes_tx` / trigger reconciliation, and never leak into subsequent valid saves or restarts.
  - Concurrent mutations have a strict total order; committed memory matches `routes.json`.
  - Intentional ephemeral operation (no `StateDir`) works identically in memory without touching disk.

### P0 — Truthful Endpoint-Specific Diagnostics (`507ebab7`)
- **Changes:**
  - Refactored `QueryEngine::explain()` (`crates/koi/src/kernel/query.rs`) into explicit resolution stages: exact `endpoint_id` → exact `service_id` → display name.
  - Added `explain_single_endpoint` deriving `verdict`, `target` (`ep.endpoint_id`), steps, and prioritized `next_action` strictly from that endpoint — never substituting a healthy sibling's `svc.ready` or `svc.primary_url`.
  - Matched offers by exact `o.endpoint_id == ep.endpoint_id && o.generation == ep.generation`.
  - Ordered `next_action` priority strictly: unavailable provider (`stale`) → failing readiness evidence → waiting/unprobed readiness → advisory loopback warning.
  - Added explicit `coverage` steps whenever provider coverage is unavailable or table coverage is degraded, and explicitly noted in `endpoint` steps that local advertisement does not independently verify remote client reachability.
- **Guarantees established:**
  - Explaining a failing sibling endpoint (`:8081` HTTP 503) reports `Not ready at http://127.0.0.1:8081` and points `next_action` to the 503 failure even when `:8080` returns HTTP 200.
  - Explaining a service ID or unambiguous display name legitimately aggregates sibling endpoints (e.g., `Ready at http://127.0.0.1:8080 (1/2 endpoints ready)`).
  - Caller `network_scope` and `Role::PondReadOnly` restrictions are enforced before matching any ID or name.

### P0 — Authoritative Route Attribution & Explicit Ambiguity (`507ebab7`)
- **Changes:**
  - Exported canonical `service_id_for` and `endpoint_id_for` helpers in `crates/koi/src/kernel/intent.rs` and used them in both `IntentLedger` and `crates/koi/src/surfaces/https.rs`.
  - Added `service_id: Option<String>` and `endpoint_id: Option<String>` to `IngressRouteRow` and `MeshRouteRow`, populated authoritatively for `"operator"`, `"offer:<owner>"`, and verified `_koi-route._tcp` mesh routes (`None` for `"builtin"`).
  - Encoded `probe_path` inside operator-route `OfferSpec.generation` (`{upstream}:{probe_path}:{loopback_only}`) so changing a mapped route's `--path` or upstream immediately invalidates prior readiness evidence.
  - Updated `QueryEngine::explain()` so multi-match display-name lookups return an explicitly ambiguous explanation (`Ambiguous target \`<name>\`: N visible services share this name...`) listing every candidate with its exact `service_id` and noting `operator-route` HTTPS routing precedence when present — never presenting an arbitrary candidate as the sole authoritative answer.
  - Removed all display-name guessing from `assets/ui/shared.js`: local routes correlate strictly by `r.endpoint_id` / `r.service_id`, `explainTarget` uses exact `endpoint_id` / `service_id`, `operator-route` mirror rows are no longer misclassified under `Discovered on LAN (mDNS)`, and route details separate `Route`, `DNS`, `TLS`, `Upstream`, `UpstreamHealth`, and `ClientReachability` (`Not independently verified from another device`).
- **Guarantees established:**
  - A healthy operator-mapped `grafana` route retains routing precedence and truthful green upstream status even when an unhealthy Docker container named `grafana` exists on the same host.
  - Changing a mapped route's health path invalidates old readiness until the new path is probed.
  - Neither the backend nor the browser JS reconstructs identity from display-name conventions.

### P1 — End-to-End Readiness Batching (`8b96c42e`)
- **Changes:**
  - Defined `pub const MAX_READINESS_BATCH_SIZE: usize = 512` in `crates/koi-wire/src/lib.rs`, enforced on `POST /v1/evidence/readiness/batch` (`400 Bad Request` above 512) and automatically chunked by the new `KoiClient::report_readiness_batch(&[ReadinessReport])` in `crates/koi-wire/src/client.rs`.
  - Switched `K8sBridge::reconcile_once` (`crates/koi-k8s/src/lib.rs`) to submit readiness observations via `client.report_readiness_batch(&reports)` while keeping all Kubernetes dependencies outside `crates/koi`.
  - Updated `IntentLedger::report_readiness_batch` (`crates/koi/src/kernel/intent.rs`) to evict expired evidence in memory *before* applying incoming batch reports in the same lock acquisition, publishing once at the end with zero transient contradictory `ready = false` snapshot.
- **Guarantees established:**
  - Individual and batched submissions produce identical final `services`, `endpoints`, `evidence`, and `offers` snapshots under identical clocks and ordering, while preserving stale-generation rejection, expiry, observer attribution, and unavailable coverage.
  - 64 Kubernetes services now commit in 1 batched HTTP call and ≤ 7 total table revisions instead of 64 HTTP calls and ~195 table revisions.

### P1 — Documentation & Runtime Consistency (`ae0435df`)
- **Changes:**
  - Fixed `docs/GUIDE.md` per-user install table (now accurately states `--no-certmesh` and loopback `127.0.0.1:5641` only — no `:5644` TLS), added an explicit **Platform Support & Maturity Matrix** distinguishing supported vs. experimental adapters, and documented durable vs. ephemeral `--data-dir` modes, transactional `routes.json`, route generation invalidation, readiness batching (`512` max), rename endpoints, exact diagnostic targeting, and `koi mcp-serve` proxy behavior.
  - Updated `docs/ARCHITECTURE.md`, `README.md` (preserving the existing link to the 21 December assessment), and `crates/koi/src/surfaces/cli.rs` help text to match actual runtime behavior.
  - Verified live `koi install`, `koi install --machine`, `koi --help`, and `koi serve --help` output against documentation.

### P1 — Operational Independence (`630e1a5a`)
- **Changes:**
  - Added [`crates/koi/tests/operational_independence.rs`](../../../crates/koi/tests/operational_independence.rs) exercising the automatable lifecycle completely offline on loopback with isolated temporary `StateDir`s (zero cloud, internet, public DNS, public CA, Docker, Kubernetes, or host OS changes).

---

## 3. Regression Tests Added

Workspace test count increased from **94 passed, 1 ignored** to **104 passed, 0 failed, 1 ignored** (10 new behavioral tests):

| Test | File | Coverage |
| :--- | :--- | :--- |
| `failed_route_create_replace_and_delete_leave_authoritative_state_unchanged` | `crates/koi/tests/persistence.rs` | Cross-platform directory-obstruction failure injection across create, replace, delete, revision stability, subsequent valid save, and restart |
| `ephemeral_routes_without_state_dir_and_concurrent_durable_mutations` | `crates/koi/tests/persistence.rs` | Intentional ephemeral mode without `StateDir` + 8-thread concurrent durable mutation serialization (`memory == disk`) |
| `http_routes_api_distinguishes_invalid_400_from_persist_failure_500` | `crates/koi/tests/persistence.rs` | Live HTTP API returns `400` for invalid prefix (`koi`) and `500` for persistence I/O failure with zero state leakage after recovery |
| `windows_locked_routes_file_fails_atomically_without_leaking_rejected_route` | `crates/koi/tests/persistence.rs` | Exact Windows `share_mode(0)` file-lock reproduction verifying atomic rollback and restart durability |
| `endpoint_specific_explain_never_substitutes_healthy_sibling_and_handles_all_states` | `crates/koi/tests/kernel_linqr.rs` | Mixed-health sibling endpoints (`:8080` 200 vs `:8081` 503), unknown readiness, multiple observers, unavailable provider (`stale`), generation replacement, and scope/Pond isolation |
| `ambiguous_display_name_explain_is_explicit_while_exact_ids_remain_authoritative` | `crates/koi/tests/kernel_linqr.rs` | Duplicate `grafana` (`operator-route` healthy vs `docker` unhealthy): explicit ambiguity on name lookup + authoritative exact IDs |
| `batched_and_individual_readiness_submissions_have_equivalent_semantics_and_no_transient_flip` | `crates/koi/tests/kernel_linqr.rs` | Exact table equivalence between individual and batched reports (stale gen, unknown endpoint, multi-observer) + single-pass expiry refresh |
| `http_api_endpoint_explain_and_operator_route_attribution_end_to_end` | `crates/koi/tests/http_sse_e2e.rs` | Live `HttpsPondHandle` + HTTP API: `IngressRouteRow` exact `service_id`/`endpoint_id`, operator precedence over Docker `grafana`, and health-path change invalidating readiness |
| `k8s_bridge_batches_readiness_reports_and_enforces_batch_limits` | `crates/koi-k8s/tests/k8s_bridge_e2e.rs` | 64-service K8s bridge reconciliation in one readiness batch (≤ 7 total revisions), client chunking above `512`, and HTTP `400` rejection of unchunked oversize batches |
| `disconnected_local_network_full_lifecycle_loopback` | `crates/koi/tests/operational_independence.rs` | 2-daemon offline loopback lifecycle: found → join → map → DNS/TLS 1.3 verify via local Web Root CA → dual restart → app replacement → disconnect/failure explain/recovery → unmap persistence → fenced hosts cleanup |

---

## 4. Before-and-After Measurements

### A. In-Process Kernel Readiness Refresh (`readiness_bench.py`, release build)

Preserved the exact benchmark methodology in `docs/analysis/2026-12-21/readiness_bench.py`:

| Endpoints | Pre-`00803838` (`9060f494`) | Reference (`00803838`) | Post-Mission Run 1 (`630e1a5a`) | Post-Mission Run 2 (`630e1a5a`) | Idle Rev Delta |
|---:|---:|---:|---:|---:|---:|
| 10 | 0.27 ms | ~0.09 ms | 0.085 ms (0.0081 ms/report) | 0.141 ms (0.0141 ms/report) | 0 |
| 100 | 40.8 ms | ~6.3 ms | 6.213 ms (0.0592 ms/report) | 10.113 ms (0.1008 ms/report) | 0 |
| 250 | 287 ms | ~37 ms | 46.972 ms (0.1516 ms/report) | 56.473 ms (0.1933 ms/report) | 0 |
| 500 | 1,250 ms | ~153 ms | 174.095 ms (0.2993 ms/report) | 194.137 ms (0.3215 ms/report) | 0 |
| 1,000 | 8,450 ms | ~626 ms | 786.393 ms (0.6396 ms/report) | 686.552 ms (0.6055 ms/report) | 0 |

### B. HTTP Readiness Submission: Individual vs. Batched (`target/debug/koi.exe`, loopback)

Measured against an isolated ephemeral `koi serve --no-mdns --no-oci --no-certmesh` submitting identical Kubernetes `ReadinessReport` payloads sequentially (`POST /v1/evidence/readiness`) versus as a single batch (`POST /v1/evidence/readiness/batch`):

| Endpoints | Before (Individual HTTP POSTs) | After (Single Batched HTTP POST) | Speedup | Revision Reduction |
|---:|---:|---:|---:|---:|
| 10 | 10 calls · 92.63 ms · +30 revs | 1 call · 1.27 ms · +2 revs | **73.2×** | 15× fewer revisions |
| 64 | 64 calls · 510.91 ms · +182 revs | 1 call · 1.28 ms · +2 revs | **400.7×** | 91× fewer revisions |
| 256 | 256 calls · 1,912.78 ms · +704 revs | 1 call · 3.48 ms · +2 revs | **549.4×** | 352× fewer revisions |

### C. Independent Workflow Probe (`assessment_probe.py target/debug/koi.exe`)

All assertions passed verbatim:
- Generation replacement invalidated `g1` readiness (`After replacement Not ready (condition: found)`).
- Late `g1` report after `g2` pass left `g2` ready (`After report g1 Ready at http://127.0.0.1:...`).
- Exact endpoint-ID explanation returned `True`.
- HTTP MCP and stdio `koi mcp-serve` both reported `1` service.
- TLS 1.3 over `grafana.lab.internal` verified against the local Web Root CA returned HTTP `200`, `explain/grafana` reported `Ready`, and `['koi', 'grafana']` survived process restart.

---

## 5. Verification Performed and Environments Covered

Clearly distinguishing verification classes:

1. **Automated Unit, Simulation & Loopback Integration (Windows 11, `x86_64`, `rustc 1.100.1`) — Executed on `630e1a5a`:**
   - `node --check assets/ui/shared.js && node --check assets/ui/operator.js`: passed.
   - `cargo fmt --all -- --check`: passed (0 diffs).
   - `cargo test --workspace --locked`: **104 passed, 0 failed, 1 ignored** (`live_docker_container_sees_host_koi_streams_udp_and_routes_both_modes` requires a live Docker daemon + host Koi).
   - `cargo clippy --workspace --all-targets -- -D warnings`: passed (0 warnings).
   - `python docs/analysis/2026-12-21/assessment_probe.py target/debug/koi.exe`: passed.
   - `python docs/analysis/2026-12-21/readiness_bench.py .` (2 runs): passed.
   - `koi install`, `koi install --machine`, `koi --help`, `koi serve --help`: dry-run previews and CLI help verified against documentation.
   - Zero modifications made to the development host's active Koi service, `C:\ProgramData\Koi`, Windows Firewall, certificate stores, or DNS settings.
2. **Physical-Machine Verification — NOT Executed in This Pass:**
   - No physical multi-machine install, OS trust-store mutation, firewall puncture, network unplug/replug, or whole-machine uninstall was executed during this pass (per mission constraints). Use the runbook in Section 6 below to complete physical-machine verification on two test hosts.

---

## 6. Physical-Machine Disconnected-LAN Verification Procedure

Use two test machines (`host-a` and `host-b`) on an isolated LAN segment with **no internet gateway / upstream DNS**, starting only from the locally built `koi` binary (no Docker, Kubernetes, cloud accounts, or external CAs):

1. **Install whole-machine on both hosts** (elevated / `sudo`):
   ```bash
   koi install --machine --apply --relaxed
   ```
   Confirm `koi status` responds on `127.0.0.1:5641` on both hosts and verify `C:\ProgramData\Koi` (Windows) or `/var/lib/koi` (Linux) is created.
2. **Found a private space on `host-a`:** Open `koi launch` → **Certmesh** → **Create space** (e.g., name `offline`, suffix `internal`), record the 24 recovery words, and verify `https://koi.host-a.internal` loads cleanly in a browser with no certificate warning.
3. **Join `host-b`:** From `host-a`'s Certmesh view, admit `host-b` via **Add all** (or manual `koi-join:v1:...` string). Verify both hosts show `Joined`, `host-b` installs the Web Root CA automatically, and `https://koi.host-b.internal` loads from `host-a`.
4. **Publish a local app on `host-b`:** Start any local HTTP server on `127.0.0.1:8080` (e.g., `python3 -m http.server 8080 --bind 127.0.0.1`) and run:
   ```bash
   koi map demo 8080
   ```
5. **Resolve and access from `host-a`:** Verify `demo.host-b.internal` resolves locally (no external DNS) and `curl https://demo.host-b.internal/` (or a browser on `host-a`) returns HTTP `200` using the machine trust store.
6. **Restart both hosts** (full OS reboot or service restart). Verify both services auto-start, reconnect over ML-DSA-65, retain `demo.host-b.internal`, and serve HTTP `200` again.
7. **Replace the application on `host-b`:** Stop the `:8080` app, start a new version on `:8081`, run `koi map demo 8081`, verify `koi explain ep:operator-route:route:demo:127.0.0.1:8081` transitions to `Ready`, and confirm `https://demo.host-b.internal/` serves the new response.
8. **Interrupt and restore connectivity:** Unplug `host-b`'s LAN cable (or disable its NIC) and stop the `:8081` app briefly; observe failure diagnostics in `koi explain` and link state in `koi ask links`. Restore network and app; verify automatic recovery and `Ready` status.
9. **Remove mapping and verify restart persistence:** Run `koi unmap demo` on `host-b`, reboot/restart `host-b`'s Koi service, and confirm `demo` does not reappear in `koi routes` or DNS.
10. **Clean uninstall on both hosts:** Record pre-existing `/etc/hosts` (or Windows `hosts`), firewall rules, and non-Koi trust anchors, then run:
    ```bash
    koi uninstall --machine --apply --suffix internal
    ```
    Confirm Koi's service, firewall rules, `koi-internal` Web Root CA, and `# BEGIN KOI-MANAGED (internal)` block are removed while all unrelated system entries remain intact.

---

## 7. Remaining Known Limitations

1. **`DnsZone::put_operator_record` / `remove_operator_record` pre-persist mutation (`crates/koi/src/network/dns.rs`):** While operator HTTPS routes (`routes.json`) are now strictly transactional, `DnsZone::put_operator_record` still mutates `guard.operator` in memory before calling `persist_operator_locked(&guard)?`. Applying the same stage-then-persist-then-commit pattern to `DnsZone` (and `Kernel::put_saved_view`) is a straightforward follow-up.
2. **Physical hardware & browser verification not re-run in this pass:** macOS remains unit-tested only (no physical macOS hardware verification yet); live browser rendering of the updated `shared.js` route cards was validated by `node --check` and HTTP/API integration tests, not a live browser session in this pass.
3. **Second-device client reachability check:** Koi now explicitly states `ClientReachability: Not independently verified from another device` rather than overclaiming, because local health probes only prove host-to-upstream reachability. Active cross-device reachability verification remains unimplemented.
4. **OpenAPI / machine-readable HTTP contract:** Still absent from the repository (noted in the original assessment; outside the scope of this operational-integrity pass).

---

## 8. Decisions Requiring Owner Input

1. **ADR-049 vs. manual foreground `koi serve` Certmesh policy:**
   - [ADR-049](../../adr/049-koi-runs-only-as-a-service.md) states: *"Whether Certmesh starts is decided by the account the process runs as ... No option lets a user's Koi run Certmesh."*
   - Today, `koi install` (per-user) strictly enforces `--no-certmesh` across all platform adapters, matching ADR-049. However, manual foreground `koi serve` still starts Certmesh by default unless `--no-certmesh` is passed (which `assessment_probe.py` and developer workflows rely on).
   - **Decision needed:** Should `koi serve` enforce ADR-049 literally (forbidding Certmesh whenever the process runs as a regular user, requiring container/service execution for Certmesh probes), or should ADR-049 be amended to distinguish interactive developer `koi serve` from installed per-user services?
2. **ADR-049 duplicate-start behavior:**
   - ADR-049 states: *"A start that finds Koi already running, for the whole machine or for the same account, opens that Koi instead of starting another."*
   - Today, `koi launch` opens the running daemon's UI, whereas running `koi serve` when another Koi already owns `127.0.0.1:5641` fails with an address-in-use bind error.
   - **Decision needed:** Keep `koi serve` fail-fast (clearer for service supervisors and scripts) and reserve "open existing" for `koi launch` (amending ADR-049), or add single-instance handoff to bare `koi` / `koi serve`?

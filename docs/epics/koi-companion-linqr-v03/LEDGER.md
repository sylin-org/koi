# Koi `2.1` — `LinqR v0.3` Modernization, Hardening & Universal App Companion — Live Execution Ledger

> **Single Source of Truth** for `E:\repo\github\sylin-org\koi` (`dev` @ `186fbf36`, targeting `LinqR @ 63866c2`).
> Read `README.md` for invariants, `WORK_PACKAGES.md` for specs, and `WORKER_PROMPT.md` for dispatch prompts.

---

## Current Frontier (Quick Start for Incoming Agents)

- **Epic COMPLETE:** All 4 waves (`WP-K1.1`..`WP-K4.1`, **11/11 WPs**) and all 4 Coordinator gates (`Gate-K1`..`Gate-K4`, **4/4 Gates**) have **PASSED**.
- **Release Readiness:** Koi `2.1` on branch `dev` (pinned to `LinqR @ 63866c2`, zero sibling overrides) is verified with `cargo fmt --all -- --check`, `koi-wire --no-default-features --locked` (3/3), `koi-wire --all-features --locked` (13/13), `cargo test --workspace --locked` (388 passed, 0 failed, 2 ignored), strict Clippy (`-D warnings`, 0 warnings), and locked release binaries (`koi.exe`, `koi-k8s.exe`). Ready for user sign-off to commit/push.

---

## Status State Machine

`BLOCKED` → `READY` → `IN_PROGRESS` → `NEEDS_REVIEW` → `DONE` (or `CHANGES_REQUESTED`)

---

## Master Work Package & Gate Ledger

| ID | Wave | Lane | Tier | Status | Depends On | Owner / Model | Summary / Verification |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- | :--- |
| `WP-K1.1` | W1 | A | Mid | `DONE` | — | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K1: `LinqR @ 63866c2`, `#[linqr(key)]` x12, `Fact` + sealed `Permit`/`Guard`/`Veil`, analytics/pages, zero-leak `TracingMonitor`. |
| `WP-K1.2` | W1 | B | Small | `DONE` | `WP-K1.1` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K1: 5/5 `verify_grants` formal proofs (`Proof::Proven`, `is_disjoint`, `materialize`) + caller-scoped MCP `_meta.koi/schemas`. |
| `WP-K1.3` | W1 | C | Mid | `DONE` | `WP-K1.1` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K1: `SelectAll` single-stream `watch_ui` (0 spawned tasks/tab, 1024 cap + `truncated`), `?delta=true` keyed CDC, shared `Router<OfferRow>`. |
| `WP-K1.4` | W1 | D | Mid | `DONE` | `WP-K1.1` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K1: 12 tables + aliases in `kernel/codec.rs`, role-partitioned `HotCodecCache::scoped`, shell clauses & `--format` on `koi ask`/`watch`. |
| `Gate-K1` | W1 | — | High | `DONE` | `WP-K1.1`..`K1.4` | Antigravity 2026-12-26 | Independent audit PASSED: `fmt` clean, `koi-wire --no-default-features` 3/3, `architecture_boundaries` 5/5, `verify_grants` 5/5, `cli_codec` 6/6, `kernel_linqr` 16/16, `http_sse_e2e` 18/18, `dst_simulation` 4/4, strict Clippy 0 warnings, 0 `Permit::unrestricted()`/`unwrap_used`. Wave 2 unlocked. |
| `WP-K2.1` | W2 | A | Mid | `DONE` | `Gate-K1` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K2: `identity`/`acme`/`ssh_ca` moved to `certmesh/`; durable ES256 JWT-SVID & ACME/ARI state; scoped workload tokens (`workload_auth` 4/4, `persistence` 16/16). |
| `WP-K2.2` | W2 | B | Mid | `DONE` | `Gate-K1` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K2: `dropin` `linqr-fs` signals, deadline-driven `serve`/`mdns` `sleep_until`, adaptive LAN backoff, `--no-oci` bridge guard, `SustainedTracker` probe hysteresis (`dst_simulation` 6/6). |
| `WP-K2.3` | W2 | C | Small | `DONE` | `Gate-K1` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K2: single-lookup zero-alloc `[u8; 253]` SNI hot path (`tls_front_hotpath` 0 allocs / 24,576 lookups), private rotating redacted NDJSON logs & signal-driven `koi logs`. |
| `Gate-K2` | W2 | — | High | `DONE` | `WP-K2.1`..`K2.3` | Antigravity 2026-12-26 | Independent audit PASSED: `fmt` clean, `koi-wire --no-default-features` 3/3, `architecture_boundaries` 5/5, `verify_grants` 5/5, `workload_auth` 4/4, `persistence` 16/16, `dst_simulation` 6/6, `tls_front_hotpath` 1/1, strict Clippy 0 warnings, 0 protected edits. Wave 3 unlocked. |
| `WP-K3.1` | W3 | A | Mid | `DONE` | `Gate-K2` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K3 (+ Coordinator stack-size & typed-filter fix in `main.rs`/`env.rs`): combined CA bundle, shell-escaped `koi env` x4, `token`/`cert`/`ssh` CLI (`companion_cli` 3/3). |
| `WP-K3.2` | W3 | B | Mid | `DONE` | `WP-K3.1` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K3: `koi run` auto-port/env/lifecycle replay/D3 fallback/scoped grant cleanup + `koi call`/`tunnel` over `KOI/2` (`companion_run` 4/4). |
| `WP-K3.3` | W3 | C | Mid | `DONE` | `Gate-K2` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K3: `GET /v1/peers/{prefix}` (TOCTOU-checked, Pond-redacted), federated `koi ask --mesh` (`linqr_wire::federated`), `koi-wire` `OfferSession`/`member`/`jwt` (`koi-wire --no-default-features` 3/3, `--all-features` 13/13, `peers_and_federated` 3/3). |
| `Gate-K3` | W3 | — | High | `DONE` | `WP-K3.1`..`K3.3` | Antigravity 2026-12-26 | Independent audit PASSED after fixing a reproducible Windows 1 MiB debug stack overflow in `koi env --resolve` (`main.rs` 8 MiB stack thread + direct `WireFilter::Predicate` in `env.rs`): `fmt`, `koi-wire --no-default-features` 3/3, `--all-features` 13/13, `architecture_boundaries` 5/5, `verify_grants` 5/5, `companion_cli` 3/3, `companion_run` 4/4, `peers_and_federated` 3/3, strict Clippy 0 warnings. Wave 4 unlocked. |
| `WP-K4.1` | W4 | A | Small | `DONE` | `Gate-K3` | OpenAI/GPT-6 2026-12-26 | Audited at Gate-K4: `docs/spec/app-env-contract.md`, refreshed guides & `koi-wire/README.md`, synced `openapi-v1.yaml` + `conformance/companion.json` (6 steps, `contract_conformance` 2/2, 146/146 links, 0 `.rs` edits). |
| `Gate-K4` | W4 | — | High | `DONE` | `WP-K4.1` | Antigravity 2026-12-26 | Final release audit PASSED: `fmt`, `koi-wire --no-default-features --locked` (3/3), `koi-wire --all-features --locked` (13/13), `cargo test --workspace --locked` (388 passed, 0 failed, 2 ignored), strict Clippy 0 warnings, `cargo build --release -p koi-daemon -p koi-k8s --locked` (`koi.exe` 24.89 MB, `koi-k8s.exe` 5.37 MB), 0 protected edits. Epic complete. |

---

## Epic Friction Notes (Scope / Upstream `LinqR` Dogfooding Log)

Workers: if you hit a genuine `LinqR` limitation or need authorization to touch a file outside your WP allowlist, append a row here and pause for Coordinator triage.

| ID | Found In | Target | Summary | Disposition |
| :--- | :--- | :--- | :--- | :--- |
| K-01 | WP-K1.1 | `.gitignore` | WORK_PACKAGES.md line 38 requires adding `/.cargo/config.toml` if absent. Git confirms it is absent (`git check-ignore -v --no-index -- .cargo/config.toml` exited 1). Lines 20–24 exclude `.gitignore` from the allowlist. | **Authorized (Coordinator 2026-12-26):** Approved adding `/.cargo/config.toml` to `.gitignore` in `WP-K1.1`. Also pre-authorized `crates/koi-wire/src/schema.rs` in `WP-K1.3` if opt-in `QueryOutput::Deltas` is added there. |

---

## Coordinator Evaluation Log

| Date | Gate / WP | Reviewer / Model | Verdict | Findings / Action Items |
| :--- | :--- | :--- | :--- | :--- |
| 2026-12-26 | Epic Setup | Antigravity (Coordinator) | `INITIALIZED` | Bootstrapped Koi `2.1` (`LinqR v0.3` Modernization, Security Hardening & Universal App Companion) epic kit from baseline `186fbf36` (`LinqR @ 63866c2`). Unlocked Wave 1 (`WP-K1.1` → `READY`; `WP-K1.2`..`K1.4` queued immediately after `WP-K1.1`). |
| 2026-12-26 | `WP-K1.1` / `K-01` | Antigravity (Coordinator) | `AUTHORIZED` | Approved adding `/.cargo/config.toml` to `.gitignore` in `WP-K1.1`, and pre-authorized `crates/koi-wire/src/schema.rs` in `WP-K1.3` if opt-in delta watch output is added there. Resume Wave 1 through `WP-K1.4` and stop at `Gate-K1`. |
| 2026-12-26 | `Gate-K1` (`WP-K1.1`..`K1.4`) | Antigravity (Coordinator) | `PASSED` | Audited `grant.rs`, `codec.rs`, `sse.rs`, `verify_grants.rs`, and full Wave 1 diff. Verified 0 edits to `koi-roster/`, `architecture_boundaries.rs`, or `../LinqR`; 0 `Permit::unrestricted()` / `unwrap_used`. Independently passed `cargo fmt --check`, `koi-wire --no-default-features` (3/3), `architecture_boundaries` (5/5), `verify_grants` (5/5), `cli_codec` (6/6), `kernel_linqr` (16/16), `http_sse_e2e` (18/18), `dst_simulation` (4/4), and workspace strict Clippy (`-D warnings`, 0 warnings). Marked `WP-K1.1`..`K1.4` and `Gate-K1` `DONE`; unlocked Wave 2 (`WP-K2.1`..`K2.3` → `READY`). |
| 2026-12-26 | `Gate-K2` (`WP-K2.1`..`K2.3`) | Antigravity (Coordinator) | `PASSED` | Audited `certmesh/{identity,acme,ssh_ca}.rs`, `kernel/workload_tokens.rs`, `workloads/dropin.rs`, `serve.rs`/`mdns.rs`/`lan.rs`/`health.rs`, `network/tls_front.rs`, and `surfaces/logging.rs`. Verified 0 edits to `koi-roster/`, `architecture_boundaries.rs`, or `../LinqR`; zero polling intervals left in `dropin.rs`, `serve.rs` expiry tick, or `mdns.rs` expiry loop; 0 allocations across 24,576 SNI lookups in `tls_front_hotpath`. Independently passed `cargo fmt --all -- --check`, `koi-wire --no-default-features` (3/3), `architecture_boundaries` (5/5), `verify_grants` (5/5), `workload_auth` (4/4), `persistence` (16/16), `dst_simulation` (6/6), `tls_front_hotpath` (1/1), and workspace strict Clippy (`-D warnings`, 0 warnings). Marked `WP-K2.1`..`K2.3` and `Gate-K2` `DONE`; unlocked Wave 3 (`WP-K3.1`..`K3.3` → `READY`). |
| 2026-12-26 | `Gate-K3` (`WP-K3.1`..`K3.3`) | Antigravity (Coordinator) | `PASSED` | Audited `ca_bundle.rs`, `cli/{env,companion,run,tunnel,federated}.rs`, `http/peers.rs`, `koi-wire/{Cargo.toml,src/{session,jwt,member.rs,member/ipc.rs}}`, and all Wave 3 integration suites. Caught & fixed a reproducible Windows debug-build 1 MiB main-thread stack overflow in `koi env --resolve`: moved `main.rs` CLI execution onto an 8 MiB stack thread + Tokio worker stack, and replaced `env::resolve`'s 12-table codec build with a direct `WireFilter::Predicate` query. Verified 0 edits to `koi-roster/`, `architecture_boundaries.rs`, or `../LinqR`. Independently passed `cargo fmt --all -- --check`, `koi-wire --no-default-features` (3/3), `koi-wire --all-features` (13/13), `architecture_boundaries` (5/5), `verify_grants` (5/5), `companion_cli` (3/3), `companion_run` (4/4), `peers_and_federated` (3/3), and strict Clippy (`-D warnings`, 0 warnings). Marked `WP-K3.1`..`K3.3` and `Gate-K3` `DONE`; unlocked Wave 4 (`WP-K4.1` → `READY`). |
| 2026-12-26 | `Gate-K4` (`WP-K4.1` / Final) | Antigravity (Coordinator) | `PASSED` | Audited `docs/spec/app-env-contract.md`, `docs/spec/conformance/companion.json`, `crates/koi-wire/README.md`, `docs/{LOCAL-DEV,ARCHITECTURE,MCP,SECURITY-FEATURES}.md`, and confirmed `.cargo/` has no local override (resolves `LinqR @ 63866c2` from Git), zero edits to `koi-roster/`, `architecture_boundaries.rs`, or `../LinqR`. Reclaimed 296 GB stale `koi/target/debug` cache, then independently passed `cargo fmt --all -- --check`, `koi-wire --no-default-features --locked` (3/3), `koi-wire --all-features --locked` (13/13), `cargo test --workspace --locked` (388 passed, 0 failed, 2 ignored), strict workspace Clippy (`-D warnings`, 0 warnings), and `cargo build --release -p koi-daemon -p koi-k8s --locked` (`koi.exe` 24.89 MB, `koi-k8s.exe` 5.37 MB). Marked `WP-K4.1` and `Gate-K4` `DONE` — Koi `2.1` epic complete and ready for user commit/push sign-off. |

---

## Session Handoff Log (Append-Only)

Workers: append one compact block before ending your session.

```markdown
### YYYY-MM-DD — <WP-ID> — <Provider / Model>
- **Status transition:** `IN_PROGRESS` -> `NEEDS_REVIEW` (or `IN_PROGRESS` if paused)
- **Files touched:** `...`
- **Tests & Checks:** `<commands and exact pass/fail counts>`
- **Friction / Notes:** `None` (or `Logged K-01`)
- **Suggested next WP:** `<WP-ID>`
```

### 2026-12-26 — Epic Bootstrap — Antigravity (Coordinator)
- **Status transition:** Initialized (`WP-K1.1` set to `READY`; `WP-K1.2`..`K1.4` unlock sequentially after `WP-K1.1`; Wave 2+ blocked on Gates).
- **Files touched:** `docs/epics/koi-companion-linqr-v03/{README.md,LEDGER.md,WORK_PACKAGES.md,WORKER_PROMPT.md}`.
- **Tests & Checks:** Plan bootstrap only; no Rust code modified.
- **Friction / Notes:** Verified `architecture_boundaries.rs` (5 automated structural/vocabulary/runtime/lockfile tests) and `#![forbid(unsafe_code)]` + `clippy::unwrap_used = "deny"` upfront.
- **Suggested next WP:** `WP-K1.1` → `WP-K1.2` → `WP-K1.3` → `WP-K1.4`, stopping at `Gate-K1`.

### 2026-12-26 — WP-K1.1 — OpenAI/GPT-6
- **Status transition** `READY` → `IN_PROGRESS` (paused for K-01).
- **Files touched** Only `docs/epics/koi-companion-linqr-v03/LEDGER.md`.
- **Tests & Checks** Confirmed Koi `dev` at `186fbf36` and sibling LinqR at `63866c2`. Read all K1.1 prerequisites. Ran 0 of 5 K1.1 Cargo commands, 0 tests.
- **Friction** K-01 requires a Coordinator decision before implementation.
- **Next WP** Resume WP-K1.1 after K-01 resolution.

### 2026-12-26 — WP-K1.1 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** Workspace and crate manifests, Cargo.lock, .gitignore, .cargo/config.toml.example, wire rows, kernel grant/query, kernel_linqr and dst_simulation. Git pins, keyed rows, scoped prepared answers and safe tracing.
- **Verification** koi-wire --no-default-features 3 passed, architecture_boundaries 5, kernel_linqr 14, workspace 350 passed and 2 ignored, strict workspace Clippy passed. Zero failures or warnings.
- **Notes** K-01 applied. Standalone Windows wire tests use the workspace AWS-LC dev setting. Pond simulation reads the permitted projection. Codec and fs are optional daemon dependencies to lock pins.
- **Next** WP-K1.2

### 2026-12-26 — WP-K1.2 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** kernel grant/query, surfaces/mcp.rs and tests/verify_grants.rs. Four production-rule proofs plus per-caller discovery metadata.
- **Verification** verify_grants 5 passed, architecture_boundaries 5, MCP filter 7 passed (290 filtered), strict workspace Clippy passed. Zero failures or warnings.
- **Notes** Preserved narrower caller roles in MCP. No additional friction.
- **Next** WP-K1.3

### 2026-12-26 — WP-K1.3 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** kernel store/query/mod, HTTP sse.rs, kernel_linqr and http_sse_e2e. Shared offer router, multiplexed and cached UI, ordered keyed delta stream.
- **Verification** architecture_boundaries 5, kernel_linqr 16, http_sse_e2e 18 passed. Strict workspace Clippy and fmt passed. Zero failures or warnings.
- **Notes** POST /v1/watch?delta=true keeps the wire DTO unchanged. Keyed selection requires visible keys and caps snapshots at 2048. UI reports total_count and truncated at 1024. No new friction.
- **Next** WP-K1.4

### 2026-12-26 — WP-K1.4 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** Daemon Cargo.toml, kernel codec/mod, CLI args/mod and tests/cli_codec.rs. All 12 tables, aliases, scoped grammar cache, explicit formats.
- **Verification** architecture_boundaries 5, cli_codec 6, workspace 363 passed and 2 ignored. Strict workspace Clippy passed. Three additional CLI watch smoke checks passed. Zero failures or warnings.
- **Notes** Omit --format for the original Koi envelope. Ask uses bare rows, watch sends tagged NDJSON or CBOR sequences. No new friction.
- **Next** Gate-K1

### 2026-12-26 — Wave 1 verification — OpenAI/GPT-6
- **State** All four WPs remain `NEEDS_REVIEW`. Gate-K1 is `READY` for Coordinator audit. Wave 2 remains blocked.
- **Final checks** All 6 passed in order on Windows. Formatting passed, koi-wire without default features 3 passed, architecture_boundaries 5 passed, verify_grants 5 passed, workspace 363 passed (including 4 DST), 2 ignored, strict workspace Clippy passed. Zero failures and warnings.
- **Ignores** Existing live Docker test and fixture regeneration. K-01 applied. No new friction, commits or pushes.

### 2026-12-26 — WP-K2.1 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** Moved JWT, SSH and ACME services to certmesh. Added durable signing and rotation, ACME/ARI journals, scoped bearer administration, strict workload mode and four HTTP security tests.
- **Verification** architecture_boundaries 5, workload_auth 4, persistence 16, http_sse_e2e 18, contract_conformance 2 and strict workspace Clippy passed. Zero failures or warnings.
- **Notes** Adjacent serve.rs and routes.rs wire the flag and public key. Updated OpenAPI for three operations and optional JWT metadata on both HTTPS projections after fixture replay caught the missing field. No protected edits or unresolved friction.
- **Next** WP-K2.2

### 2026-12-26 — WP-K2.2 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** Added LinqR directory signals with attachment retry, kernel and mDNS deadlines, LAN backoff with explicit refresh, bridge spawn guard and per-endpoint SustainedTracker alerts using the injected clock.
- **Verification** architecture_boundaries 5, dst_simulation 6, operational_independence 2, dropin 2 (310 filtered), container_integration 3 plus separate live Docker 1, workspace 370 passed and 2 ignored, strict workspace Clippy passed. Zero failures or warnings.
- **Notes** Updated HealthConfig fixtures including network_providers.rs. Restored scoped container origin compatibility, retaining reserved owner, scope and mDNS checks. Docker Desktop sent bridge Host to the operator on 5641 (403). The container_integration.rs desktop fixture uses an ephemeral workload listener for HTTP/UDP and installed Koi for live OCI routing. Test containers removed. No protected edits.
- **Next** WP-K2.3

### 2026-12-26 — WP-K2.3 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** One SNI lookup returns ALPN and upstream using a 253-byte stack buffer. Private rotating NDJSON logs, opt-out and signal-driven logs --tail/--follow CLI.
- **Verification** architecture_boundaries 5, tls_front_hotpath 1 (24,576 lookups with zero allocations or reallocations), logging 3 (312 filtered), five CLI smoke checks and strict workspace Clippy passed. Zero failures or warnings.
- **Notes** Adjacent daemon manifest and lockfile add dev-only stats_alloc and directly use the already resolved same-file to detect log replacement. Auto-selection uses the newest machine/user log. No new friction.
- **Next** Wave 2 verification, then Gate-K2

### 2026-12-26 — Wave 2 verification — OpenAI/GPT-6
- **State** WP-K2.1 through WP-K2.3 remain `NEEDS_REVIEW`. Stopped at `Gate-K2` for Coordinator audit. Wave 3 remains blocked.
- **Final checks** All seven passed on Windows. Formatting clean, runtime-free wire 3, architecture 5, grant proofs 5, combined 27 (workload_auth 4, persistence 16, dst_simulation 6, tls_front_hotpath 1), workspace 373 passed and 2 ignored, strict workspace Clippy clean. Zero failures or warnings.
- **Additional verification** Explicit live Docker test 1/1 passed and temporary containers removed. Docker Desktop used this checkout for workload status and UDP, installed Koi at cbcae290 for live HTTPS and direct routing. Fixture regeneration stayed ignored. Authenticated CLI create, list, revoke and log exclusion passed.
- **Handoff** No protected boundary changes or unresolved friction. No commit, push, deployment or installed service changes.

### 2026-12-26 — WP-K3.1 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** Combined native and Koi roots, shell-safe env in four formats with coverage-checked resolution and SVIDs, authenticated token, ACME and SSH commands.
- **Verification** companion_cli 3, architecture_boundaries 5 and strict workspace Clippy passed. CLI help smoke passed. Zero failures or warnings.
- **Notes** Added rustls-native-certs and client-only response headers for ACME. Reused atomic persistence with Windows key ACLs. Boxed CLI futures in main and dispatch after Windows stack overflow. Preserved positional token creation JSON, --owner prints a raw bearer.
- **Next** WP-K3.2

### 2026-12-26 — WP-K3.2 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** Added run with child environment, bounded restart replay, private scoped grant cleanup and offline behavior. Added member-only call and loopback tunnel with verified daemon and exact KOI/2 acknowledgements.
- **Verification** architecture_boundaries 5, companion_run 4 (including child fixture), strict workspace Clippy. Zero failures or warnings.
- **Notes** Enabled Tokio process and Windows interprocess for safe pipe server identification. Restart, cleanup and exit 37 exercised with real CLI and loopback servers. IPC exercised via mock stream.
- **Next** WP-K3.3

### 2026-12-26 — WP-K3.3 — OpenAI/GPT-6
- **Status** `IN_PROGRESS` → `NEEDS_REVIEW`
- **Changes** Added role-projected peer inventory and client, bounded HTTPS federation with complete revision-checked paging and explicit failures, lifecycle sessions, authenticated member dial/listen helpers and opt-in ES256 JWT-SVID verification.
- **Verification** koi-wire no defaults 3, all features 13, architecture 5, peers_and_federated 3, workspace 388 passed / 2 ignored, strict Clippy. Linux musl client check, all-feature SDK Clippy and separate live Docker test passed. Zero failures or warnings.
- **Notes** Added peer OpenAPI path and schema. Moved client IPC into member/ipc.rs and shared it with call/tunnel. Enabled client TLS for the daemon and boxed TLS/fetch futures for Windows stack limits. Built-in koi uses the Web Root and canonical peer HTTPS names with no forwarded operator credentials. Multi-server grant merge used two loopback listeners. IPC used mock streams. No new friction.
- **Next** Wave 3 verification, then Gate-K3

### 2026-12-26 — Wave 3 verification — OpenAI/GPT-6
- **Gate-K3** `BLOCKED` → `READY` for Coordinator audit. WP-K3.1 through WP-K3.3 remain `NEEDS_REVIEW`. Wave 4 stays blocked.
- **Final checks** All eight passed in order on Windows. Formatting clean. Wire no defaults 3, all features 13, architecture 5, grant proofs 5, companion CLI 3, run 4, peers and federation 3. Workspace 388 passed, 0 failed, 2 ignored. Strict workspace Clippy clean. Zero warnings.
- **Extra coverage** Live Docker passed separately and test containers were removed. The other ignored test regenerates Certmesh fixtures and was left untouched. Linux musl SDK check, all-feature SDK Clippy, 10 CLI help checks and git diff whitespace check passed.
- **Boundaries** No new friction, banned lockfile entries or protected edits. No deployment, commit or push. Member IPC used test streams. No physical multi-host federation test.

### 2026-12-26 — WP-K4.1 — OpenAI/GPT-6

- **Status** `WP-K4.1` moved from `IN_PROGRESS` to `NEEDS_REVIEW`. `Gate-K4` is `READY` for the Coordinator.
- **Changes** Published the four-tier app environment contract. Updated the guides, SDK examples, OpenAPI v1 and conformance index. Added six HTTP steps for workload grants, Pond denial, JWT lifetime and aggregation.
- **Contract decisions** `koi ca bundle` combines native roots with `GET /v1/certmesh/web-root` locally. No CA bundle HTTP route exists. `KOI_DISABLED=1` is an app convention. The CLI and SDK do not enforce it.
- **Verification** Architecture 5/5, conformance 2/2 across eight fixture files, wire doctests 2/2 default and 2/2 all features. Separately compiled all four README examples with rustdoc. Formatting and strict workspace Clippy passed with zero warnings. All 146 relative links including 35 fragments and 618 OpenAPI references resolved.
- **Handoff** No new friction. All 213 Rust source hashes unchanged during Wave 4. No upstream edits, commit or push. Stopped at `Gate-K4`.

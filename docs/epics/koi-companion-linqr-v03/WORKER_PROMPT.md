# Copy-Paste Worker Dispatch Prompts (Koi `2.1` Epic)

Use one of the prompts below to launch an external coding agent (any provider/model) on **Wave 1** (and subsequent Waves after each Coordinator Gate passes).

---

## Prompt 1 — Wave 1 (`WP-K1.1` → `WP-K1.4`, Stop at `Gate-K1`)

```text
You are an implementation worker on the "Koi 2.1 — LinqR v0.3 Modernization, Security Hardening & Universal App Companion" epic in E:\repo\github\sylin-org\koi (branch `dev`, baseline `186fbf36`).

Before writing any code, read:
1. E:\repo\github\sylin-org\koi\docs\epics\koi-companion-linqr-v03\README.md
2. E:\repo\github\sylin-org\koi\docs\epics\koi-companion-linqr-v03\LEDGER.md
3. Wave 1 sections (WP-K1.1 through WP-K1.4) of E:\repo\github\sylin-org\koi\docs\epics\koi-companion-linqr-v03\WORK_PACKAGES.md

Your assignment:
Execute Wave 1 sequentially in this exact order:
  1. WP-K1.1 — Pin `LinqR @ 63866c2`, add `#[linqr(key)]` to all 12 row structs in `koi-wire/src/rows.rs`, replace manual `WireFilter` splicing with sealed `Permit`/`Guard`/`Veil` + `Questions`/`PreparedAnswer` in `kernel/grant.rs` & `kernel/query.rs`, enable `group_by`/`aggregate`/`per_group`/`distinct`/`page`/`cursor`, and wire `linqr_tracing::TracingMonitor::new(...).with_error_kinds_only(true)`.
  2. WP-K1.2 — Add formal `linqr/verify` role isolation proofs (`crates/koi/tests/verify_grants.rs`) and permit-driven MCP schema discovery (`surfaces/mcp.rs`).
  3. WP-K1.3 — Fix `watch_ui`'s silent 64-row truncation & 12-task-per-tab fanout, add opt-in keyed incremental CDC watches (`KeyedView::preserving_baseline_order`), and use shared `Router<OfferRow>` for internal standing demand queries.
  4. WP-K1.4 — Wire `linqr-codec` (`CodecErgonomics`, `HotCodecCache::scoped`, `WireFormat::write_with`) across all 12 Koi tables and enable shell-native query clauses & `--format` on `koi ask` and `koi watch`.

Strict rules:
- For each WP: claim it in LEDGER.md (READY -> IN_PROGRESS with your model name & date), read its `Read First` files, stay strictly inside `Allowed to Edit / Create`, run ALL its verification commands until 100% green with 0 warnings, transition it to `NEEDS_REVIEW` (never `DONE`), and append a compact Session Handoff Log entry.
- You are authorized to proceed sequentially from WP-K1.1 through WP-K1.4 in this session (locally unlocking K1.2..K1.4 once K1.1 is NEEDS_REVIEW).
- Hard invariants enforced by `crates/koi/tests/architecture_boundaries.rs` (MUST pass on every WP):
  - `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, `clippy::await_holding_lock = "deny"`.
  - Zero sideways imports between `kernel`, `platform`, `network`, `certmesh`, `workloads`.
  - `koi-wire --no-default-features` and `koi-roster` stay 100% free of `tokio`/`axum`/`hyper`/`reqwest`.
  - Zero consumer names anywhere in `crates/` (neutral vocabulary per STACK-0001 D1).
  - Zero banned crates in `Cargo.lock` (`unsafe-libyaml`, `serde_yaml`, `openssl-sys`); `linqr/verify` strictly in `[dev-dependencies]`.
- Do NOT edit `../LinqR` or `crates/koi/tests/architecture_boundaries.rs`. If you hit a genuine seam requiring edits outside a WP's allowlist, log it under Epic Friction Notes in LEDGER.md and STOP to ask the Coordinator.
- After WP-K1.4 passes, run full Wave 1 verification:
  1. `cargo fmt --all -- --check`
  2. `cargo test -p koi-wire --no-default-features`
  3. `cargo test -p koi-daemon --test architecture_boundaries`
  4. `cargo test -p koi-daemon --test verify_grants`
  5. `cargo test --workspace`
  6. `cargo clippy --workspace --all-targets -- -D warnings`
- STOP at `Gate-K1` for Coordinator audit. Do NOT start Wave 2 and do NOT commit or push.

End with a concise report summarizing each WP, exact test/check counts, and any logged friction.
```

---

## Prompt 2 — Wave 2 Template (Use ONLY After `Gate-K1` Passes)

```text
Coordinator Gate-K1 PASSED in E:\repo\github\sylin-org\koi\docs\epics\koi-companion-linqr-v03\LEDGER.md. Wave 2 (WP-K2.1, WP-K2.2, WP-K2.3) is now READY.

Read README.md, LEDGER.md, and Wave 2 in WORK_PACKAGES.md, then execute sequentially (you have leeway for obviously safe adjacent housekeeping like `mod.rs` wiring, `[dev-dependencies]`, or updating affected test fixtures — just note them in the handoff; pause only for real security, boundary, or upstream `../LinqR` issues):
  1. WP-K2.1 — Move `identity`/`acme`/`ssh_ca` crypto & state into `certmesh/`, persist JWT-SVID keys & ACME/ARI state in `StateDir`, and add scoped workload tokens closing offer & JWT-SVID spoofing.
  2. WP-K2.2 — Eliminate idle polling loops (`dropin.rs` -> `linqr-fs`, `serve.rs`/`mdns.rs` -> `sleep_until`, `lan.rs` -> adaptive backoff, `--no-oci` bridge skip) and add `SustainedTracker` readiness hysteresis tested deterministically in `dst_simulation.rs`.
  3. WP-K2.3 — Single-lookup zero-alloc SNI hot path in `tls_front.rs` + bounded rotating log file in `--data-dir` (with secret redaction) and `koi logs`.

Keep all 5 `architecture_boundaries` tests, `verify_grants`, `dst_simulation`, full workspace tests, `cargo fmt --check`, and strict Clippy (`-D warnings`) 100% green. Mark WP-K2.1..WP-K2.3 `NEEDS_REVIEW` in LEDGER.md and STOP at `Gate-K2`. Do not commit or push.
```

---

## Prompt 3 — Wave 3 Template (Use ONLY After `Gate-K2` Passes)

```text
Coordinator Gate-K2 PASSED in E:\repo\github\sylin-org\koi\docs\epics\koi-companion-linqr-v03\LEDGER.md. Wave 3 (WP-K3.1, WP-K3.2, WP-K3.3) is now READY.

Read README.md, LEDGER.md, and Wave 3 in WORK_PACKAGES.md, then execute sequentially (you have leeway for obviously safe adjacent housekeeping like `mod.rs` wiring, `[dev-dependencies]`, or updating affected test fixtures — just note them in the handoff; pause only for real security, boundary, or upstream `../LinqR` issues):
  1. WP-K3.1 — Combined System+Koi CA bundle (`koi ca bundle`), `koi env` (`sh`/`pwsh`/`dotenv`/`json`, `--resolve`, `--svid`), and CLI front doors (`koi token mint`, `koi token create-workload`, `koi cert issue`, `koi ssh cert`).
  2. WP-K3.2 — `koi run` zero-code app wrapper (auto-port, CA/env injection, `/v1/lifecycle` restart replay, graceful withdrawal, offline fallback) + `koi call` / `koi tunnel` over `KOI/2`.
  3. WP-K3.3 — `GET /v1/peers/{prefix}`, federated `koi ask --mesh` (`linqr_wire::federated`), and reusable `koi-wire` companion helpers (`OfferSession`, `member` IPC, `mesh_peers`, opt-in `jwt` verifier) keeping `koi-wire --no-default-features` 100% runtime-free.

Verify `architecture_boundaries`, `koi-wire --no-default-features`, `koi-wire --all-features`, full workspace tests, `cargo fmt --check`, and strict Clippy (`-D warnings`). Mark WP-K3.1..WP-K3.3 `NEEDS_REVIEW` in LEDGER.md and STOP at `Gate-K3`. Do not commit or push.
```

---

## Prompt 4 — Wave 4 Template (Use ONLY After `Gate-K3` Passes)

```text
Coordinator Gate-K3 PASSED in E:\repo\github\sylin-org\koi\docs\epics\koi-companion-linqr-v03\LEDGER.md. Wave 4 (WP-K4.1) is now READY.

Read README.md, LEDGER.md, and WP-K4.1 in WORK_PACKAGES.md (you have leeway for obviously safe adjacent doc/link/fixture housekeeping — just note them in the handoff). Publish `docs/spec/app-env-contract.md`, refresh README/guides/OpenAPI v1/koi-wire README (replacing the single-root `SSL_CERT_FILE` trap with `koi ca bundle` / `koi env`), verify all relative Markdown links, run `architecture_boundaries`, `contract_conformance`, `koi-wire --doc`, `cargo fmt --check`, and strict Clippy. Mark WP-K4.1 `NEEDS_REVIEW` in LEDGER.md and STOP at `Gate-K4`. Do not commit or push.
```

# Koi `2.1` — `LinqR v0.3` Modernization, Security Hardening & Universal App Companion

## Operating Manual

This epic modernizes **Koi** (`E:\repo\github\sylin-org\koi`, branch `dev`, baseline `186fbf36`) across three tightly coupled tracks:

1. **`LinqR v0.3` Spine Upgrade (Wave 1):** Move Koi from `linqr = "=0.2.0-rc.2"` to `LinqR @ 63866c2`, replacing manual `WireFilter` AST splicing with sealed `Permit` / `Guard` / `Veil`, adding `#[linqr(key)]` incremental CDC & shared `Router<T>` across all 12 fact tables, fixing `watch_ui`'s silent 64-row truncation & 12-task-per-tab fanout, adding machine-checked `linqr/verify` role proofs, and giving `koi ask` / `koi watch` a full shell-native `linqr-codec` query language.
2. **Security Hardening, DDD Cleanup & Zero-Idle Efficiency (Wave 2):** Close `Role::Workload` offer/JWT-SVID spoofing with scoped workload credentials, move `identity`/`acme`/`ssh_ca` crypto state out of `surfaces/http/` into `certmesh/` with durable `StateDir` persistence across reboots, eliminate the 5 always-on idle polling loops (`dropin.rs`, `serve.rs`, `mdns.rs`, `lan.rs`, `bridge.rs`), adopt `SustainedTracker` probe hysteresis, optimize the TLS `:443` SNI hot path, and add bounded rotating log files + `koi logs`.
3. **Universal 4-Tier App Companion (Wave 3 & Wave 4):** Turn Koi into an effortless companion for zero-code, env-configured, standard-protocol, and native SDK apps — combined System+Koi CA bundle (`koi ca bundle`), `koi env` (`--resolve`, `--svid`), CLI doors (`koi token mint`, `koi cert issue`, `koi ssh cert`), `koi run` zero-code wrapper, `koi call`/`koi tunnel` over `KOI/2`, `GET /v1/peers/{prefix}`, federated `koi ask --mesh`, and reusable `koi-wire` (`OfferSession`, `member` IPC, `mesh_peers`, JWT-SVID verifier) — followed by docs, OpenAPI, and conformance sync.

---

## 1. Canonical Files & Workspace Rules

| Role | Path |
| :--- | :--- |
| **Target repository** | `E:\repo\github\sylin-org\koi` (branch `dev`, baseline `186fbf36`) |
| **Upstream `LinqR` reference** | `https://github.com/sylin-org/LinqR` @ `63866c2` (read-only sibling at `E:\repo\github\sylin-org\LinqR`) |
| **Live State Ledger (read first)** | `E:\repo\github\sylin-org\koi\docs\epics\koi-companion-linqr-v03\LEDGER.md` |
| **Work Package Specs** | `E:\repo\github\sylin-org\koi\docs\epics\koi-companion-linqr-v03\WORK_PACKAGES.md` |
| **Copy-Paste Prompts** | `E:\repo\github\sylin-org\koi\docs\epics\koi-companion-linqr-v03\WORKER_PROMPT.md` |

---

## 2. Non-Negotiable Koi Invariants (Coordinator Rejects Violations)

All five automated architecture checks in `crates/koi/tests/architecture_boundaries.rs` MUST pass at every Gate:

1. **Zero Unsafe & Zero Production Unwraps:** Workspace lints enforce `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, `clippy::await_holding_lock = "deny"`, `clippy::todo = "deny"`, `clippy::unimplemented = "deny"`. Never add `#[allow(clippy::unwrap_used)]` in production `src/` files.
2. **Strict Bounded-Context Dependency Law (`bounded_contexts_have_no_sideways_imports`):**
   - `kernel`, `platform`, `network`, `certmesh`, and `workloads` may ONLY import themselves or `kernel` — **never** each other and **never** `surfaces`.
   - `surfaces` orchestrates bounded contexts and maps listeners to `CallerContext`. Cryptographic key custody, JWS/CSR validation, and durable security stores belong in `certmesh/`, NOT `surfaces/http/`.
3. **Pure Crates Stay Runtime-Free (`pure_crates_remain_runtime_free`):**
   - `koi-roster` and `koi-wire --no-default-features` MUST remain free of `tokio`, `axum`, `hyper`, `reqwest`, `koi`, and `koi-daemon`.
   - Every new async/IPC/client helper added to `koi-wire` (`OfferSession`, `member`, `mesh_peers`, JWT verification) MUST live behind `client` (or an opt-in feature) so `--no-default-features` stays pure DTOs + `linqr` + `linqr-wire`.
4. **Neutral Substrate Vocabulary (`STACK-0001` D1 & `substrate_uses_neutral_vocabulary`):**
   - Koi may **never** name, special-case, or document downstream sibling products in code, tests, defaults, or docs. Use generic examples (`grafana`, `api`, `worker`, `ollama`, `postgres`, `metrics`).
5. **No Banned Transitives (`lockfile_excludes_banned_native_or_unsafe_transitives`):**
   - `Cargo.lock` must never include `unsafe-libyaml`, `serde_yaml_ng`, `serde_yaml`, or `openssl-sys`.
   - `linqr`'s `"verify"` feature belongs **strictly** in `[dev-dependencies]`, never in `[dependencies]`.
6. **Zero Idle Polling Storms & Deterministic Simulation Parity:**
   - Do not add unconditional fixed-interval polling timers; prefer `linqr-fs`, `tokio::sync::Notify` + `sleep_until(next_deadline)`, or demand-driven wakeups.
   - Keep `tests/dst_simulation.rs` deterministic with zero wall-clock sleeps (use Koi's `Clock` + LinqR's explicit `Timestamp`s).
7. **Do NOT Edit `../LinqR`:** If a Koi WP exposes a genuine `LinqR` limitation, log it under **Epic Friction Notes** in `LEDGER.md` and pause for Coordinator triage.
8. **Offline Locked Boundary Check:** Remember `architecture_boundaries.rs` invokes `cargo metadata --locked --offline` and `cargo tree --locked --offline`. Always keep `Cargo.lock` cleanly updated and committed/consistent with `Cargo.toml` before running `architecture_boundaries`.

---

## 3. Worker Execution Loop

1. Read `LEDGER.md` → confirm your assigned `WP-K*` is `READY` (or `CHANGES_REQUESTED`). Never start a `BLOCKED` WP unless explicitly authorized by the Coordinator prompt.
2. Claim it immediately in `LEDGER.md` (`READY` → `IN_PROGRESS`, with `<provider>/<model>` and date).
3. Read your WP section in `WORK_PACKAGES.md` and its `Read First` files.
4. **Sensible Leeway:** Treat `Allowed to Edit / Create` as your working guide, not a bureaucratic tripwire. You may make obviously safe, minimal adjacent edits (such as `.gitignore`, `[dev-dependencies]`, `mod.rs`/`lib.rs` wiring, or updating a test fixture whose assertion depended on old behavior) without pausing — just log them briefly in your Session Handoff entry for Gate review. **Only pause and ask the Coordinator** if you would need to touch a protected boundary (`../LinqR`, `architecture_boundaries.rs`, `koi-roster`), weaken a security/trust invariant, add runtime deps to `koi-wire --no-default-features`, or break a documented public contract.
5. Run every Verification Command in your WP (plus `cargo test -p koi-daemon --test architecture_boundaries` and `cargo clippy --workspace --all-targets -- -D warnings`) until 100% green with zero warnings.
6. Update `LEDGER.md`: transition `IN_PROGRESS` → `NEEDS_REVIEW` (never `DONE`), record exact test counts, append a compact **Session Handoff Log** entry, and STOP at the active Gate. Do NOT commit or push.

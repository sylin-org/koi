# Koi `2.1` — `LinqR v0.3` Modernization, Hardening & Universal App Companion — Work Package Specifications

> Read `README.md` for global invariants (especially `architecture_boundaries.rs`, `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `STACK-0001` neutral vocabulary) and `LEDGER.md` for live status before touching any file.

---

# WAVE 1 — `LinqR v0.3` Spine Upgrade, Real `Permit`/`Guard`/`Veil`, Keyed CDC & Formal Proofs

---

## `WP-K1.1` — Pin `LinqR @ 63866c2`, `#[linqr(key)]` x12, `Permit`/`Guard`/`Veil` Kernel & `TracingMonitor`

- **Wave / Lane / Tier:** W1 / A / Mid
- **Depends On:** None (`READY`)
- **Read First:**
  - `Cargo.toml`, `crates/koi-wire/Cargo.toml`, `crates/koi/Cargo.toml`
  - `crates/koi-wire/src/rows.rs`, `crates/koi-wire/src/schema.rs`
  - `crates/koi/src/kernel/grant.rs`, `crates/koi/src/kernel/query.rs`
  - `crates/koi/tests/architecture_boundaries.rs`, `crates/koi/tests/kernel_linqr.rs`
- **Allowed to Edit / Create:**
  - `Cargo.toml`, `Cargo.lock`, `.gitignore`, `.cargo/config.toml.example` (new)
  - `crates/koi-wire/Cargo.toml`, `crates/koi-wire/src/{rows.rs,schema.rs,lib.rs}`
  - `crates/koi/Cargo.toml`, `crates/koi/src/kernel/{grant.rs,query.rs,mod.rs}`
  - `crates/koi/tests/{kernel_linqr.rs,dst_simulation.rs,fuzz_targets.rs}` (API migration only if needed)
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi/tests/architecture_boundaries.rs`, `../LinqR`.

### Design Contract
1. **Upgrade Workspace `LinqR` Pin:**
   - Replace `linqr = "=0.2.0-rc.2"`, `linqr-wire = "=0.2.0-rc.2"`, `linqr-stream = "=0.2.0-rc.2"` in root `Cargo.toml` with Git pins at `https://github.com/sylin-org/LinqR`, `rev = "63866c2"`:
     - `linqr = { git = "https://github.com/sylin-org/LinqR", rev = "63866c2", default-features = false }`
     - `linqr-wire = { git = "https://github.com/sylin-org/LinqR", rev = "63866c2" }`
     - `linqr-stream = { git = "https://github.com/sylin-org/LinqR", rev = "63866c2" }`
     - `linqr-codec = { git = "https://github.com/sylin-org/LinqR", rev = "63866c2" }`
     - `linqr-tracing = { git = "https://github.com/sylin-org/LinqR", rev = "63866c2" }`
     - `linqr-fs = { git = "https://github.com/sylin-org/LinqR", rev = "63866c2" }`
   - In `crates/koi/Cargo.toml`: enable `linqr = { workspace = true, features = ["policy", "guard", "router"] }`, `linqr-wire = { workspace = true, features = ["router"] }`, add `linqr-tracing.workspace = true` (and `linqr = { workspace = true, features = ["verify"] }` strictly in `[dev-dependencies]`).
   - Keep `crates/koi-wire/Cargo.toml` `--no-default-features` 100% free of `tokio`, `hyper`, `axum`, `reqwest`, `linqr-fs`, `linqr-stream`.
   - Add `.cargo/config.toml.example` documenting optional local sibling `../LinqR` patching (do NOT commit `.cargo/config.toml`; add `/.cargo/config.toml` to `.gitignore` if absent).
   - Verify `Cargo.lock` passes `architecture_boundaries::lockfile_excludes_banned_native_or_unsafe_transitives` and `pure_crates_remain_runtime_free` under `--locked --offline`.
2. **Add `#[linqr(key)]` to All 12 Fact Table Row Types (`crates/koi-wire/src/rows.rs`):**
   - `ServiceRow`: `#[linqr(key)] service_id`
   - `EndpointRow`: `#[linqr(key)] endpoint_id`
   - `EvidenceRow`: `#[linqr(key)] evidence_id`
   - `OfferRow`: `#[linqr(key)] offer_id`
   - `MdnsRecordRow`: `#[linqr(key)] record_id`
   - `DnsRecordRow`: `#[linqr(key)] record_id`
   - `MachineRow`: `#[linqr(key)] machine_key_id`
   - `LinkRow`: `#[linqr(key)] peer_key_id`
   - `KnockRow`: `#[linqr(key)] request_id`
   - `UdpBindingRow`: `#[linqr(key)] binding_key`
   - `AttentionRow`: `#[linqr(key)] attention_id`
   - `SavedViewRow`: `#[linqr(key)] view_id`
   - Zero wire JSON schema change!
3. **Replace Manual `WireFilter` Splicing with Sealed `Permit<'static, T>` (`grant.rs` & `query.rs`):**
   - Build a clean `permit_for<T>(caller: &CallerContext, source: Source) -> Permit<'static, T>` (or per-source typed permit builders) combining:
     - Mandatory row scope `Rule<T>` (`network_scope`, `PondReadOnly` `origin == "mdns"`, `Workload` `allowed_owner_prefix` matching exact/colon/slash descendants without sibling leakage).
     - Column `Guard` + `Veil` enforcing role column rules (e.g., `PondReadOnly` cannot read or probe internal attribution/loopback fields where restricted; `Operator` sees all permitted columns).
   - Replace `compile_scalar_plan::<T>(None, ...)` and `seal_query()` with `permit.answers(QUERY_LIMITS).compile(&req.query)` (`PreparedAnswer<T>`) and `snap.rows.as_slice().observe(monitor).ask(&prepared)`!
   - Keep `QueryOutput::{Rows, Exists, Count, CountServices}` 100% backward-compatible for existing HTTP/CLI/conformance callers, AND enable full `PreparedAnswer` support for `group_by`, `aggregate`, `per_group`, `distinct`, and keyset `page`/`cursor` when `output == QueryOutput::Rows`!
   - Wire `linqr_tracing::TracingMonitor::new(source.as_str()).with_error_kinds_only(true).monitor()` on query execution when tracing is enabled (zero row payloads or denial strings leaked to logs!).
   - Zero `Permit::unrestricted()` in production code (construct explicit role permits).
   - Add regression tests in `crates/koi/tests/kernel_linqr.rs` covering: `Permit` isolation across all 4 roles, `group_by`/`aggregate`/`per_group`/`distinct`, keyset `page`/`cursor` traversal across pages, and zero-leak tracing sentinel test.

### Verification Commands (run in `E:\repo\github\sylin-org\koi`)
```powershell
cargo test -p koi-wire --no-default-features
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test kernel_linqr
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `WP-K1.2` — Formal `linqr/verify` Role Isolation Proofs & Permit-Driven MCP Discovery

- **Wave / Lane / Tier:** W1 / B / Small
- **Depends On:** `WP-K1.1`
- **Read First:**
  - `crates/koi/src/kernel/grant.rs`
  - `crates/koi/src/surfaces/mcp.rs`
  - `crates/koi/Cargo.toml`
- **Allowed to Edit / Create:**
  - `crates/koi/tests/verify_grants.rs` (new)
  - `crates/koi/src/kernel/grant.rs` (expose shared `Rule<T>` helpers for proofs/MCP if needed)
  - `crates/koi/src/kernel/query.rs` (expose `describe_source_tool(caller, source)` helper)
  - `crates/koi/src/surfaces/mcp.rs`
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi-wire/`, `crates/koi/tests/architecture_boundaries.rs`.

### Design Contract
1. **Formal Proofs (`crates/koi/tests/verify_grants.rs`):**
   - Use `linqr/verify` (strictly dev-dependency!) to machine-check at least 4 formal security properties over Koi's production row-scope rules (`Proof::Proven`, `materialize()`, `except()`):
     1. `PondReadOnly` row rule on `ServiceRow` / `EndpointRow` strictly implies `network_scope == "lan" && origin == "mdns"`.
     2. `PondReadOnly` strictly implies `Operator` (role monotonicity: `pond.implies(&operator) == Proof::Proven`, and `operator.except(&pond).materialize()` witnesses a non-mDNS/local row).
     3. Scoped `Workload` owner rule (`app`) admits exact `"app"` and `"app:child"` / `"app/child"` while strictly excluding `"apple"` and every `RESERVED_HOST_OWNERS` entry (`mdns`, `docker`, `podman`, `kubernetes`, `koi-routes`, `koi-door`, `operator-route`) — proven disjoint!
     4. `AgentRead` with `network_scope = Some("lan")` strictly implies unscoped `AgentRead` and never admits non-`lan` rows.
2. **Permit-Driven MCP Discovery (`crates/koi/src/surfaces/mcp.rs`):**
   - Add a `describe_source_tool(caller: &CallerContext, source: Source) -> Result<Value, QueryError>` helper on `QueryEngine` delegating to `permit.answers(QUERY_LIMITS).describe_tool(...)` (returning `Forbidden` if `!caller.can_read(source)`).
   - Expose caller-scoped table schemas in `koi_query` tool metadata or a `koi://schema/{source}` resource (keeping existing 9 MCP tools, 5 resources, and 3 prompts backward compatible!).
   - Verify scoped MCP callers (`x-koi-scope: lan` / `PondReadOnly`) never see forbidden tables or veiled/denied fields in generated schemas.

### Verification Commands
```powershell
cargo test -p koi-daemon --test verify_grants
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon mcp
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `WP-K1.3` — Keyed Incremental CDC Watches, `watch_ui` Fix & Shared `Router<OfferRow>`

- **Wave / Lane / Tier:** W1 / C / Mid
- **Depends On:** `WP-K1.1`
- **Read First:**
  - `crates/koi/src/kernel/store.rs`, `crates/koi/src/kernel/query.rs`
  - `crates/koi/src/surfaces/http/sse.rs`
  - `crates/koi/src/network/health.rs`
- **Allowed to Edit / Create:**
  - `crates/koi/src/kernel/{store.rs,query.rs,mod.rs}`
  - `crates/koi/src/surfaces/http/sse.rs`
  - `crates/koi-wire/src/{lib.rs,schema.rs}` (additive optional `delta` watch framing type if needed, keeping `--no-default-features` pure!)
  - `crates/koi/tests/http_sse_e2e.rs`, `crates/koi/tests/kernel_linqr.rs`
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi/tests/architecture_boundaries.rs`.

### Design Contract
1. **Fix `watch_ui` Silent 64-Row Truncation & 12-Task-Per-Tab Fanout (`surfaces/http/sse.rs`):**
   - `watch_ui` currently issues `QueryRequest { source, output: Rows, query: Default::default() }`, silently truncating tables at `default_take = 64`, AND spawns 10 table tasks + 2 auxiliary tasks per browser tab!
   - Fix both:
     - Use an explicit UI capacity limit (e.g., `UI_TABLE_LIMIT = 1024`, or `AllOrError { max_rows: 2048 }` / bounded snapshot with explicit `total_count` & `truncated: bool` metadata when a table exceeds the UI cap — preserving existing `{"source": "...", "answer": ...}` JSON keys for Night-Garden UI compatibility!).
     - Replace the 10-spawned-tasks-per-tab fanout with **one** single multiplexed task per SSE connection (using `futures_util::stream::SelectAll` or a shared per-role broadcast snapshot hub) so 10 open browser tabs do NOT spawn 120 tasks or re-serialize unchanged tables 10 times!
2. **Opt-In Keyed Incremental CDC on `QueryEngine::watch_keyed` / `/v1/watch`:**
   - Using `#[linqr(key)]` + `permit.answers(AllOrError { max_rows }).allow_ordering().compile(...)` + `linqr_stream::KeyedView::preserving_baseline_order(max_rows)`, add `QueryEngine::watch_keyed(...)` emitting `KeyedChange::Baseline` (ordered) followed by atomic `KeyedChange::Batch` (`Entered` / `Modified` / `Exited`) deltas!
   - Keep existing `POST /v1/watch` default behavior (`event: answer`) 100% backward compatible; support opt-in delta mode (e.g., `QueryOutput::Deltas` or query flag) emitting `event: baseline` and `event: delta` frames, verified in `http_sse_e2e.rs`!
3. **Shared `Router<OfferRow>` for Internal Standing Queries (`kernel/query.rs`):**
   - Use `linqr::router::Router<OfferRow>` (or keyed delta routing) behind `watch_probe_targets()` and `watch_published_offers()` so unrelated offer updates (e.g., a `Declared` + `LocalOnly` offer changing) do not wake or force full re-evaluation of the health prober or mDNS/DNS publisher!
   - Add tests verifying: >64-row tables are no longer silently dropped in `watch_ui`, incremental CDC emits exact `Baseline` + `Batch` deltas, and unrelated offer edits do not spuriously wake `watch_probe_targets()`.

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test kernel_linqr
cargo test -p koi-daemon --test http_sse_e2e
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `WP-K1.4` — Shell-Native `linqr-codec` for `koi ask` & `koi watch` + `WireFormat` Negotiation

- **Wave / Lane / Tier:** W1 / D / Mid
- **Depends On:** `WP-K1.1`
- **Read First:**
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs}`
  - `crates/koi/src/kernel/query.rs`
  - `E:\repo\github\sylin-org\LinqR\adapters\linqr-codec\README.md` (read-only API reference)
- **Allowed to Edit / Create:**
  - `crates/koi/Cargo.toml` (add `linqr-codec.workspace = true`)
  - `crates/koi/src/kernel/codec.rs` (new)
  - `crates/koi/src/kernel/mod.rs`
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs}`
  - `crates/koi/tests/kernel_linqr.rs`, `crates/koi/tests/cli_codec.rs` (new)
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi-wire/` (keep `linqr-codec` out of `koi-wire`!), `crates/koi/tests/architecture_boundaries.rs`.

### Design Contract
1. **Register All 12 Koi Fact Tables in `kernel/codec.rs`:**
   - Build a `OnceLock` `linqr_codec::Codec` + `HotCodecCache::scoped` registering all 12 Koi row schemas (`services`, `endpoints`, `evidence`, `offers`, `mdns_records`, `dns_records`, `machines`, `links`, `knocks`, `udp_bindings`, `attention`, `views`) with kebab-case aliases (`mdns-records`, `dns-records`, `udp-bindings`) and `CodecErgonomics` (case-insensitive string ops, multi-`where` merging, `groupby`/`aggregate` analytics, hyphenated enums).
   - Provide `parse_shell_query(source: Source, tokens: &[String], role_scope: &str, epoch: u64) -> Result<WireQuery, CodecError>` returning span-accurate typo suggestions on unknown/disallowed fields.
2. **Upgrade `koi ask` and `koi watch` CLI (`surfaces/cli/{args.rs,mod.rs}`):**
   - Allow optional trailing query clauses on `koi ask <SOURCE> [QUERY...]` and `koi watch <SOURCE> [QUERY...]`:
     - `koi ask endpoints where ready = false orderby service_name take 20`
     - `koi ask services groupby project aggregate count`
     - `koi watch attention where severity = critical`
   - Keep zero-argument `koi ask services` and `--output rows|exists|count|count-services` 100% backward compatible!
   - Add `--format json|ndjson|cbor|cbor-seq` (powered by `linqr_codec::WireFormat::write_with` with `WireFraming::BareRows` / `TaggedAnswer`) cleanly on `koi ask` (and NDJSON/CBOR-seq on `koi watch`).
3. Add tests in `crates/koi/tests/cli_codec.rs` covering all 12 table registrations, kebab-case aliases, `where`/`orderby`/`select`/`groupby`/`aggregate`/`take`, typo hints, cache hits across scoped roles, and `WireFormat` output framing.

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test cli_codec
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `Gate-K1` — Coordinator Wave 1 Audit
- **Owner:** Coordinator (High-tier model)
- **Depends On:** `WP-K1.1`..`WP-K1.4` all `NEEDS_REVIEW`
- **Checks:** All 5 `architecture_boundaries` tests green, `verify_grants` proofs green, `koi-wire --no-default-features` runtime-free, zero `Permit::unrestricted()` / `unwrap_used` / `unsafe`, full `cargo test --workspace` + `dst_simulation` + strict Clippy `-D warnings`. Unlocks Wave 2.

---

# WAVE 2 — Security Hardening, DDD Boundary Cleanup & Zero-Idle Efficiency

> **Blocked until `Gate-K1` is `DONE`.**

---

## `WP-K2.1` — Move Crypto Services Into `certmesh/`, Persist JWT-SVID & ACME State, and Add Scoped Workload Tokens

- **Wave / Lane / Tier:** W2 / A / Mid
- **Depends On:** `Gate-K1` (`BLOCKED`)
- **Read First:**
  - `crates/koi/src/surfaces/http/{identity.rs,acme.rs,ssh_ca.rs,token.rs,mod.rs,middleware.rs}`
  - `crates/koi/src/kernel/{grant.rs,persist.rs}`
  - `crates/koi/src/certmesh/mod.rs`
- **Allowed to Edit / Create:**
  - `crates/koi/src/certmesh/{identity.rs,acme.rs,ssh_ca.rs,mod.rs}` (new domain modules)
  - `crates/koi/src/kernel/{grant.rs,workload_tokens.rs,persist.rs,mod.rs}`
  - `crates/koi/src/surfaces/http/{identity.rs,acme.rs,ssh_ca.rs,token.rs,middleware.rs,mod.rs}`
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs}` (for `koi token create-workload` / `revoke-workload`)
  - `crates/koi/tests/{persistence.rs,http_sse_e2e.rs,workload_auth.rs}` (new)
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi/tests/architecture_boundaries.rs`.

### Design Contract
1. **Restore Strict DDD Boundaries:**
   - Move `JwtSvidState` / `Es256Signer`, `AcmeStore` / JWS / CSR / ARI logic, and OpenSSH CA signing logic out of `surfaces/http/{identity,acme,ssh_ca}.rs` into `certmesh/{identity,acme,ssh_ca}.rs`.
   - Keep `surfaces/http/{identity,acme,ssh_ca}.rs` strictly as thin HTTP adapters mapping `HttpState` / `CallerContext` to `certmesh` services. Verify `bounded_contexts_have_no_sideways_imports` passes!
2. **Persist & Rotate JWT-SVID Keys and ACME State in `StateDir`:**
   - Persist the ES256 JWT-SVID signing keypair (PKCS#8, zeroized in memory, stored in private `StateDir` with `0600` Unix perms / restricted ACL, keeping optional previous public JWK in `/.well-known/jwks.json` during rotation) so daemon restarts NEVER break in-flight JWT-SVIDs!
   - Persist ACME registered accounts and active issued-certificate ARI metadata (`acme_state.json`, atomic SHA-256 checksummed envelope via `kernel/persist.rs`, bounded to `MAX_ACCOUNTS` / `MAX_ORDERS`) so ACME clients (`caddy`, `traefik`, `lego`, `certbot`) survive restarts cleanly!
   - Expose the active JWT-SVID signing `jwk` / `kid` cleanly on `https-info` (or certmesh metadata) so peer verification knows the machine's public key.
3. **Close `Role::Workload` Offer & JWT-SVID Spoofing Hole:**
   - Add scoped workload tokens (`POST /v1/workloads/tokens`, `DELETE /v1/workloads/tokens/{id}`, `GET /v1/workloads/tokens` — `Role::Operator` only, returning the plaintext bearer once and storing only its SHA-256 hash + `owner_prefix` + optional expiry!).
   - When an HTTP request on `--bind` or `--workload-bind` presents a valid workload bearer token (`Authorization: Bearer koi-wl-...` or `x-koi-token`), resolve `CallerContext::workload(principal, owner_prefix, network_scope)` so:
     - `PUT /v1/offers` & readiness reports are strictly confined to `owner_prefix` (and its `:`/`/` descendants).
     - `POST /v1/identity/jwt-svid` enforces that a caller with `allowed_owner_prefix = Some(prefix)` can ONLY mint `workload` equal to `prefix` (or under `prefix:`), rejecting attempts to impersonate another workload with `403 Forbidden`!
   - Add optional `--strict-workload-tokens` flag on `koi serve` (default `false` for backward compatibility on existing anonymous container bridges, `true` requires a scoped workload token on `--workload-bind`).
4. Add `crates/koi/tests/workload_auth.rs` proving:
   - JWT-SVID signed before simulated daemon restart verifies cleanly against `/.well-known/jwks.json` after restart.
   - ACME account + ARI lookup survive simulated daemon restart against the same `StateDir`.
   - Scoped workload token for `"billing"` can publish `"billing"` offers & mint `"billing"` JWT-SVID, and receives `403` attempting to publish `"auth"` offers, forge `"auth"` readiness, or mint `"auth"` JWT-SVID.

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test workload_auth
cargo test -p koi-daemon --test persistence
cargo test -p koi-daemon --test http_sse_e2e
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `WP-K2.2` — Zero-Idle Timers, `linqr-fs` Drop-In Watching & `SustainedTracker` Probe Hysteresis

- **Wave / Lane / Tier:** W2 / B / Mid
- **Depends On:** `Gate-K1` (`BLOCKED`)
- **Read First:**
  - `crates/koi/src/workloads/dropin.rs`
  - `crates/koi/src/surfaces/cli/{serve.rs,bridge.rs}`
  - `crates/koi/src/network/{mdns.rs,health.rs}`
  - `crates/koi/src/kernel/{lan.rs,intent.rs,mod.rs}`
  - `crates/koi/tests/dst_simulation.rs`
- **Allowed to Edit / Create:**
  - `crates/koi/Cargo.toml` (add `linqr-fs.workspace = true`)
  - `crates/koi/src/workloads/dropin.rs`
  - `crates/koi/src/surfaces/cli/{serve.rs,bridge.rs}`
  - `crates/koi/src/network/{mdns.rs,health.rs}`
  - `crates/koi/src/kernel/{lan.rs,intent.rs,mod.rs}`
  - `crates/koi/tests/{dst_simulation.rs,operational_independence.rs}`
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi-wire/`, `crates/koi/tests/architecture_boundaries.rs`.

### Design Contract
1. **Event-Driven Drop-In Watching (`workloads/dropin.rs`):**
   - Replace `tokio::time::interval(DEFAULT_POLL_INTERVAL)` in `spawn_dropin_watcher` with `linqr_fs::fs.files(&dir).signals()` (creating/attaching cleanly, coalescing bursts, and falling back to a slow 15 s poll ONLY if OS `notify` attachment fails!). Zero idle wakeups when `routes.d` is quiet; sub-100ms reload on atomic temp-file rename!
2. **Deadline-Driven Expiry Loops (`serve.rs`, `kernel/intent.rs`, `network/mdns.rs`):**
   - Expose `Kernel::next_expiry_ms(&self) -> Option<u64>` and an internal `Arc<tokio::sync::Notify>` triggered whenever a lease or expiring evidence arrives with an earlier deadline.
   - Replace `serve.rs`'s unconditional 1-second `tick_task` interval with `sleep_until(next_deadline)` + `notify.notified()` — **0 wakeups/sec when no leases or TTL evidence are active**!
   - Replace `network/mdns.rs:604`'s 1-second `expiry` interval with deadline-driven `sleep_until(cache.next_expiry())` (woken when new packets arrive!).
3. **Adaptive Stable-Link Backoff & `--no-oci` Discipline (`kernel/lan.rs`, `surfaces/cli/bridge.rs`):**
   - In `kernel/lan.rs`: keep 2 s polling during initial acquisition or link recovery, then back off smoothly (e.g., 2 s → 5 s → 15 s → 30 s) once the selected LAN link is stable across consecutive checks; reset to 2 s immediately on any interface change or explicit refresh signal!
   - In `surfaces/cli/bridge.rs`: skip spawning the 10 s container-bridge poller entirely when `--no-oci` is set!
4. **Flap-Resistant Readiness Hysteresis (`SustainedTracker` in `network/health.rs` / `kernel/intent.rs`):**
   - Wire `linqr_stream::SustainedTracker` (driven by Koi's `Clock` — zero `Instant::now()` inside the state machine!) so transient single-probe blips do not immediately trigger noisy `attention` alerts until a failure is sustained across the configured grace window (default e.g. 2 consecutive intervals / configurable in `HealthConfig`, keeping immediate single-probe `evidence` honesty intact!).
   - Verify with deterministic zero-sleep replay tests in `dst_simulation.rs` (single blip recovers without raising sustained attention; continuous outage raises sustained attention once and resets on recovery).

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test dst_simulation
cargo test -p koi-daemon --test operational_independence
cargo test -p koi-daemon dropin
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `WP-K2.3` — TLS `:443` Single-Lookup Hot Path + Rotating Log File & `koi logs`

- **Wave / Lane / Tier:** W2 / C / Small
- **Depends On:** `Gate-K1` (`BLOCKED`)
- **Read First:**
  - `crates/koi/src/network/tls_front.rs`
  - `crates/koi/src/surfaces/logging.rs`
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs,serve.rs}`
- **Allowed to Edit / Create:**
  - `crates/koi/src/network/tls_front.rs`
  - `crates/koi/src/surfaces/logging.rs`
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs,serve.rs}`
  - `crates/koi/tests/tls_front_hotpath.rs` (new)
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi-wire/`, `crates/koi/tests/architecture_boundaries.rs`.

### Design Contract
1. **TLS `:443` Single-Lookup Zero-Alloc SNI Resolution (`network/tls_front.rs`):**
   - Replace the two separate `allows_h2(sni)` + `resolve(sni, peer)` calls (each taking `RwLock::read()` and allocating a lowercased `String`) with a single `resolve_target(sni: Option<&str>, peer_addr: SocketAddr) -> Option<ResolvedRoute>` (`upstream: SocketAddr`, `alpn_h2: bool`).
   - Normalize SNI into a stack-allocated `[u8; 253]` buffer (RFC 1035 max FQDN length) so valid hostnames incur **zero heap allocation** during lookup!
2. **Bounded Rotating Log File + `koi logs` (`surfaces/logging.rs`, `surfaces/cli/`):**
   - When `--data-dir <DIR>` is configured (including Windows Scheduled Task `SYSTEM` installs, OpenRC, runit, and FreeBSD!), tee structured logs (with existing secret redaction intact!) into a bounded rotating log file `<data_dir>/koi.log` (max 5 MiB active + 1 rotated `<data_dir>/koi.log.1`, private file permissions on Unix, opt-out via `--no-log-file`).
   - Add `koi logs [--tail <N>] [--follow] [--data-dir <DIR>]` CLI subcommand that reads `<data_dir>/koi.log` (auto-detecting the active platform machine/user data dir when `--data-dir` is omitted) and streams appended lines cleanly on `--follow` (using `linqr_fs::fs.file_signals`!).
   - Add unit tests verifying log rotation at size cap, secret redaction in the file sink (no token/secret/recovery words ever written), and zero-alloc SNI resolution parity (mixed case, trailing dot, loopback vs LAN, `loopback_only`, `alpn_h2`).

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test tls_front_hotpath
cargo test -p koi-daemon logging
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `Gate-K2` — Coordinator Wave 2 Audit
- **Owner:** Coordinator (High-tier model)
- **Depends On:** `WP-K2.1`..`WP-K2.3` all `NEEDS_REVIEW`
- **Checks:** Zero DDD boundary violations (`architecture_boundaries` 5/5), reboot-surviving JWT & ACME tests, scoped workload anti-spoofing tests, zero-idle timer verification, rotating log redaction tests, full `koi` tests + DST + strict Clippy `-D warnings`. Unlocks Wave 3.

---

# WAVE 3 — Universal 4-Tier App Companion Surface & `koi-wire` SDK

> **Blocked until `Gate-K2` is `DONE`.**

---

## `WP-K3.1` — Combined System+Koi CA Bundle, `koi env` & First-Class CLI Security Doors

- **Wave / Lane / Tier:** W3 / A / Mid
- **Depends On:** `Gate-K2` (`BLOCKED`)
- **Read First:**
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs}`
  - `crates/koi/src/surfaces/http/{certmesh.rs,identity.rs,acme.rs,ssh_ca.rs}`
  - `crates/koi/src/platform/mod.rs`
- **Allowed to Edit / Create:**
  - `crates/koi/src/platform/ca_bundle.rs` (new — gathers OS root CA bundle + appends Koi Web Root PEM safely with zero `unsafe`)
  - `crates/koi/src/platform/mod.rs`
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs,env.rs,companion.rs}` (new modules)
  - `crates/koi/src/surfaces/http/certmesh.rs` (optional `GET /v1/certmesh/ca-bundle` if clean)
  - `crates/koi/tests/companion_cli.rs` (new)
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi/tests/architecture_boundaries.rs`.

### Design Contract
1. **Combined System + Koi CA Bundle (`koi ca bundle [--out <PATH>]`):**
   - Solves the Python/curl/OpenSSL trap where `SSL_CERT_FILE=koi-root.crt` breaks public internet HTTPS!
   - Reads the host's native system root certificates (using standard OS paths on Linux/FreeBSD/macOS or `rustls-native-certs` if already in tree / clean PEM bundle assembly — check `Cargo.lock` first; zero banned crates and zero `unsafe`!) and appends the running Koi space's Web Root CA PEM into one valid PEM bundle (staging `<data_dir>/certs/ca-bundle.pem` atomically or writing to `--out <PATH>` / stdout).
   - Verify the resulting bundle parses cleanly with `rustls::pki_types::CertificateDer::pem_slice_iter` and contains BOTH system roots (when present) AND Koi's Web Root CA!
2. **`koi env [--format sh|pwsh|dotenv|json] [--resolve <SVC>=<VAR>]... [--svid <WORKLOAD>] [--aud <AUD>]`:**
   - Emits properly shell-escaped environment variable assignments (preventing shell injection on paths/values!):
     - `KOI_URL`, `KOI_MACHINE`, `KOI_SUFFIX`, `KOI_CA_BUNDLE` (pointing to the combined bundle when space trust is active), `NODE_EXTRA_CA_CERTS` (pointing to Koi Web Root PEM), `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`.
     - For each `--resolve <service>=<VAR>`: queries Koi for `<service>`, verifies `coverage` is available and a concrete URL/endpoint exists, and exports `<VAR>=<resolved_url>` — exiting non-zero with a clear diagnostic if the service is missing, ambiguous, or its provider coverage is unavailable!
     - When `--svid <workload>` is passed: calls `POST /v1/identity/jwt-svid` (requiring `--aud` or defaulting to `koi.<machine>.<suffix>`) and exports `KOI_JWT_SVID` + `KOI_JWKS_URL`.
3. **First-Class CLI Front Doors for Existing Koi Security Surfaces:**
   - `koi token mint <WORKLOAD> --aud <AUD> [--ttl 300] [--json]` → calls `POST /v1/identity/jwt-svid`.
   - `koi token create-workload --owner <OWNER> [--ttl <SECS>]` → calls `POST /v1/workloads/tokens` (prints token once cleanly).
   - `koi cert issue <NAME> --out <DIR> [--short-lived]` → drives Koi's loopback ACME v2 endpoint end-to-end and writes `<DIR>/<name>.crt` (full chain) and `<DIR>/<name>.key` (`0600` on Unix) so Postgres, nginx, Envoy, MQTT, or any TLS server gets a valid `.internal` leaf cert in one command!
   - `koi ssh cert --user <PRINCIPAL> [--ttl 8h] [--pubkey <PATH>] [--out <PATH>]` → calls `POST /v1/certmesh/ssh/user-cert`.
4. Add `crates/koi/tests/companion_cli.rs` testing `koi env` across all 4 formats (`sh`, `pwsh`, `dotenv`, `json`) including special-character escaping, `--resolve` success & unavailable-coverage refusal, `koi token mint`, `koi cert issue` against live local ACME, and `koi ca bundle` PEM validation.

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test companion_cli
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `WP-K3.2` — `koi run` Zero-Code App Wrapper & `koi call` / `koi tunnel` over `KOI/2`

- **Wave / Lane / Tier:** W3 / B / Mid
- **Depends On:** `WP-K3.1`
- **Read First:**
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs,env.rs}`
  - `crates/koi/src/surfaces/mesh.rs`, `crates/koi/src/surfaces/mesh/{unix.rs,windows.rs}`
  - `docs/design/automatic-member-routes.md`
- **Allowed to Edit / Create:**
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs,run.rs,tunnel.rs}` (new modules)
  - `crates/koi/tests/companion_run.rs` (new)
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi/tests/architecture_boundaries.rs`.

### Design Contract
1. **`koi run <NAME> [--port <P> | --auto-port] [--health <PATH>] [--loopback-only] [--workload-token] [--no-koi-fallback] -- <CMD...>`:**
   - Zero-code wrapper for any local binary, dev server, or script:
     1. Resolves port (either explicit `--port` or ephemeral free loopback port via `TcpListener::bind("127.0.0.1:0")` if `--auto-port`).
     2. Injects `PORT`, `HOST=127.0.0.1`, `KOI_URL`, `KOI_SERVICE_NAME=<NAME>`, plus `KOI_PUBLIC_URL`, `KOI_MACHINE`, `KOI_SUFFIX`, and combined CA bundle env vars when Koi is reachable (if Koi is offline and `--no-koi-fallback` is not set, warns once on stderr and STILL runs the child cleanly — honoring `STACK-0001` D3 *"works alone, lights up together"*!).
     3. When `--workload-token` is set and Koi is online: mints an ephemeral scoped workload token for `owner = <NAME>` into a private temp file (`0600`), sets `KOI_TOKEN_FILE`, and deletes + revokes it on exit!
     4. Publishes a session offer (`PUT /v1/offers`) with optional HTTP health path, subscribes to `GET /v1/lifecycle` in the background to **automatically replay the offer if Koi restarts**, and cleanly withdraws the offer (empty `PUT /v1/offers`) when the child exits or receives `Ctrl+C` / `SIGTERM`, returning the child's exact exit code!
2. **`koi call <TARGET> [PATH] [-X METHOD] [-d BODY] [-H HEADER]` & `koi tunnel <TARGET> --listen 127.0.0.1:<PORT>`:**
   - Lets ANY language, browser, or shell script invoke a verified `KOI/2` Certmesh member endpoint without implementing Unix/Windows IPC framing:
     - Resolves `<TARGET>` (exact FQDN or `<prefix>.<machine>` / service name) against Koi's verified peer inventory (`machine_key_id` + `fqdn` — never trusting raw DNS alone!).
     - Opens Koi's local `KOI/2` IPC socket/pipe, completes `KOI/2 connect <fqdn> <target_id>` + exact `READY` ACK, and either sends one HTTP/1.1 request (`koi call`) or proxies inbound loopback TCP connections (`koi tunnel`, one fresh `KOI/2` stream per TCP connection, closing cleanly on revocation/EOF and NEVER falling back to unverified HTTP!).
3. Add `crates/koi/tests/companion_run.rs` testing:
   - `koi run` starts a child process with injected `PORT` + `KOI_*` env vars, publishes the offer to a live local Koi daemon, replays the offer after simulated daemon restart, withdraws the offer on child exit, and propagates the child's exit code.
   - `koi run` still executes the child cleanly when Koi is unreachable (D3 fallback).
   - `koi call` / `koi tunnel` argument & target resolution validation + mock `KOI/2` handshake framing test.

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test companion_run
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `WP-K3.3` — `GET /v1/peers/{prefix}`, Federated `koi ask --mesh` & `koi-wire` Companion SDK (`OfferSession`, `member`, `jwt`)

- **Wave / Lane / Tier:** W3 / C / Mid
- **Depends On:** `Gate-K2` (`BLOCKED`)
- **Read First:**
  - `crates/koi-wire/Cargo.toml`, `crates/koi-wire/src/{lib.rs,client.rs}`, `crates/koi-wire/examples/member_service.rs`
  - `crates/koi/src/surfaces/http/{mod.rs,routes.rs,certmesh.rs}`
  - `crates/koi/src/surfaces/mesh/{unix.rs,windows.rs}`
  - `E:\repo\github\sylin-org\LinqR\adapters\linqr-wire\src\federated.rs` (read-only API reference)
- **Allowed to Edit / Create:**
  - `crates/koi-wire/Cargo.toml` (keep `--no-default-features` 100% pure — new helpers strictly under `client` or opt-in features!)
  - `crates/koi-wire/src/{lib.rs,client.rs,peers.rs,session.rs,member.rs,jwt.rs}` (new modules)
  - `crates/koi-wire/tests/{session.rs,member.rs,jwt.rs}` (new)
  - `crates/koi/src/surfaces/http/{peers.rs,mod.rs}` (new `GET /v1/peers/{prefix}` handler)
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs}` (for `koi ask --mesh`)
  - `crates/koi/tests/peers_and_federated.rs` (new)
- **Do NOT Touch:** `crates/koi-roster/`, `crates/koi/tests/architecture_boundaries.rs`.

### Design Contract
1. **Single-Call Verified Peer View (`GET /v1/peers/{prefix}`):**
   - Joins Koi's warm `machines`, `mesh_routes`, `offers`, `endpoints`, and `evidence` in one read-only handler returning `PeersResponse { prefix, local_machine, suffix, roster_stale, coverage, peers: Vec<MeshPeerRow> }` where each `MeshPeerRow` carries:
     - `machine_key_id`, `machine_name`, `is_local`, `fqdn`, `https_url`, `endpoint_ready: Option<bool>`, `trust_state` (`verified` | `expired` | `revoked` | `unverified`), `member_callable: bool`.
   - Enforces caller role visibility (`PondReadOnly` sees no private/loopback-only routes or internal sockets).
   - Expose `KoiClient::mesh_peers(&self, prefix: &str) -> Result<PeersResponse, ClientError>` in `koi-wire`!
2. **Federated `koi ask --mesh <SOURCE> [QUERY...]`:**
   - Queries the local daemon + each joined, callable peer in the space (with bounded concurrency & per-peer timeout), merges all `WireResponse` answers via `linqr_wire::federated::{merge_responses, strip_fields}` (supporting rows, `count`, `exists`, `groupby`, `aggregate` `count`/`sum`/`min`/`max`), and returns both merged results and explicit per-peer failures (honest partial-failure reporting, never silently dropping failed peers!).
3. **Reusable Native Companion Primitives in `koi-wire` (Strictly Behind `client` / Opt-In Features!):**
   - **`koi_wire::OfferSession`** (`#[cfg(feature = "client")]`):
     - Driven by `KoiClient` + an owner name + a closure/snapshot producing `Vec<OfferSpec>` and optional readiness reports.
     - Automatically connects to `GET /v1/lifecycle`, detects `instance_id` restarts, replays `PUT /v1/offers` idempotently with bounded exponential backoff, sends periodic readiness heartbeats, silently stays quiet when Koi is offline (`STACK-0001` D3), and sends an empty `PUT /v1/offers` cleanup on graceful shutdown!
   - **`koi_wire::member`** (`#[cfg(feature = "client")]`, 100% `#![forbid(unsafe_code)]`):
     - Clean, audited `KOI/2` protocol helpers promoted from `examples/member_service.rs`:
       - `dial_member(fqdn, target_id)` (Unix root-verified `/var/run/koi-mesh.sock`; Windows `\\.\pipe\koi-mesh-v1` with optional custom pipe-opener hook so callers needing Win32 SID verification can plug in their opener while `koi-wire` stays 100% safe Rust!).
       - `MemberListener` (`bind_unix(prefix)` / Windows `KOI/2 accept <prefix>` replenishment pool) validating the 416-byte preface, exact FQDN, own target ID, and 64-hex caller ID before sending `READY KOI/2 member ...`!
   - **`koi_wire::jwt`** (opt-in feature `jwt` using `aws-lc-rs` + `base64` — OR pure JWKS/ES256 verifier strictly behind `jwt` feature so `--no-default-features` and default `client` stay lean!):
     - Fetches & caches `/.well-known/jwks.json`, verifies `ES256` signature, `exp`/`nbf` with small skew tolerance, required `aud`, and returns typed `VerifiedSvid { sub, iss, machine, workload: Option<String>, machine_key_id: Option<String>, exp }`.
4. Verify `cargo test -p koi-daemon --test architecture_boundaries` (especially `pure_crates_remain_runtime_free` on `koi-wire --no-default-features`!) passes 100% green!

### Verification Commands
```powershell
cargo test -p koi-wire --no-default-features
cargo test -p koi-wire --all-features
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test peers_and_federated
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `Gate-K3` — Coordinator Wave 3 Audit
- **Owner:** Coordinator (High-tier model)
- **Depends On:** `WP-K3.1`..`WP-K3.3` all `NEEDS_REVIEW`
- **Checks:** Pure `koi-wire --no-default-features`, neutral vocabulary scan (`0` consumer names in `crates/`), end-to-end verification of `koi ca bundle`, `koi env`, `koi run`, `koi call`/`tunnel`, `GET /v1/peers/{prefix}`, `koi ask --mesh`, `OfferSession` restart replay, `koi-wire::member` framing, and `koi-wire::jwt` verification. Unlocks Wave 4.

---

# WAVE 4 — Documentation, OpenAPI v1 & Conformance Sync

> **Blocked until `Gate-K3` is `DONE`.**

---

## `WP-K4.1` — App Env Contract Spec, Guides, OpenAPI `v1` & Conformance Sync

- **Wave / Lane / Tier:** W4 / A / Small
- **Depends On:** `Gate-K3` (`BLOCKED`)
- **Read First:**
  - `README.md`, `docs/LOCAL-DEV.md`, `docs/GUIDE.md`, `docs/API.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY-FEATURES.md`
  - `crates/koi-wire/README.md`, `docs/spec/openapi-v1.yaml`
- **Allowed to Edit / Create:**
  - `docs/spec/app-env-contract.md` (new — canonical `KOI_URL`, `KOI_DISABLED`, `KOI_TOKEN_FILE`, `KOI_CA_BUNDLE`, `KOI_JWT_SVID`, `KOI_JWKS_URL`, `KOI_PUBLIC_URL` specification)
  - `README.md`, `docs/{LOCAL-DEV,GUIDE,API,ARCHITECTURE,SECURITY-FEATURES,MCP}.md`
  - `crates/koi-wire/README.md`
  - `docs/spec/openapi-v1.yaml` (document `GET /v1/peers/{prefix}`, `GET /v1/certmesh/ca-bundle`, `/v1/workloads/tokens`)
  - `docs/spec/conformance/*` (if needed)
- **Do NOT Touch:** Production `.rs` files in `crates/`, `../LinqR`.

### Deliverable
- Publish `docs/spec/app-env-contract.md` documenting the 4-tier progressive app integration ladder (Zero-Code `koi run`/`koi env`/`koi tunnel` → Declarative `routes.d`/env → Standard Protocols CA/JWKS/ACME/SSH → Native `koi-wire` `OfferSession`/`mesh_peers`/`member`).
- Update `LOCAL-DEV.md` to replace the single-root `SSL_CERT_FILE=./koi-root.crt` trap with the combined CA bundle (`koi ca bundle` / `koi env`).
- Sync `README.md`, `GUIDE.md`, `API.md`, `ARCHITECTURE.md`, `crates/koi-wire/README.md`, and `openapi-v1.yaml` with zero broken relative Markdown links, zero consumer names (`STACK-0001` D1), and clean human prose (no AI filler).

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test contract_conformance
cargo test -p koi-wire --doc
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `Gate-K4` — Coordinator Final Release Audit
- **Owner:** Coordinator (High-tier model)
- **Depends On:** `WP-K4.1` `NEEDS_REVIEW`
- **Checks:**
  1. `cargo fmt --all -- --check`
  2. `cargo test --workspace --locked` (including `architecture_boundaries`, `verify_grants`, `dst_simulation`, `contract_conformance`, `two_daemon_mesh`, `http_sse_e2e`, `persistence`, `workload_auth`, `companion_cli`, `companion_run`, `peers_and_federated`)
  3. `cargo test -p koi-wire --no-default-features --locked` & `cargo test -p koi-wire --all-features --locked`
  4. `cargo clippy --workspace --all-targets -- -D warnings`
  5. Release binary build (`cargo build --release -p koi-daemon -p koi-k8s --locked`)
  6. Mark `Gate-K4` `DONE` — ready to tag/commit Koi `2.1.0` and launch the follow-on downstream adoption epic!

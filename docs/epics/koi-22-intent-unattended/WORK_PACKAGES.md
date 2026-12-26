# Koi `2.2` Intent & Unattended Self-Healing — Work Packages

> Baseline: `E:\repo\github\sylin-org\koi` (`dev` @ `df9d75fb`).

---

## `WP-K22-1` — Intent-Aligned CLI Consolidation (4 Groups, Plain Language, Hidden Legacy Aliases)

- **Tier:** Mid
- **Read First:**
  - `crates/koi/src/surfaces/cli/{args.rs,mod.rs}`

### Design Contract
1. **Group `koi --help` around 4 clear user-intent headings** (using clap `next_help_heading` or clean custom help template so `koi --help` reads cleanly in 15 lines instead of 31 flat entries):
   - **Expose & Run:** `run`, `map`, `unmap`, `routes`, `env`
   - **Find & Connect:** `find`, `call`, `tunnel`, `ask`, `watch`
   - **Diagnose:** `status`, `doctor`, `explain`, `logs`
   - **Trust, Credentials & Service:** `trust`, `cert`, `ssh`, `auth`, `mcp`, `peer`, `install`, `uninstall`, `serve`, `launch`, `dns`, `udp`
2. **Consolidate split mechanism families into intent verbs** (while keeping EVERY old top-level command working identically via `#[command(hide = true)]` so zero existing scripts or tests break!):
   - `koi trust install [--user]` + `koi trust bundle [--out <PATH>]` *(hidden aliases: `trust-web-root`, `ca`)*
   - `koi cert issue <NAME> --out <DIR> [--short-lived]` + `koi cert sync ...` *(wired in `WP-K22-2`)* + `koi cert posture [--cbom]` *(hidden alias: `posture`)*
   - `koi ssh cert ...` + `koi ssh config [--user <U>] [--known-hosts-ca]` *(hidden alias: `ssh-config`)*
   - `koi auth mint ...` + `koi auth token <create|revoke|list>` + `koi auth totp ...` *(hidden aliases: `token`, `totp`)*
   - `koi mcp serve [--scope <S>]` + `koi mcp config [--client <C>] [--http]` *(hidden aliases: `mcp-serve`, `mcp-config`)*
   - `koi dns set <NAME> <TYPE> <VALUE> [--ttl <S>]` *(hidden alias: `dns-put`)*
   - `koi udp listen <PORT> [--bind <IP>] [--from <SRC>]` *(hidden alias: `listen-udp`)*
3. **Eliminate internal architecture jargon from top-level `--help` summaries:**
   - Replace *"ADR-049"*, *"SNI routes"*, *"Night-Garden Web UI"*, *"NDJSON occurrence stream"*, *"authenticated member IPC"* with plain human intent (e.g. *"Expose a local port at `https://<name>.<machine>.internal`"*, *"Call a service on a trusted peer"*, *"Install Koi as a background service"*, *"Open the Koi web UI"*).
4. **Tests:** Add `crates/koi/tests/cli_intent.rs` verifying:
   - `koi --help` displays the grouped intent headings, omits hidden legacy aliases, and contains zero leaked jargon (`ADR-049`, `SNI`, `Night-Garden`, `occurrence stream`).
   - Both new canonical subcommands AND every hidden legacy alias parse cleanly to the exact same action.

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test cli_intent
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `WP-K22-2` — Unattended Self-Healing (`koi cert sync` ARI Renewal + OS Drift Repair & `koi doctor --fix`)

- **Tier:** Mid
- **Depends On:** `WP-K22-1`
- **Read First:**
  - `crates/koi/src/surfaces/cli/{companion.rs,doctor.rs,args.rs,mod.rs}`
  - `crates/koi/src/certmesh/acme.rs`, `crates/koi/src/surfaces/http/acme.rs`
  - `crates/koi/src/surfaces/https/` (system trust & split-DNS hooks)
  - `crates/koi/src/platform/mod.rs`

### Design Contract
1. **ARI-Driven Zero-Touch Certificate Renewal (`koi cert sync <NAME> --out <DIR> [--short-lived] [--reload-cmd <CMD>] [--once]`):**
   - Computes the target `<DIR>/<name>.crt` and `<DIR>/<name>.key`.
   - If the cert is missing, invalid, mismatched with its key, or past/inside its RFC 9773 ARI renewal window (queried via `GET /v1/acme/renewalInfo/{cert_id}` against local Koi, with expiry fallback if ARI is unavailable), issues a fresh cert via the existing loopback ACME flow (`companion::issue`), writes `<name>.key` and `<name>.crt` atomically, and—ONLY when the cert changed—executes `--reload-cmd` (if provided, logging exit status cleanly without failing the daemon loop).
   - With `--once`: performs one check/renew cycle and exits `0`. Without `--once`: sleeps cleanly until the next ARI renewal window (bounded between e.g. 60 s and 6 h, waking cleanly on `Ctrl+C`/`SIGTERM`) with zero busy-polling!
   - Add integration test in `crates/koi/tests/companion_cli.rs` (or `cert_sync.rs`): issues initial cert, confirms second `--once` run is a no-op (does NOT invoke `--reload-cmd`), then simulates ARI immediate-renewal window and verifies rotation + `--reload-cmd` execution!
2. **OS Trust & Split-DNS Drift Repair (`koi doctor --fix` + periodic daemon self-heal):**
   - Add `--fix` flag to `koi doctor`:
     - When `https_trust` detects missing Web Root trust or missing/drifted split-DNS configuration on an active space, `--fix` invokes the existing local OS trust/split-DNS reconcile path (via platform adapter or daemon HTTP reconcile endpoint) when elevated, or prints the exact single remediation command when unprivileged—re-checking afterwards and reporting what was repaired!
   - In the HTTPS coordinator (when `--auto-system-trust` is active on a whole-machine daemon): add a quiet, low-frequency drift-check hook (e.g. triggered on LAN link-change events and a 6-hour timer, zero per-second wakeups!) that verifies split-DNS / hosts fence presence and re-applies cleanly if an OS update cleared it, logging a single structured info/warn record.
   - Add unit/integration tests covering `doctor --fix` healthy no-op, unprivileged guidance, and drift-reconcile idempotency.

### Verification Commands
```powershell
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test companion_cli
cargo test -p koi-daemon doctor
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `WP-K22-3` — Fast Windows `KOI/2` Pipe Verification (Kill Per-Connection `powershell.exe`) + Docs Sync

- **Tier:** Mid
- **Depends On:** `WP-K22-2`
- **Read First:**
  - `crates/koi-wire/Cargo.toml`, `crates/koi-wire/src/member/ipc.rs`
  - `README.md`, `docs/GUIDE.md`, `docs/LOCAL-DEV.md`, `docs/spec/app-env-contract.md`

### Design Contract
1. **Eliminate per-connection `powershell.exe` spawn on Windows in `crates/koi-wire/src/member/ipc.rs`:**
   - Currently `open()` on Windows spawns `powershell.exe` + `Get-CimInstance Win32_Process` on EVERY pipe connection (~200 ms latency, WMI/EDR fragility).
   - Replace per-connection PowerShell spawning while keeping `koi-wire` **100% `#![forbid(unsafe_code)]`**, **zero banned crates**, and **`koi-wire --no-default-features` 100% runtime-free**:
     - First check if a safe, audited Windows process/SID helper or safe `interprocess` / `std` approach avoids PowerShell completely.
     - If OS-level owner-SID lookup without `unsafe` still requires a one-time external verification per daemon instance, bind verification to `(server_pid, process_creation_time_or_verified_handle)` in a short-TTL bounded process cache (invalidated immediately if `server_process_id()` changes or fails) OR use a direct zero-PowerShell native helper (e.g. `whoami`/safe Win32 wrapper crate if `#![forbid(unsafe_code)]` compatible), ensuring steady-state `KOI/2` dialing and `MemberListener` pool replenishment perform **0 subprocess spawns per connection** while still refusing spoofed/reused PIDs!
   - Add focused unit tests verifying PID change invalidation, spoofed-PID rejection, and zero repeated verification probes for an unchanged verified daemon PID.
2. **Documentation Sync:**
   - Update `README.md`, `docs/GUIDE.md`, `docs/LOCAL-DEV.md`, `docs/SECURITY-FEATURES.md`, and `docs/spec/app-env-contract.md` to lead with the new intent-aligned CLI commands (`koi trust`, `koi cert sync`, `koi ssh`, `koi auth`, `koi mcp`, `koi doctor --fix`) and concise human prose (zero broken relative Markdown links, zero consumer names per `STACK-0001` D1).

### Verification Commands
```powershell
cargo fmt --all -- --check
cargo test -p koi-wire --no-default-features
cargo test -p koi-wire --all-features
cargo test -p koi-daemon --test architecture_boundaries
cargo test -p koi-daemon --test verify_grants
cargo test -p koi-daemon --test contract_conformance
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

---

## `Gate-K22-1` — Coordinator Audit
- **Checks:** Grouped `koi --help` audit, hidden alias backward compat, `koi cert sync` ARI rotation test, `koi doctor --fix` & drift self-heal, Windows pipe auth audit, `architecture_boundaries` 5/5, `verify_grants` 5/5, `koi-wire --no-default-features`, full workspace + strict Clippy 0 warnings.

# Koi — Agent Continuation & Handover Guide

**Updated:** 2026-12-21 (late evening)
**Repository:** `e:\repo\github\sylin-org\koi`
**Active Branch:** `dev` at `6f0ad69b` (`46` commits ahead of `origin/dev`, **local only — DO NOT `git push` without explicit user instruction**)
**Toolchain Verified On:** Windows 11 (`x86_64`), `rustc 1.100.1` (Edition 2024), `cargo 1.100.1`, Python `3.14.7`, `linqr 0.2.0-rc.2`

---

## 1. Where Things Stand Right Now

Koi is a clean, ground-up Rust DDD modular monolith (`0.1.0-dev.0`) that turns local network reality (mDNS, Docker/Podman containers, Kubernetes bridges, local DNS, readiness probes, shared host UDP sockets, and post-quantum Certmesh machine identity) into warm in-memory `linqr` fact tables and portless, browser-trusted local HTTPS (`https://<prefix>.<machine>.internal`).

### Repository & Test Baseline
- **Workspace tests:** **105 passed, 0 failed, 1 ignored** (`live_docker_container_sees_host_koi_streams_udp_and_routes_both_modes` requires live Docker + host Koi).
- **Quality gates:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `node --check assets/ui/shared.js assets/ui/operator.js` all pass with zero warnings.
- **Readiness performance baseline (`docs/analysis/2026-12-21/readiness_bench.py`, release):**
  - `10` endpoints: `0.085–0.141 ms` | `100`: `6.21–10.11 ms` | `250`: `46.97–56.47 ms` | `500`: `174.1–194.1 ms` | `1,000`: `686.6–786.4 ms` | idle revision delta: **`0`**.
  - HTTP readiness batching (`POST /v1/evidence/readiness/batch`): `64` endpoints in `1.28 ms` (**400×** faster than 64 individual POSTs); `256` endpoints in `3.48 ms` (**549×** faster).
- **Untracked artifacts to preserve:** `docs/analysis/2026-12-21/` is an independent peer assessment directory (referenced by `README.md`). **Never delete or overwrite it.** Our follow-up report is tracked at `docs/analysis/2026-12-21-operational-integrity/README.md`.
- **Archived PoC branches:** All prior PoC implementations were cleanly archived under `poc/*` tags/branches (see `docs/HARVEST.md`).

### Live Lab Fleet State (All 8 Reachable Hosts Running `6f0ad69b`)
Every reachable machine across **3 OS kernels / 7 OS families** is upgraded to `6f0ad69b`, converged at `machines=12 links=11 attn=0`, and serving portless trusted HTTPS (`HTTP 200` from Windows 11):

| Host | IP | OS / Family | Adapter ID | Service Manager | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `LEO-DESKTOP-01` | local | Windows 11 | `windows` | Task Scheduler (`Koi`) | Primary keeper + `s2.leo-desktop-01.internal -> 127.0.0.1:7722` |
| `stone-obsidian-summit` | `192.168.1.195` | Debian Linux | `linux-default` | `systemd` (`koi.service`) | Co-keeper (`stone` user) |
| `stone-quartz-fen` | `192.168.1.168` | Debian Linux | `linux-default` | `systemd` (`koi.service`) | No `curl` installed; use `/usr/local/bin/koi status` |
| `test-popos` | `192.168.1.201` | Pop!_OS 24.04 | `linux-default` | `systemd` (`koi.service`) | `test` user |
| `test-cachyos` | `192.168.1.109` | CachyOS / Arch | `linux-default` | `systemd` (`koi.service`) | `test` user (`fish` default shell — wrap POSIX commands in `sh -c '...'`!) |
| `test-bluefin` | `192.168.1.95` | Bluefin 44 (OSTree) | `linux-immutable` | `systemd` (`koi.service`) | **SELinux Enforcing** — always run `restorecon -F /usr/local/bin/koi` after replacing binary! |
| `test-alpine` | `192.168.1.221` | Alpine 3.21 (musl) | `linux-openrc` | OpenRC (`/etc/init.d/koi`) | Also serves as our **universal static Linux musl build host** (`~/koi-dogfood`) |
| `test-freebsd` | `192.168.1.242` | FreeBSD 15.2-RELEASE | `freebsd` | `rc.d` (`/usr/local/etc/rc.d/koi`) | Native FreeBSD build host (`~/koi-src`, Intel J5005) |

*(4 offline `stone-*` entries remain in the signed roster with `no_address`; two additional test VMs — Void Linux `runit` at `192.168.1.82` and NixOS at `192.168.1.167` — have SSH entries in `~/.ssh/config` for future odd-OS testing when powered on.)*

---

## 2. Architectural Discipline & Non-Negotiable Laws

Read these authoritative records before changing structure:
- `docs/ARCHITECTURE.md` — 4-crate workspace, 6 bounded contexts, `linqr` fact spine.
- `docs/adr/048-certmesh-signed-roster.md` — Post-quantum ML-DSA-65 roster, 24-word recovery, 4-state peer links.
- `docs/adr/049-koi-runs-only-as-a-service.md` — Progressive privilege; Certmesh strictly elevated/service-only.
- `docs/adr/STACK-0001-sylin-stack-canon.md` — Interop with other Sylin apps (only via versioned API, never embedded).
- `docs/design/visual-dictionary.md` — Sylin UI language (aligned with sibling repo `../ghostlight`).

### Hard Invariants
1. **Zero `unsafe` Rust:** Workspace-wide `unsafe_code = "forbid"` in root `Cargo.toml`. Never weaken this.
2. **Strict Bounded-Context Isolation (`tests/architecture_boundaries.rs`):**
   - `koi-roster` is pure sans-I/O: **never** add `tokio`, `axum`, `hyper`, or `reqwest`.
   - `koi-wire` is a thin wire + client crate: **never** add `axum` or server dependencies.
   - `koi-k8s` stays completely external to `crates/koi` (talks only over Koi's public HTTP API).
   - Inside `crates/koi/src/`: `kernel`, `network`, `certmesh`, `workloads`, and `platform` **never import one another sideways**. Cross-domain orchestration lives exclusively in `surfaces` (composition root) and `kernel` fact tables/watches.
3. **Greenfield / Zero-Tech-Debt Mandate:** Leo explicitly prefers clean ablation over legacy shims or compatibility layers. If an abstraction is misaligned, replace it cleanly rather than stacking workarounds.
4. **Transactional Durable State (`StateDir`):**
   - All durable files (`certmesh.journal.json`, `routes.json`, `dns_records.json`, `views.json`) use versioned, SHA-256 checksummed envelopes written via unpredictable temp file + `sync_all()` + atomic replace, and **fail closed** on corruption or future schema versions.
   - Mutations MUST serialize under a mutation lock (`mutation_lock` → `committed` lock hierarchy), persist to disk **before** mutating authoritative in-memory state or advancing revisions, and run inside `tokio::task::spawn_blocking` from Axum handlers so async workers never block and client disconnects cannot half-commit.
   - Validation failures return HTTP `400`; persistence I/O failures return HTTP `500`.
   - Omitting `--data-dir` is intentional **ephemeral mode** (in-memory only).
5. **Say Only What the Evidence Supports:**
   - Never collapse advertisement, configured route, listening TLS, configured DNS, local upstream probe health, and remote client reachability into one claim.
   - Never substitute a healthy sibling endpoint when explaining a specific `endpoint_id`.
   - Never guess service identity from display names in Rust or JS (`IngressRouteRow` and `MeshRouteRow` carry authoritative `service_id` / `endpoint_id`).
   - Make multi-match display-name `explain` lookups explicitly ambiguous.
6. **Platform Adapter Model (`crates/koi/src/platform/`):**
   - Never scatter `if cfg!(...)` or distro string checks across core modules.
   - Level-0 OS adapters (`WindowsAdapter`, `LinuxDefaultAdapter`, `FreeBsdAdapter`, `MacOsAdapter`) + archetype overrides (`ImmutableLinuxAdapter`, `OpenRcLinuxAdapter`) that wrap `LinuxDefaultAdapter` and override *only* what genuinely differs.
7. **ADR-049 Rulings (Confirmed by Owner):**
   - **Certmesh runs ONLY when elevated / whole-machine service:** `certmesh_enabled = !no_certmesh && is_process_elevated()` in `cli.rs` (and all per-user `koi install` templates pass `--no-certmesh`).
   - **Friendly duplicate-start:** When `koi serve` encounters `AddrInUse` on `--bind`, it probes `/v1/status`; if a live Koi owns the port, interactive terminals open the existing UI (preferring trusted HTTPS) and exit `0`, while non-interactive supervisors/scripts exit non-zero with a clear diagnostic.
8. **Respect Host Safety:** Never modify `LEO-DESKTOP-01`'s active Koi service (`C:\ProgramData\Koi`, Scheduled Task `Koi`, Windows Firewall, NRPT, or certificate stores) unless the user explicitly asks to deploy/upgrade.

---

## 3. Standard Development & Verification Workflow

Run these checks before every commit:

```powershell
# 1. UI JavaScript syntax check (UI files live in assets/ui/, embedded via include_str!)
node --check assets/ui/shared.js && node --check assets/ui/operator.js

# 2. Formatting, full workspace tests, and strict Clippy
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets -- -D warnings

# 3. Release readiness scaling check (preserves original benchmark methodology)
python docs/analysis/2026-12-21/readiness_bench.py .
```

> **Note on `docs/analysis/2026-12-21/assessment_probe.py`:** After enforcing ADR-049 (`certmesh_enabled = !no_certmesh && is_process_elevated()`), running `assessment_probe.py` against `koi serve` requires an elevated/service session to exercise `/v1/certmesh/*` endpoints (its non-Certmesh generation/explain/MCP checks work unprivileged).

---

## 4. Build & Fleet Deploy How-To (All 3 OS Kernels)

### Step A — Create a Clean Source Archive from `HEAD`
```powershell
git archive --format=tar.gz -o "$env:TEMP\koi-head.tar.gz" HEAD
```

### Step B — Build All 3 Platform Binaries in Parallel

1. **Windows (`x86_64`, local):**
   ```powershell
   cargo build --release --locked --offline -p koi --bin koi
   # Output: .\target\release\koi.exe
   ```

2. **Universal Static-PIE Linux (`x86_64`, built on `test-alpine` / `192.168.1.221`):**
   One single `static-pie` musl binary runs on **every** `x86_64` Linux distro (Alpine, Debian, Ubuntu, Pop!_OS, CachyOS/Arch, Bluefin/Fedora) with zero glibc version mismatch:
   ```powershell
   scp "$env:TEMP\koi-head.tar.gz" test-03:/tmp/koi-head.tar.gz
   ssh test-03 'export PATH="$HOME/.cargo/bin:$PATH"; mkdir -p ~/koi-dogfood && cd ~/koi-dogfood && rm -rf crates assets docs Cargo.toml Cargo.lock && tar xzf /tmp/koi-head.tar.gz && cargo build --release --locked --target x86_64-unknown-linux-musl -p koi --bin koi'
   scp test-03:~/koi-dogfood/target/x86_64-unknown-linux-musl/release/koi "$env:TEMP\koi-linux-x86_64"
   ```
   *(Important: pass `--target x86_64-unknown-linux-musl`, NOT `RUSTFLAGS="-C target-feature=+crt-static"` — see Lessons Learned #3 below!)*

3. **FreeBSD (`amd64`, built natively on `test-freebsd` / `192.168.1.242`):**
   ```powershell
   scp "$env:TEMP\koi-head.tar.gz" test-freebsd:/tmp/koi-head.tar.gz
   ssh test-freebsd 'mkdir -p ~/koi-src && cd ~/koi-src && rm -rf crates assets docs Cargo.toml Cargo.lock && tar xzf /tmp/koi-head.tar.gz && cargo build --release --locked -p koi --bin koi'
   ```
   *(J5005 CPU: incremental rebuilds take ~10–19 min; launch asynchronously alongside Windows & Linux builds.)*

### Step C — Deploy to Each OS Family

- **Windows (`LEO-DESKTOP-01`, requires UAC elevation):**
  ```powershell
  $src = (Resolve-Path '.\target\release\koi.exe').Path
  $script = "schtasks /End /TN Koi; Start-Sleep -Milliseconds 800; Get-Process koi -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue; Start-Sleep -Milliseconds 400; Copy-Item -Force '$src' 'C:\Program Files\Koi\koi.exe'; schtasks /Run /TN Koi"
  Start-Process powershell -Verb RunAs -Wait -ArgumentList "-NoProfile -Command `"$script`""
  ```
- **Debian `stone-*` hosts (`stone_claude_ed25519`, passwordless `sudo`):**
  ```powershell
  $k = "$env:USERPROFILE\.ssh\stone_claude_ed25519"
  foreach ($ip in @('192.168.1.195', '192.168.1.168')) {
    scp -i $k "$env:TEMP\koi-linux-x86_64" "stone@${ip}:/tmp/koi-new"
    ssh -i $k "stone@${ip}" 'sudo systemctl stop koi && sudo install -m 0755 /tmp/koi-new /usr/local/bin/koi && rm -f /tmp/koi-new && sudo systemctl start koi && /usr/local/bin/koi status'
  }
  ```
- **Pop!_OS (`popos_claude_ed25519`), CachyOS (`test01_claude_ed25519`), Bluefin (`bluefin_claude_ed25519`):**
  - Wrap remote commands in `sh -c "..."` (especially on `test-cachyos`, whose default shell is `fish`).
  - On `test-bluefin`, **always** run `restorecon -F /usr/local/bin/koi` before `systemctl start koi` or SELinux blocks execution with `systemd 203/EXEC`.
- **Alpine (`test03_claude_ed25519`, OpenRC):**
  - Stop/install/start via `rc-service koi stop`, `install -m 0755 ... /usr/local/bin/koi`, `rc-service koi start`.
- **FreeBSD (`freebsd_claude_ed25519`, passwordless `doas`):**
  ```powershell
  ssh -i "$env:USERPROFILE\.ssh\freebsd_claude_ed25519" test@192.168.1.242 "doas service koi stop && doas install -m 0755 ~/koi-src/target/release/koi /usr/local/bin/koi && doas service koi start && service koi status"
  ```

### Step D — Fleet Verification Sweep
Verify all hosts report `machines=12 links=11 attn=0` via `/usr/local/bin/koi status`, and verify portless trusted HTTPS (`https://koi.<host>.internal/ui` → `HTTP 200`) from Windows 11.

---

## 5. Hard-Won Lessons Learned & Gotchas

1. **Rust 2024 reserves `gen`:** Never name a variable or field `gen`; always use `generation`.
2. **Tokio `watch::Sender` with 0 receivers:** Use `send_replace` or atomic `send_modify` (never `send`, which fails when no subscriber is attached; and `send_modify(|g| *g += 1)` avoids concurrent read-then-write races).
3. **Static Linux musl builds & proc-macros:** Setting global `RUSTFLAGS="-C target-feature=+crt-static"` on Alpine fails when compiling host proc-macros (`clap_derive`). Always use `cargo build --release --locked --target x86_64-unknown-linux-musl` instead — Cargo compiles proc-macros dynamically on the host and links the target `koi` binary cleanly as a universal `static-pie` ELF.
4. **Cross-platform persistence failure injection:** On Windows, `fs::rename` onto a locked file fails, whereas POSIX allows unlinking open files. For deterministic **cross-platform** failure-injection tests (Windows, Linux, macOS, FreeBSD), replace the target file (`routes.json`, `dns_records.json`, `views.json`) with a directory of the same name. Note: in `crates/koi/src/kernel/persist.rs`, the Windows staged rename fallback MUST check `target.is_file()` (not `target.exists()`), otherwise Windows would silently rename the obstructing directory to `.bak`.
5. **Per-table revision increments in `FactStore`:** `FactStore` increments `global_rev` once per published table (`evidence`, `endpoints`, `services`), so one batched readiness pass across 3 changed tables bumps `revision` by up to `3` (compared to `3 * N` for `N` individual calls). Also, `report_readiness_batch` MUST evict expired evidence in memory before applying incoming batch reports in the same lock acquisition, avoiding transient `ready=false` flips.
6. **FreeBSD `rc.d` + `daemon(8)`:** Always pass `-f` to `daemon(8)` (redirects stdio to `/dev/null` so SSH doesn't hang waiting on open FDs!) and create/chmod the pidfile `0644` in `prestart` so non-root `service koi status` works cleanly.
7. **Bluefin / Immutable Linux + SELinux:** `/usr` is read-only OSTree, while `/usr/local` symlinks to `../var/usrlocal` (writable). Always run `restorecon -F` on binaries, systemd units, CA anchors, and `resolved.conf.d` drop-ins when SELinux is enforcing.
8. **Alpine `doas` vs `sudo` & `fish` shell on CachyOS:** `doas` on `test-alpine` requires a TTY (`doas: a tty is required` over non-interactive SSH), whereas `sudo -S` works cleanly; on `test-cachyos`, default shell is `fish`, so avoid bash-only `&&` / `2>/dev/null` idioms without `sh -c '...'`.
9. **Zero-`reqwest` dependency discipline:** The workspace uses `hyper` + `hyper-util` + `http-body-util` (no `reqwest`). Keep integration tests using `KoiClient` or `hyper-util` so the dependency tree stays lean.
10. **Windows CRLF vs LF git warnings:** Files are tracked with LF line endings on Windows (`core.autocrlf=true`). Always run `cargo fmt --all` and avoid unnecessary whitespace churn.
11. **Token efficiency tip from Leo:** For well-scoped, self-contained coding tasks with small context loads, delegate cleanly to subagents (`Hydrogen High` or `inherit`) rather than pulling large files into the main context.

---

## 6. Recommended Next Priorities

Pick up from whichever priority Leo selects next:

1. **Odd-OS Expansion (when VMs are booted):**
   - **Void Linux (`runit` + `musl` + X11, `test-void` @ `192.168.1.82`):** Add a clean `RunitLinuxAdapter` archetype override wrapping `LinuxDefaultAdapter` (generating `/etc/sv/koi/run` + `sv` lifecycle, reusing the exact same static musl binary!).
   - **NixOS (`test-nixos` @ `192.168.1.167`):** Assess non-FHS `/nix/store` + declarative NixOS module / `systemd` behavior and document/adapt cleanly.
2. **Physical Disconnected-LAN Sign-Off:**
   - Execute the 10-step physical runbook in `docs/analysis/2026-12-21-operational-integrity/README.md` Section 6 on two real hosts (install → found → join → map → cross-host HTTPS → reboot both → replace app → unplug/replug → unmap + reboot → clean `koi uninstall --machine --apply --suffix internal` verifying unrelated host entries stay untouched).
3. **STACK-0001 Versioned Integration Contract:**
   - Publish a small, tracked OpenAPI 3.1 / JSON Schema specification covering the core runtime API (`/v1/status`, `/v1/offers`, `/v1/evidence/readiness`, `/v1/evidence/readiness/batch`, `/v1/query`, `/v1/watch`, `/v1/explain/{target}`, `/v1/routes`) with a contract validation test.
4. **Cross-Device Reachability Verification (UX Delight):**
   - Optional on-demand check from a peer Koi in the same space verifying that `https://<app>.<host>.<suffix>` is genuinely reachable from another device (upgrading `ClientReachability` in `shared.js` from *"Not independently verified from another device"* to an observed peer fact).
5. **macOS Hardware Verification & Release Packaging:**
   - Verify `MacOsAdapter` (`launchd`, System Keychain, `/etc/resolver/<suffix>`) on real macOS hardware, and set up release artifact builds when ready to cut a tagged pre-release or push `dev`.

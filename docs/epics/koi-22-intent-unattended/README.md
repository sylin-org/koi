# Koi `2.2` — Intent-Aligned CLI & Unattended Self-Healing Epic

> **Target Repo:** `E:\repo\github\sylin-org\koi` (branch `dev`, baseline `df9d75fb`)
> **Isolation Rule:** Do **NOT** modify `E:\repo\github\sylin-org\LinqR` or `E:\repo\github\sylin-org\s2`.

## Objective

Transform Koi from a 31-command developer/operator toolkit into an effortless, cognitively enjoyable, zero-babysitting local network daemon:
1. **Intent-aligned CLI:** Collapse 31 flat, jargon-heavy top-level commands into 4 clear user-intent groups with plain-English help—while keeping every legacy command working as a hidden alias so zero existing scripts break.
2. **Unattended self-healing:** Add ARI-driven `koi cert sync` (zero-touch certificate renewal + reload hook) and OS trust/split-DNS drift detection & repair (`koi doctor --fix` + periodic drift check).
3. **Fast, resilient Windows `KOI/2` pipe auth:** Eliminate the per-connection `powershell.exe` + WMI subprocess spawn in `koi-wire/src/member/ipc.rs` so Windows member IPC is fast, quiet, and reliable under unattended load.

## Non-Negotiable Invariants

1. **Automated architectural gates:** `cargo test -p koi-daemon --test architecture_boundaries` (all 5 tests) and `verify_grants` (all 5 tests) MUST pass 100% unchanged! Do NOT modify `crates/koi-roster/` or `crates/koi/tests/architecture_boundaries.rs`.
2. **Pure `koi-wire --no-default-features`:** Zero `tokio`/`hyper`/`axum`/`reqwest` dependencies when default features are disabled (`koi-wire --no-default-features` checked with `--locked --offline`).
3. **Zero `unsafe` & strict lints:** `#![forbid(unsafe_code)]`, zero `unwrap_used`, zero `await_holding_lock`, zero banned crates (`unsafe-libyaml`, `serde_yaml`, `openssl-sys`), neutral vocabulary (zero downstream consumer names in `crates/`).
4. **Backward compatibility:** Every existing CLI command (`trust-web-root`, `ca`, `ssh-config`, `mcp-serve`, `mcp-config`, `token`, `totp`, `posture`, `dns-put`, `listen-udp`) MUST continue to parse and behave identically as a hidden alias (`#[command(hide = true)]`).
5. **No commits or pushes:** Stop at `Gate-K22-1` for Coordinator audit.

## Sensible Leeway

Handle safe adjacent housekeeping (module wiring, `Cargo.toml`/`Cargo.lock`, test fixture updates, OpenAPI/doc links) without pausing and note it in `LEDGER.md`. Pause ONLY for genuine architectural, security, pure-crate, or upstream `LinqR` boundary questions.

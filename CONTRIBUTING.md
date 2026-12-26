# Contributing to Koi

Thank you for your interest in contributing to Koi. This guide covers build prerequisites, repository boundaries, and the local verification workflow.

## Branch workflow

Use `dev` as the default branch for all development, including fixes, documentation,
CI and release preparation. Start a short-lived branch from the current `dev` tip
and target `dev` when integrating the change.

```sh
git switch dev
git pull --ff-only origin dev
git switch -c feature/short-description
```

For a release, open a pull request from this repository's `dev` branch to `main`.
Wait for the source check and both CI jobs, then use a merge commit to preserve
history. Never commit or push directly to `main`. Send any corrections through
`dev` first. Return to `dev` for the next change.

## Build prerequisites

- Rust `1.92` or newer (Edition 2024, Cargo resolver `3`).
- A C/C++ compiler and CMake (required by `aws-lc-sys`; NASM is handled via `aws-lc-rs`'s `prebuilt-nasm` feature).
- Node.js (optional, used to syntax-check the vanilla JS files under `crates/koi/assets/ui/`).

## Workspace layout

- `crates/koi`: Modular monolith daemon and CLI (`kernel`, `network`, `certmesh`, `workloads`, `platform`, `surfaces`).
- `crates/koi-wire`: Versioned wire DTOs, `linqr-wire` contracts, and optional async `KoiClient` (feature `client`, enabled by default; disable with `default-features = false` for zero `tokio`/`hyper` dependencies).
- `crates/koi-roster`: Pure sans-I/O ADR-048 cryptography, ML-DSA-65 roster validation, 24-word recovery, and 4-state peer link machine.
- `crates/koi-k8s`: Optional stateless Kubernetes `Service` and `EndpointSlice` bridge talking to Koi over HTTP.
- `crates/koi/assets/ui/`: Embedded vanilla JavaScript and CSS for the Night-Garden and Pond web UIs (no bundler or npm install required).

## Architectural invariants

These rules are enforced by tests and reviewed on every change:

1. Zero `unsafe` Rust: Root `Cargo.toml` sets `unsafe_code = "forbid"` across the workspace.
2. Bounded-context isolation (`crates/koi/tests/architecture_boundaries.rs`):
   - `koi-roster` must stay free of `tokio`, `axum`, `hyper`, and `reqwest`.
   - `koi-wire` must stay free of `axum` and server dependencies (and free of `tokio`/`hyper` when `default-features = false`).
   - `koi-k8s` stays outside `crates/koi` and communicates only over Koi's HTTP API.
   - Inside `crates/koi/src/`, `kernel`, `network`, `certmesh`, `workloads`, and `platform` never import one another sideways. Cross-domain coordination lives in `surfaces` and `kernel` fact tables/watches.
3. Layering discipline ([STACK-0001](docs/adr/STACK-0001-sylin-stack-canon.md) D1): Koi is a standalone substrate and never names or special-cases downstream consumer products in code, defaults, or docs.
4. Transactional durable state (`StateDir`): Durable files (`certmesh.journal.json`, `routes.json`, `dns_records.json`, `views.json`) write versioned SHA-256 envelopes via temp file, `sync_all()`, and atomic replace, failing closed on corruption or future schema versions. Persist before mutating in-memory state or advancing revisions, and run disk I/O inside `tokio::task::spawn_blocking` from async handlers.
5. Platform adapters (`crates/koi/src/platform/`): Keep OS-specific behavior inside `PlatformAdapter` implementations so core domains stay free of `cfg!(...)` and distro checks.

## Local development workflow

### Running alongside an installed host daemon

To test changes without touching an already-installed host Koi service or its data directory, run an ephemeral foreground daemon on alternate ports:

```bash
cargo run -p koi-daemon -- serve \
  --bind 127.0.0.1:15641 \
  --peer-bind 127.0.0.1:15642 \
  --no-certmesh

# Point CLI commands at your dev daemon
cargo run -p koi-daemon -- --url http://127.0.0.1:15641 status
```

### Verification checklist

Run these checks before opening a pull request:

```bash
# Formatting
cargo fmt --all -- --check

# Strict Clippy across all crates and test targets
cargo clippy --workspace --all-targets -- -D warnings

# Full workspace test suite (unit, boundary laws, Certmesh 2.0 vectors, proptest, fuzz corpus, golden migration fixtures, doc examples, DST simulation, TCP/TLS/HTTP/SSE/MCP/K8s E2E, and rustdoc)
cargo test --workspace --locked

# Verify koi-wire compiles without async client dependencies
cargo check -p koi-wire --locked --no-default-features

# Verify rustdoc builds without warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Exercise reproducible release assembly and polyglot non-Rust conformance client
python3 -B packaging/test_release.py
cargo build --locked -p koi-daemon --bin koi
python3 -B tests/conformance/polyglot_client.py

# UI JavaScript syntax check and npm launcher tests
while IFS= read -r -d '' asset; do node --check "$asset" || exit 1; done < <(find crates/koi/assets/ui -name '*.js' -print0)
node --test tests/ui/*.test.cjs
node --test packaging/npm/test/launcher.test.js
```

### Optional browser gate

Use Node 22.4+ with built-in WebSocket and a system Chrome, Chromium or
Edge executable. Run as a normal user with the browser sandbox enabled.
No npm install, hosted account or running Koi is required.

```sh
cargo build --locked -p koi-daemon --bin koi
node tests/ui/browser-smoke.mjs
```

Set `CHROME_BIN` and `KOI_BIN` to absolute executable paths for custom
installs or build directories. The script uses a temporary browser profile,
loopback DevTools, disposable daemon state and OS-assigned loopback ports.
It starts Koi without Certmesh, system trust changes, OCI or multicast.
It checks all Operator and read-only Pond tabs at 390 and 360 pixels, then
repeats with Operator token protection. A pass requires strict CSP, loaded
modules and images, live SSE, a working masked unlock prompt and no console
errors, page exceptions, CSP violations, HTTP failures or horizontal overflow.
Keep this as a separate local gate until hosted browser runs are stable.

Optional live Docker integration test (requires a running Docker daemon and a running host Koi on `127.0.0.1:5641`):

```bash
cargo test -p koi --test container_integration -- --ignored --nocapture
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details on the bounded contexts, `linqr` fact tables, and testing suites.

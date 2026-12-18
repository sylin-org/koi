# Certmesh signed-roster evidence ledger (mainline)

This ledger records the evidence for each gate line and hostile case of the
[signed-roster plan](certmesh-signed-roster.md), which executes
[ADR-048](../adr/048-certmesh-signed-roster.md), as the build lands on
mainline. With the plan and `git log`, it says where the work stands.

- Branch: `claude/certmesh-roster-mainline`, cut from `dev` at `b722484`.
- The trial on `claude/certmesh-roster` (final commit `a3d0ab2`) keeps its own
  ledger in the same path on that branch. Its rows are evidence about the
  trial code. A row counts here only once it is run again on mainline.
- Host for every "passed here" row unless stated: Windows 11 Pro x64
  (10.0.26300), Rust 1.100.1, Python 3.14.7, Node 26.12.1.

Status words: **passed here** (evidence on this machine or in a container,
reproducible by the command shown), **open** (with what it needs),
**failed**, **not reached**.

## Baseline at `b722484`

The repository checks are the list in `CONTRIBUTING.md`, plus
`scripts/check-lean-embedded.sh`. Run at the base commit before any change:

| Check | Result |
| --- | --- |
| `cargo check --workspace --all-targets --locked` | passed |
| `cargo test --workspace --locked` | passed, 2,011 tests, 0 failed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | passed |
| `cargo fmt --all --check` | passed |
| `sh scripts/lint-surfaces.sh`, `sh scripts/check-doc-leaks.sh` | passed |

## The earlier Certmesh is deleted from code

The owner accepted ADR-048 with no back-compat: nothing migrates or detects
old state. This step removes the earlier Certmesh from every crate, client and
lab tool that used it, and deletes `crates/koi-certmesh`.

- Kept, because a later phase names it: the OS root install (`koi-trust`), the
  local name answers, the proxy and its TLS identity port, and ACME as its own
  crate, `koi-acme`, which nothing serves until Phase 7.
- The capability ladder keeps its `certmesh` rung, reported as disabled until
  the signed-roster build runs in the daemon. The UI's Certmesh destination
  says that this build does not found or join a mesh yet.
- The installer's port plan keeps its run of three ports. The second, 5642, is
  renamed from the mTLS port to Certmesh's peer port (`peer_port`,
  `KOI_PEER_PORT`), which the trial used. The installer reserves it but nothing
  serves on it yet. The firewall step for it is outside this step.
- Still to delete in their own commits: the Certmesh-only shared types in
  `koi-common` and `koi-crypto` with their consumers in DNS, health, proxy,
  runtime and composition, then the guides, references, scripts and CI jobs.

Checks on the result, run here:

| Check | Result |
| --- | --- |
| `cargo check --workspace --all-targets --locked` | passed |
| `cargo test --workspace --locked --no-fail-fast` | passed, 1,491 tests, 0 failed, 13 ignored. The drop from 2,011 is the deleted crate and the deleted tests of removed code. One earlier full run failed two tests, `koi-compose` `explicit_data_roots_isolate_every_composed_domain_repository` and `koi-dns` `contention_is_waiting_and_recovers_without_another_start`. Each passed three runs alone, the `koi-compose` library passed three runs, and the next full run passed. They look sensitive to load; the cause is not established. |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | passed |
| `cargo fmt --all --check` | passed |
| `sh scripts/lint-surfaces.sh`, `sh scripts/check-doc-leaks.sh`, `sh scripts/check-lean-embedded.sh` | passed |
| `node --test packages/ts/test` | passed, 5 tests |
| `python -m unittest discover -s packages/python/tests` (with `PYTHONPATH=packages/python/src`) | passed, 5 tests |
| `node --test crates/koi-serve/assets/ui-transport.test.mjs` | passed, 41 tests |

## The Certmesh-only shared types are deleted

The shared contracts and helpers that only the earlier Certmesh used go next:
`koi-common`'s ceremony, envelope, sealed, posture, peer and diagnosis modules,
the Certmesh snapshot and alias-feedback ports, its error codes and the mesh
identity on devices; `koi-crypto`'s auth, unlock slots, signing, key agreement
and CA key helpers; and their uses in DNS (Certmesh names and alias feedback),
health (certificate expiry from the roster), proxy, runtime (the
`koi.certmesh` label), composition, UI, embedded and CLI.

- Kept: the proxy's TLS identity port (its source is now named `supplied`),
  the ACME DNS resolver port, the vault, pinning, HMAC and TOTP.
- The vault's credential store keeps the name earlier releases used. It names
  storage, and an embedding application's vault key sealed under it must still
  be found.
- `koi-embedded`'s mDNS discovery returns service records; the posture hints
  it read from TXT are gone.

Checks on the result, run here:

| Check | Result |
| --- | --- |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | passed |
| `cargo test --workspace --locked --no-fail-fast` | passed, 1,369 tests, 0 failed, 12 ignored |
| `cargo fmt --all --check` | passed |
| `sh scripts/lint-surfaces.sh`, `sh scripts/check-doc-leaks.sh`, `sh scripts/check-lean-embedded.sh` | passed |

## The earlier Certmesh is deleted from documents, scripts and CI

The guides, tutorial, reference pages, cards and test vectors that described
the earlier Certmesh and the daemon's ACME are deleted, with the cross-host
container harness, the lab mesh scripts, the CI `cross-host` job and the
Certmesh sections of `tests/integration.ps1`. Living documents now say that
Certmesh is being rebuilt as ADR-048 describes and that this build does not
found or join a mesh. Ports 5642 and 5643 are documented as reserved. Records
of the past (ADRs, plans, prior art, assessments, UX proofs, prompts, launch
and fleet records) are kept as they were.

Checks on the result, run here:

| Check | Result |
| --- | --- |
| `sh scripts/lint-surfaces.sh`, `sh scripts/check-doc-leaks.sh` | passed |
| `node --test scripts/ci-scope.test.mjs` | passed, 6 tests |
| PowerShell's parser on `tests/integration.ps1` (not run) | 0 errors |
| `bash -n scripts/integration/pond-lan.sh` | passed |
| `pwsh scripts/AiDocDist.ps1 -Validate` | generated navigation resolves. Seven source references warn, all in kept records under `docs/launch` and `docs/ux` |

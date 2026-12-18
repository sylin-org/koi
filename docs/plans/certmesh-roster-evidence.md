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

## Phase 1: documents and verification

The trial's Phase 1 library comes over as `crates/koi-certmesh`, a domain
crate in edition 2024 with `unsafe_code` forbidden. It holds the documents
(`document`: frame, roster, stamp, request), the chain rules and their model
(`chain`), the co-signature (`cosign`), the words (`words`), the request and
invite (`request`), the machine-key certificate (`container`), the join
string (`join_string`) and, in tests only, the published vectors and the
test builders. Behaviour, tests and byte formats are the trial's; what
changed is what mainline forced: crate paths, `crate::client::Result`
(the crate's own `Fault` was already the error type of every ported module),
the vectors' path, and the system random source, which is now aws-lc-rs's
own instead of `getrandom`. Nothing of Phase 2 (`node`, `founding`,
`ceremony`, `join`, `authority`, `links`, `frame`, `messages`, `scale`,
`review_poc`) came over; `testkit` came over only as a test module.

- The public surface of `koi-certmesh` is provisional until Phase 2 uses it:
  the seven modules above, because the fuzz targets and the next phase read
  them. The crate is `publish = false` until it settles.
- Dependencies: `aws-lc-rs` 1.20 (ML-DSA-65, P-256, SHA-2, HKDF, HMAC,
  PBKDF2, random), new to the workspace's direct dependencies. It was in the
  lock at 1.19 for rustls and rcgen but never built; 1.20 is the version the
  trial ran. Its `prebuilt-nasm` feature lets Windows x64 build it without
  NASM, as rustls's own `aws_lc_rs` feature does. `x509-parser` and
  `zeroize` come from the workspace; `serde_json` is a test dependency. No
  koi crate: Phase 1 uses neither koi-common nor koi-crypto.
- The OS layer is `koi_crypto::private`, added beside what koi-crypto already
  has, which is unchanged: `seal`, `unseal`, `SEAL_STORE`,
  `private_folder`, `private_state_folder`, `write_private` and
  `check_private`. `write_private` writes through
  `koi_crypto::keys::write_secret_file` and then reads the file's access
  back. Windows seals with DPAPI and Linux with `systemd-creds`, as row 0.6
  chose. The module exists on Windows and Linux only; on macOS it is absent
  rather than wrong. The local listener did not come over.

### The mode field

ADR-048 section 7: a mesh is automatic unless an approval sets manual mode,
and the roster carries the setting. It is one `u8` in the roster's
operational section, the part approvals change, after the restored list and
before the join window: 0 automatic, 1 manual, any other value refused as
read with the fault `mode`. No mesh has existed, so this stays format
version 1: `docs/reference/certmesh-format.md` was edited in place (3.3, the
fault table and section 12), and nothing reads the format without the byte.
The field records the setting only; nothing in version 1 ties it to another
field, and what manual mode withholds is for Phases 4, 6 and 7. The vectors
were regenerated from the same fixed test seeds. Every valid proof vector
now records the `mode` it read, and six proof cases are new: an operator
roster that sets manual mode, a recovery roster that starts an epoch in
manual mode, an approval that returns that mesh to automatic, a mesh founded
in manual mode, and mode bytes 2 and 255 (`mode`).

### Runs

Host as above. Containers: Docker 29.7.2 with the `rust:slim` image
(rustc 1.100.1; nightly cargo 1.102.0 of 2026-12-11; cargo-fuzz 0.13.2) and
`rust:1.92-slim`, each with its own target volume.

| What | Command | Result |
| --- | --- | --- |
| The port is faithful | `cargo test -p koi-certmesh --locked` against the trial's own vectors file, before the mode field | passed here, 24 tests |
| Vectors regenerated | `KOI_WRITE_VECTORS=1 cargo test -p koi-certmesh --locked vectors::write_vectors` | written: 63 proofs, 6 stamps, 7 requests, 19 sequences, 7 freshness, 3 derivation, 6 words |
| Library tests | `cargo test -p koi-certmesh --locked` | passed here, 24 tests |
| Library tests on Linux | the same, in a container | passed in a container, 24 tests |
| Second verifier | `python -B tests/certmesh_second_verifier.py` (Python 3.14.7, standard library, with OpenSSL 3.5.7's command-line tool for ML-DSA-65 and P-256) | passed here, agreed 112 of 112, mode included |
| Second verifier notices a wrong vector | the same over a copy whose manual-mode case expects mode 0 and whose mode-2 case expects valid | both disagreements reported |
| Five properties | `chain::model::the_five_properties_hold_against_a_plain_model` | passed here. SplitMix64, seed `0x4b4f495f524f5354`, 48 histories: 3,455 offers, 682 adoptions, 3 restoring epoch starts, 22 rule-breaking rosters, 33 flood rosters, 35 cases with a replaced or retired recovery-level key, 27 of them split, 739 rosters |
| OS layer on Windows | `cargo test -p koi-crypto --locked private` | passed here, 4 tests: DPAPI wraps and opens throwaway test bytes, a private folder refuses an added Everyone entry, a private file is replaced and stays private, the SDDL reader |
| OS layer on Linux | the same in a container, as root after `systemd-creds setup` (`--include-ignored`) | passed in a container, 3 tests |
| Sealing as an unprivileged Linux account | the same test binary as an ordinary user in the container | the key store refused, so the test failed, as it must. Ordinary Linux runs skip the sealing test; whether Koi's own service account can seal is row 0.10's and Phase 3's question |
| MSRV | `cargo check --locked -p koi-certmesh -p koi-crypto --all-targets` with Rust 1.92 | passed in a container |
| Windows GNU | the same for `x86_64-pc-windows-gnu` with MinGW | passed in a container |
| Fuzz-on-change smoke | `FUZZ_SECONDS=20 bash scripts/certmesh-fuzz-on-change.sh 6b21b75`, every target changed | passed in a container: a 20-second smoke, not the five-minute bar. No crash, hang or allocation over 64 MiB. Corpus after merging: document 282, proof 107, cosign 30, words 119, container 204, join_string 151 |
| The script fails on a finding | a copy of the script with the memory limit at 1 MB, on `words` | exited 1, named the target and left the input in `fuzz/artifacts` |
| Architecture rules | `cargo test --locked -p koi-common --test architecture` | passed here, 17 tests |

The corpus was seeded from the vectors with `python -B
fuzz/seed_from_vectors.py` before the smoke run.

The repository checks on the result, run here. The worktree's own target
folder could not be written because its disk was full, so these ran with
`CARGO_TARGET_DIR` on another disk:

| Check | Result |
| --- | --- |
| `cargo check --workspace --all-targets --locked` | passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | passed |
| `cargo test --workspace --locked --no-fail-fast` | passed, 1,397 tests, 0 failed, 12 ignored, over 59 result lines. The 28 more than the last step are koi-certmesh's 24 and the private module's 4 |
| `cargo fmt --all --check` | passed |
| `sh scripts/lint-surfaces.sh`, `sh scripts/check-doc-leaks.sh`, `sh scripts/check-lean-embedded.sh` | passed |
| `node --test scripts/ci-scope.test.mjs` | passed, 6 tests |
| `cargo audit` | the same five advisories before and after this step (cookie, serde_json, url); none in a crate this step added |
| `bash scripts/check-publish-list.sh` | fails before and after this step on `koi-acme`; `koi-certmesh` is not published |

### Gate 1

- [x] Signatures are checked over the bytes received, never over a
      re-encoding: `chain::tests::signatures_cover_the_received_bytes`, and
      `published_vectors_hold` checks that each verified body is the one
      encoding of its value. Passed here.
- [x] The second verifier agrees on every vector: 112 of 112, above.
- [x] The five properties hold over generated cases that include
      recoveries, restores and replaced recovery keys, with generator and
      seed recorded: above. Passed here.
- [ ] Every reader a stranger or a member can reach has a fuzz target: the
      document, proof (with stamps and requests), cosign, words, container
      and join-string targets. Open: the peer port's message reader has no
      target until Phase 2 ports it. The CI job `certmesh-fuzz` runs the
      five-minute run on pull requests and keeps the corpus as an artifact;
      it has not run yet, so the short run with no crash, hang or
      over-limit allocation is not reached. Only the 20-second smoke above
      has run.
- [ ] A 250-member roster that restores every other member fits the frame
      limit, with size, verification time and recovery-level room recorded
      at 3, 25 and 250 members on the slowest matrix machine. Not reached:
      the trial's measurement (`scale`) was left for a later step, and the
      slowest matrix machine was not available here.
- [x] The format, the vectors and the limits are published under
      `docs/reference`: `certmesh-format.md` (limits in its section 10) and
      `certmesh-vectors.json`.

The release claim is a longer run: before a release, on the exact released
code, `scripts/certmesh-fuzz-on-change.sh --until-plateau 3600 --all` runs
each target until an hour passes with no new coverage. It has not been run.
The earlier bar of 24 CPU-hours is replaced by the owner's ruling and its
campaign is not resumed.

No disagreement between ADR-048 and the plan was found in the parts this
step used (ADR section 7, plan Phase 1 and Gate 1).

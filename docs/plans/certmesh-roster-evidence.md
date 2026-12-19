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

Reopened on 2026-12-18: the review of `be2b20a5` found that a stolen standby
could lock the words out, a flaw in the rules that Gate 1 had passed. The
lines below were run again on the revised rules; see "Gate 1 again" after
this list.

- [x] Signatures are checked over the bytes received, never over a
      re-encoding: `chain::tests::signatures_cover_the_received_bytes`, and
      `published_vectors_hold` checks that each verified body is the one
      encoding of its value. Passed here.
- [x] The library agrees with every vector:
      `vectors::published_vectors_hold`, mode included. Passed here. (The
      second verifier in Python was deleted by the owner's ruling.)
- [x] The five properties hold over generated cases that include
      recoveries, restores and replaced recovery keys, with generator and
      seed recorded: above. Passed here.
- [ ] Every reader a stranger or a member can reach has a fuzz target: the
      document, proof (with stamps and requests), cosign, container and
      join-string targets, and from Phase 2 the peer port's messages target
      (a 20-second smoke below). The words target was dropped by the owner's
      ruling: only an operator typing reaches that reader. Open: the CI job
      `certmesh-fuzz` runs the five-minute run on pull requests and on pushes
      to `dev` and `main` (every target on a new branch) and keeps the corpus
      as an artifact;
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

### Gate 1 again, after the 2026-12-18 revision

The finding: a proof holds at most 255 frames and nothing stopped a standby
from signing epoch start after epoch start, each anchored on the last. A
member that adopted the 254th could not be led by any roster of the words',
because no proof to it would fit. ADR-048 section 1 promised the opposite.

What changed (ADR-048, revision "a stolen standby and the top of the
number"; format 3.5 and sections 10 and 11):

- A standby starts an epoch only on one the recovery key started, or on the
  first roster (`standby-anchor`). `chain::Verified` carries `epoch_by`, the
  role that started its epoch, so the check reads what the proof already
  proved. `recover --standby` says so before asking for anything when the
  standby started the newest epoch.
- Every linked roster is numbered above its anchor and at most 2^32 above it
  (`number-range`). The first approved rule, "an epoch start is its anchor's
  number plus one", would have let a retry whose gathered view lacks the
  first attempt sign the same number again. The orchestrator ruled for the
  bound, on both kinds of linked roster; the owner may overrule. Recovery
  numbers an epoch start above its anchor and above any recorded attempt,
  root replacement stays within the step, and an operator approval on an
  epoch at the end of its step is refused with a message that says to recover.
- The plan gained hostile cases R21 (the standby twice) and R22 (a number
  far past its anchor).

| Line | Command | Result |
| --- | --- | --- |
| Signatures over the bytes received | `cargo test --locked -p koi-certmesh --lib chain::` | passed here, 15 tests |
| The library agrees with every vector | `KOI_WRITE_VECTORS=1 cargo test --locked -p koi-certmesh --lib vectors::write_vectors`, then `vectors::` | passed here. 72 proofs (65 before). The seven new: a standby on a standby's epoch is refused (`standby-anchor`) and the recovery key on it is accepted; an epoch start at its anchor's number is refused; at 2^32 past the anchor an epoch start and a roster within an epoch are accepted, and at 2^32 + 1 both are refused (`number-range`). Every earlier proof and every sequence kept its outcome; only the frames' randomized signatures changed |
| Five properties over generated cases | `chain::model::the_five_properties_hold_against_a_plain_model` | passed here. SplitMix64, seed `0x4b4f495f524f5354`, 48 histories: 3,595 offers, 670 adoptions, 6 restoring epoch starts, 85 rule-breaking rosters, 29 flood rosters, 25 cases with a replaced or retired recovery-level key, 22 of them split, 767 rosters. The model now states both rules and generates both faults: 3 standby starts on a standby's epoch and 69 rosters numbered out of range, each refused by the model and the library alike. The test fails if either count is zero |
| Library tests | `cargo test --locked -p koi-certmesh` | passed here, 140, 5 ignored. One run failed `recovery::tests::one_recovery_restores_every_machine_a_thief_removed_while_the_thief_keeps_signing` at its check that the history ends at the newest roster; it passed alone and in four runs of the module. In that test the thief keeps signing while the members are gathered, so a member's kept list can hold a roster newer than the one chosen as newest. Not caused by this change, which does not touch gathering; fixed with H3, where the newest is now the highest roster shown, kept rosters included |
| Lint | `cargo clippy --locked -p koi-certmesh -p koi-net --all-targets -- -D warnings` | passed here |

Not run again: the fuzz lines. The proof reader changed, so the proof
target's corpus was not re-run here; by the owner's rule fuzzing runs at the
wrap-up, and the Gate 1 fuzz line stays open. The 250-member line is
unchanged and open.

Gate 1 stays reopened through the review's fix set, which ends at
`758ccf7f`.
- Two fixes changed what recovery builds: M2, the removals an epoch start
  carries, and the low that dates a kept roster by its latest claim.
  Neither changed what a member checks.
- On `758ccf7f`, `cargo test --locked -p koi-certmesh` passed here, 150
  passed and 6 ignored. That run holds the three lines checked above: the
  chain tests, `vectors::published_vectors_hold` with no vector rewritten,
  and the five-property model.
- The fuzz and 250-member lines stay open.

## Phase 2: the core in `koi-certmesh`

The machine key, journal, link rules, machine state, mutual TLS by key, door,
knock, Joined links, catching up, keepers' stamps, verified peers and clock
handling, ported from the trial into `crates/koi-certmesh` and run in one
process with loopback TLS and an injected clock. Daemons, mDNS, HTTP and the
CLI are the next step, so every Gate 2 line below that needs daemons stays
open.

Changes from the trial:

- A broken rule's refusal ends with its own wait (`link.rs`, regression
  `link::tests::a_broken_rule_s_wait_ends_and_after_no_answer_the_peer_s_call_is_accepted`).
- A Joined link writes nothing more to a key the held roster stopped
  listing, not even in the moment before the link closes
  (`Trust::summary_for`, `Trust::shown_to`). The trial showed the removed
  machine the roster that removed it when the change raced the close;
  `links::tests::a_removal_reaches_every_joined_member_within_a_second_and_never_the_removed`
  failed on it under load here.
- Presence carries `answered`; the format is edited in version 2 in place
  because no mesh has run it. A newly listed key with no address is asked
  for at once (`Links::sync`).
- `rcgen` moves from 0.14.10 to 0.14.12: 0.14.10 panics loading an ML-DSA-65
  key.
- Not ported: `frame.rs` (only Phase 6 uses it), joining by request and its
  desk (Phase 4).

### Gate 2

- [ ] Stale machine catches up at its own first call: in-crate,
      `links::tests::a_listed_asker_is_shown_the_roster_that_lists_it` and
      `a_member_behind_catches_up_over_its_link`. Open: needs daemons.
- [ ] Removed machine Cut off with the count; one alone says so: in-crate,
      `node::tests::applications_follow_the_verified_peers_and_a_removed_machine_is_cut_off`
      ("Reached 2 members, and all 2 refuse this machine"). Open: needs daemons.
- [ ] Restart after a clean stop and a crash at any point, never lower:
      in-crate,
      `node::tests::a_restart_keeps_the_roster_the_checkpoint_and_every_removal_after_a_stop_or_a_crash`
      (every committed journal, each with a torn staging file beside it) and
      the lifecycle test (links rejoin with no step). Open: needs daemons.
- [ ] Largest state saves and restarts: in-crate,
      `node::tests::a_member_at_every_limit_saves_its_state_and_restarts_on_it`
      (ignored by default; run once here: 255 frames, 16,703,139 proof bytes,
      16,384 removals, 2,048 stamps, journal 38,097,051 of 39,366,737 bytes,
      42 s in a debug build). Open: needs a daemon.
- [x] The link table: `link::tests::every_cell_of_the_reference_table_holds`
      reads `docs/reference/certmesh-links.md` and checks all 36 cells.
- [ ] Settling: `link::tests::two_links_back_to_back_always_settle` (SplitMix64,
      seed `0x4c49_4e4b_5345_5454`, 400 cases) and
      `links::tests::calls_that_cross_and_a_peer_that_kept_an_old_connection_settle_on_one`.
      Open: needs daemons.
- [ ] Door full of strangers: in-crate, the links door tests and
      `links::tests::r12_malformed_and_oversized_input_from_strangers_is_dropped_at_the_door`.
      Open: needs daemons.
- [ ] Idle traffic counted: not measured. Open.
- [ ] 249 peers: not run. Open, for daemons.
- [ ] No roster bytes to an unnamed key in a capture: not captured. Open; the
      in-crate fix above is the code side.

Other evidence, in-crate: R1 `trust::tests::r1_an_old_roster_replayed_to_a_member_holding_a_newer_one_is_ignored`;
R2 `links::tests::r2_a_removed_machine_is_refused_at_once_by_a_member_that_saw_it_and_at_the_window_s_end_by_one_that_did_not`;
R11 `trust::tests::r11_a_future_stamp_a_clock_set_back_and_a_clock_far_ahead_are_refused_with_reasons`;
P9 `links::tests::a_member_no_one_can_call_joins_by_calling_and_the_others_say_so`;
lifecycle with tasks back to baseline
`node::tests::the_lifecycle_stays_bounded_and_returns_to_its_baseline`;
OpenSSL 3.5 interop (ignored by default) passed here.

### Checks

| Check | Result |
| --- | --- |
| `cargo test -p koi-certmesh --locked` | 88 passed, 0 failed, 3 ignored |
| ignored tests, run once | 3 passed (two OpenSSL interop, the largest state) |
| `cargo clippy -p koi-certmesh --all-targets --locked -- -D warnings` | passed |
| `cargo fmt --all --check` | passed |
| One journal save on Windows, mean of 20 of a small state, debug build | 30.0 ms through `write_secret_file`, which ran `icacls`; 2.8 ms through `write_private` in process, the access read back included |
| `FUZZ_SECONDS=20 sh scripts/certmesh-fuzz-on-change.sh --targets messages` | OK, 650,549 runs, corpus 73 to 223, peak 367 MB |

## Phase 2: the daemon, mDNS, HTTP and the UI

The core above is wired into the daemon through `koi-compose`
(`CertmeshRuntime` in `crates/koi-certmesh/src/runtime.rs`, opened in
`build_cores`). A daemon not given a mesh opens no peer port. Members find
addresses through Koi's own mDNS under a tag keyed by the pin
(`crates/koi-certmesh/src/mdns_tag.rs`, format section 13, label
`koi-certmesh/mdns-tag/v1\0`, four new `mdns_tags` vectors computed
independently with Python's `hmac` and checked by `published_vectors_hold`).
A provisional `/v1/certmesh` surface (status, peers, pin, offer; every
operation and the tag carry `x-koi-provisional: true`) and the
`certmesh.peers_changed` event serve applications and the UI's Certmesh
screen. Options: `--no-certmesh`, `--peer-port`, `--peer-bind`.

The daemon tests are `crates/koi/tests/certmesh_daemons.rs`: real `koi`
processes on loopback with OS-assigned ports, throwaway folders and every
other capability off, given a roster built in the test from keys it
generates. Reproduce with
`cargo test -p koi-net --locked --test certmesh_daemons -- --test-threads=1 --nocapture`
(add `--ignored --exact <name>` for an ignored one).

### Gate 2

- [x] Listed machines accept each other, an unlisted key is refused:
      `listed_machines_accept_each_other_and_an_unlisted_key_is_refused`.
      Passed here: three daemons Joined; an outsider holding the pin and
      calling A stays "asking", is shown no roster and is no one's peer.
- [x] An application asks for the verified peers and follows a removal
      without asking again:
      `a_removal_reaches_every_connected_member_within_a_second_and_the_removed_one_is_cut_off`
      follows B's `/v1/events`. Passed here.
- [x] A removal reaches every connected member within one second on a quiet
      LAN between the two named machines. **Passed on two real Linux
      machines on one LAN** (a Debian 13 keeper, systemd 257; a CachyOS
      follower, systemd 262; both installed machine-wide as `koi`, build
      `d7693b28`): 12.7 ms from the start of `koi certmesh approve` on the
      keeper to a datagram the follower's application sent when
      `certmesh.peers_changed` dropped the keeper, both ends timed on the
      keeper's clock. Kit: `scripts/lab/certmesh-lan-trial/trial.py` (hosts
      and addresses are settings; it restores both hosts). On loopback B's
      application heard it 20 ms after the offer.
- [x] P9: `p9_a_member_no_one_can_call_joins_by_calling_and_says_how_to_fix_it`
      (ignored by default, about 45 s; run once here). C listens on IPv6
      loopback only and calls over IPv4, a stand-in for a firewall: "2
      members cannot call this machine: it keeps its links by calling. If a
      firewall closes this machine's peer port to calls from the local
      network, open it". On Windows a refused loopback call takes about two
      seconds to fail, and a C call that joins while a member's call is in
      flight rightly proves nothing, so the test repeats C's return until
      both links say it: it needed two rounds here. A real firewall was not
      used.
- [x] Every address changes at once; members rejoin through mDNS within a
      minute; a capture shows no machine key. **Passed on the same two real
      Linux machines after a fix to koi-mdns** (build `a4cca0d5`, kit
      `scripts/lab/certmesh-lan-trial/trial.py`, 30 cycles): every cycle
      changed both peer ports together and restarted both services; 30 of
      30 rejoined, in 1.7–1.9 s. The capture on the keeper's LAN interface
      (2.8 MB, mDNS and every peer port used) held the advertisements under
      the day's tags and neither machine key, raw or hex. Removal in the
      same run: 12.9 ms; afterwards the follower says it is a member, alone,
      of roster 1 until its window ends.
      Before the fix, 2 of 14 cycles never rejoined (one watched for 195 s).
      With avahi as Koi's mDNS provider, Koi resolved an instance once and
      kept that answer: avahi does not report a known instance again when
      only its port changes (a restart inside the goodbye window), and the
      name stays the same across a restart (pin, key and day). Each address
      family's answer also replaced the whole record, so an IPv6-only answer
      won. The fix keeps a live avahi resolver per sighting and every
      address (`ServiceRecord.addresses`, IPv4 first in `ip`). Windows
      Bonjour has the same stale-port fault and is not fixed. The container
      kit `sh scripts/lab/certmesh-mdns.sh` was not run.
- [ ] A member that cannot reach the others accepts a removed machine until
      its window ends, refuses it afterwards, and learns of the removal at
      its first conversation. Not reached on daemons: daemons run on the
      wall clock and the default window, so the test needs a clock the test
      can move. In-crate R2 covers the rule.
- [x] A stale machine catches up at its own first call:
      `a_stale_machine_catches_up_at_its_own_first_call` (C comes back on a
      new port no member has). Passed here.
- [x] A removed machine reports Cut off with the count ("Reached 2 members,
      and all 2 refuse this machine", in the removal test); a machine that
      reaches nobody says so and stays a member
      (`a_machine_that_reaches_nobody_says_so_and_stays_a_member`: "A member,
      but alone: none of the other 2 members can be reached. It stays a
      member until its window ends"). Passed here.
- [ ] A restart keeps everything after a clean stop and after a crash at any
      point, never lower, and rejoins. Clean stop passed here
      (`a_restart_after_a_clean_stop_keeps_everything_and_rejoins`: roster,
      number, epoch, removed count, pin and key equal; links rejoin). Open
      for crashes: `a_member_killed_at_random_points_restarts_on_what_it_saved_and_rejoins`
      (ten kills racing a roster change) is written and runs at the gate.
- [ ] The largest state saves and restarts on a daemon. Not reached here;
      the in-crate run above stands.
- [x] The link table: unchanged from the core step above.
- [ ] Calls that cross, and a restart while the peer holds the old
      connection, settle. Open: `crossing_calls_and_a_restart_on_an_old_connection_settle_on_one`
      passed here for the restart half (B killed and back on the same peer
      port; both ends Joined and the Joined time only grows over three
      seconds). The daemons do not force two calls at the same moment, so
      the crossing half rests on the in-crate tests.
- [ ] A full door still lets a roster change cross within the one-second
      line and a member at a known address join; the unknown address's
      outcome recorded. Open: written,
      `a_full_door_does_not_stop_a_roster_change_or_a_member_at_a_known_address`
      (strangers from 127.0.0.10 to .17), runs at the gate; not run here.
- [ ] Idle traffic counted. Open: needs a capture or counters on the peer
      port; not built.
- [ ] One daemon holds links to 249 peers; memory, idle traffic, change
      time. Open: `one_daemon_holds_links_to_249_peers` (in-process peers,
      memory and change time printed) is written and runs at the gate. Idle
      traffic needs the capture above.
- [ ] No roster bytes to an unnamed key in a capture. Open: not written on
      mainline; the trial's `tests/certmesh_capture.py` is the model, and it
      needs tcpdump in a container.

Hostile case P10: `node::tests::p10_a_repeated_advertisement_from_another_address_disturbs_no_joined_link`
(a joined link stays on its connection while B's tag is repeated from a
dead address). Passed here. No fuzz target was added: the mDNS reader
compares an instance name for equality with tags it computed, and the
addresses come already parsed from the mDNS domain.

Not done, on purpose: the installer and the Windows firewall assessment do
not include the peer port (the install code was left alone), so a Windows
member needs a rule by hand; its status says so (P9). A per-user Koi binds
the peer port once given a mesh, so it cannot share 5642 with a
machine-wide Koi on the same host. Hints given through `POST /pin` are not
saved.

### Daemon test runs

Debug build, Windows host, `--test-threads=1`.

| Test | Result |
| --- | --- |
| six tests run by default | passed, about 70 s together |
| `p9_…` (ignored) | passed once, 45 s, two rounds |
| the kill loop, the full door, 249 peers, the lab and LAN kits (ignored) | not run: they run at the gate |

## Phase 3: founding and approval

Founding and approval run in the Koi service and are reached only through a
local socket. On Linux it is `/run/koi/certmesh.sock`, mode 0666, and the
peer's uid (SO_PEERCRED) decides each request: reads for any account,
changes for root only, so not for `koi` either (owner ruling c). On Windows
it is an AF_UNIX socket at `state/certmesh/authority/authority.sock`, in a
folder whose ACL admits SYSTEM, the service's SID and elevated
Administrators. `koi certmesh found | check-sheet | status | change |
approve | code enable | code end` talk to it. The words are made, shown and
checked in the command; the service never sees them. HTTP gains
`POST /v1/certmesh/prepare` (provisional, signs nothing) and MCP gains
`certmesh_status` and `certmesh_prepare`; nothing a token reaches approves.

Certmesh starts only in Koi running as the machine-wide service's account
(owner ruling under D1): `koi_compose::cores::certmesh_runs_as`, given the
account the process runs as (`NT SERVICE\koi` or Local System on Windows;
`koi` or root on Linux). Any other Koi holds Certmesh back: no state
folder, no machine key, no peer port, no local authority, no
advertisement, and status says Certmesh needs Koi installed for the whole
machine. There is no option to change it.

So the daemon tests run as root (the fallback account, and the only one
that changes the mesh on Linux) in a Linux container with systemd 257 as
its first process: `sh scripts/lab/certmesh-daemons.sh`
(every test once, the long ones included). On a developer's account they
are ignored, and the one test that runs shows the hold-back. Windows daemon
coverage is the owner's kit. The installed-service founding runs in the
same kind of container: `sh scripts/lab/certmesh-found.sh`.

New labels: the sealed operator key `koi-certmesh-operator-key-v1` and the
authenticator secret `koi-certmesh-approval-code-v1` (format section 14).
The code is RFC 6238 (HMAC-SHA-1, 30 s, 6 digits; RFC vectors in
`code::tests`). The co-signature reuses format section 7; a security key is a
software stand-in until row 0.4.

### Gate 3

- Founded with one command and the type-back. **Passed, Linux, in a
  container**: `scripts/lab/certmesh-found.sh` — `koi install` created `koi`
  (uid 996), the unit and the process run as it, `/var/lib/koi` is
  `koi 700`, `/run/koi` is `koi 755`, and `koi certmesh found --manual` as
  root founded with three words typed back; and
  `gate3_founding_with_the_type_back_the_sheet_check_and_no_words_left_behind`
  as `koi` (manual mode, then `change --mode automatic` refused at "no" and
  signed at "yes"). **Open on Windows**: the kit
  `scripts/lab/certmesh-windows-account.ps1`.
- The sheet check accepts the right words, refuses one wrong word and signs
  nothing. **Passed, Linux, in a container** (the founding test: one word
  changed is refused, the sheet matches, the roster number stays 0; the
  installed service matched too) and in-crate here:
  `founding::tests::the_sheet_check_accepts_the_right_words_and_refuses_one_wrong_word`.
- After founding, the words and the recovery key appear in no file, log or
  capture. **Passed, Linux, in a container**: the founding test scanned the
  daemon's folders, its debug-level log and what the commands printed after
  the sheet for every run of three words and the recovery key (PKCS#8 raw,
  hex, base64); the installed-service run scanned the state, runtime and
  config folders, `/tmp`, the whole journal and a tcpdump capture on every
  interface for runs of three words (not for the recovery key: that script
  has no Rust to derive it). The web authority is Phase 7.
- The service runs under D1's account, status names it, and no other
  service's account can approve or open the operator key. **Passed, Linux,
  in a container**: status `"account": "koi (uid 996)"`; an ordinary account
  and another system account are refused at the local authority. Since
  ruling d the key is sealed with the host key by the root command, and
  given a copy no account but root opens it, `koi` included: rerun of
  `scripts/lab/certmesh-found.sh` on systemd 257, `alice`, `other` and `koi`
  refused a change and each refused the key ("PermissionDenied"), root
  approved, the scan found no words (see also "The owner's account
  rulings" below). **Open on Windows**:
  `koi install` still registers Local System; the kit moves the service to
  `NT SERVICE\koi`, founds, and has a standard account try to approve. Row
  0.10 ran once by hand, joining rather than founding ("Row 0.10 on
  Windows", below): the virtual account ran the mesh and was refused the
  web root and the name rule, so Local System stays. The kit as written
  could not have run; it is fixed and not rerun.
- With a co-signature required, every member refuses a roster signed by the
  operator key alone. **Passed, Linux, in a container, with a software
  stand-in**, not a security key:
  `gate3_with_a_cosignature_required_members_refuse_the_operator_key_alone`.
  A refuses its own approval without the co-signature; the operator key
  unsealed from A's folder (as the same account) signs a mode change that B
  and C refuse; the same change co-signed is adopted (control).
- With a code required, an approval without a fresh code is refused, and so
  is a used code. **Passed, Linux, in a container**:
  `gate3_with_a_code_required_no_code_and_a_used_code_are_refused`. The
  adjacent step, the skew message and the wait after three wrong codes pass
  in-crate here: `code::tests::a_code_is_taken_once_skew_is_named_and_wrong_tries_wait`.
- Status says in plain words what protects the mesh and what can take it
  over. **Passed, Linux, in a container** (the founding test reads
  `protection`) and here on the screen: `crates/koi-ui/tests/certmesh.rs`.

Prove lines:

- R9. **Passed, Linux, in a container**:
  `r9_an_operator_signed_change_to_who_may_approve_is_refused`. The approval
  path has no authority field (an unknown field is refused, on the socket
  and on HTTP); a stolen operator key that adds an operator is refused by B,
  and the same key changing only the mode is adopted (control).
- An account without local administration cannot approve, and neither can an
  MCP client. **Passed, Linux, in a container** (the accounts above);
  Windows is the kit. For tokens: `gate3_http_prepares_and_nothing_with_a_token_approves`
  (Linux, in a container) and `koi-mcp` `no_tool_founds_or_approves_a_mesh`
  (here).
- A Koi run as a user starts no Certmesh. **Passed here**:
  `a_koi_run_as_a_user_starts_no_certmesh_and_offers_the_machine_install`
  (no key, no listener, a pin refused, no state folder, no local authority,
  and the status names `koi install`). In the container, which runs as
  `koi`, it says it has nothing to show and passes.

Row 0.4 stays open: no security key.

Gate 3 on real hardware, 2026-12-18, build `d7693b28`: a Debian 13 host on
the LAN (systemd 257), the host's other Koi service paused and restarted
after, with `scripts/lab/certmesh-lan-trial/host-found.py` (run as root;
it now passes `install --machine`, which the Phase 4 installer requires).
**Passed on real hardware**: installed for the whole machine as `koi` (its
state folder `koi 700`); founded with one command and the type-back; the
sheet check matched the right words and signed nothing, and refused one
wrong word; `nobody`, `daemon` and `koi` read status and were refused a
change, and none of them opened the sealed operator key (0 bytes read);
root approved, and approved again after a restart (the operator key
opened through `LoadCredentialEncrypted=`); the mDNS advertisement was seen
on the LAN; a scan of 14 files and streams (165 KB) and a 127 KB capture of
the LAN interface found no words and no machine key. Uninstall removed
the account, the folders and the binary.


### Gate 2 daemon tests, again as the service account

The same run (`scripts/lab/certmesh-daemons.sh`, Linux, in a container, as
`koi`, debug build, one thread) ran every Gate 2 daemon test, the long ones
included: 18 passed, 0 failed, in 227 s. The two `lab_*` kits skipped
themselves (they need their own scripts' settings). Readings: a removal
reached B's application 48 ms after the offer (A's peers changed at 4 ms);
P9 said it in round 2; the full door let the removal through at 0 ms; the
kill loop passed; 249 in-process peers joined in 88 s with the daemon at
76 MB resident. These are loopback readings in one container and say
nothing about a LAN. The owner's LAN kit `scripts/lab/certmesh-lan.sh`
now drives the installed service on each machine (ruling f, below).

### The owner's account rulings

One run of `sh scripts/lab/certmesh-account.sh` (Linux, in a container:
Ubuntu 24.04, systemd 255.4 as its first process, `koi install`, the
service as `koi`) proves b, c and d; e is a test here; a and f are written
and not run.

- a) Windows, Local System is row 0.10's fallback only, and status names
  it by its reach: "Runs as Local System: a flaw in Koi would reach the
  whole machine" (root: "Runs as root: ..."), in the Certmesh capability
  line and first in what can take the mesh over. In-crate here:
  `private::tests::the_system_account_is_named_by_its_reach`. Row 0.10's
  trust store as `NT SERVICE\koi`: `.github/workflows/row-0-10-windows.yml`
  (dispatch only) installs, replaces and removes a root in
  `LocalMachine\Root` through `koi trust` and checks the store after each.
  **Written, not run** (the YAML parses).
- b) Docker is offered, never automatic. **Passed, Linux, in a
  container**: with a Docker socket `root:docker 0660`, `koi status` says
  the socket refuses `koi`, that the docker group is equal to root, and
  gives `sudo usermod -aG docker koi && sudo systemctl restart koi`; `koi`
  is in no group but its own.
- b) The system trust store as `koi`: **cannot**. In the container,
  `koi trust install` through the service is refused (`os-truststore`
  needs root) and `/usr/local/share/ca-certificates` stays empty. The one
  candidate, a root-owned path unit (`PathChanged=/var/lib/koi/web-root.proof`)
  running the root step `koi certmesh install-web-root`, installs only the
  root the pinned mesh's recovery-level authority names. **Passed, Linux,
  in a container**, each staged by `koi`: a bare certificate, a foreign
  mesh's root and a root an operator key signed in are refused with the
  store unchanged; the pinned mesh's root A is installed; a new epoch's B
  replaces it; A's older proof replayed is refused, and so is a link
  staged in place of the proof; removing the stage removes B, and A's proof
  replayed after that is still refused (root's record
  `/etc/koi/certmesh-web-root.json` keeps the newest roster seen); `koi` cannot rewrite the root
  pin `/etc/koi/certmesh.pin`. In-crate here:
  `web_root::tests::only_the_pinned_meshs_root_is_allowed`. Not wired: the
  service does not yet write the stage (the web branch is Phase 7) and
  `koi install` does not write the path unit (the lab writes it). No
  service runs as root.
- c) One gate on each local socket. **Passed, Linux, in a container**:
  `/run/koi/koi.sock` and `/run/koi/certmesh.sock` are `0666`; `alice`
  gets `info` and is refused the access token (`not_permitted`); `alice`
  and `koi` read `koi certmesh status` and are refused a change ("only
  local administration may"). In-crate (Linux, in a container):
  `local_ipc::unix::tests::the_operator_and_root_control_and_any_other_account_reads`.
- d) systemd 255: the operator key and the code's secret sealed by the
  root command with the host key (`systemd-creds encrypt`, name
  `koi_<label>`), opened by the unit's
  `LoadCredentialEncrypted=koi:/var/lib/koi/sealed`. **Passed, Linux, in a
  container**: founded as root; after a restart systemd loaded
  `koi_koi-certmesh-operator-key-v1` for the service and root approved;
  `code enable`, a restart, and root approved with a code; given copies,
  `alice` and `koi` open neither ("Failed to determine local credential
  key: Permission denied"). In a container the credentials only mount
  after `mount --make-rshared /` (a host's root is shared already).
  Without systemd (OpenRC and the like) a restarted service cannot open the
  key: not handled.
- e) Windows reads owners and ACLs as SIDs (GetSecurityInfo on the handle,
  GetAce, EqualSid); the SDDL reader is gone. **Passed here**:
  `an_owner_is_its_sid_whatever_its_abbreviation_and_a_foreign_entry_is_refused`
  and the junction test.
- f) `scripts/lab/certmesh-lan.sh` installs the service on both machines
  and drives it. **Written, not run** (`sh -n` only).
- The daemon tests, now as root (`scripts/lab/certmesh-daemons.sh`, Linux,
  in a container, systemd 257, one thread): 17 passed, 0 failed, in 263 s.
  The LAN kit's in-process mesh writer is gone with the hand-started
  daemons, so one test fewer.

## Phase 4: introducing machines

The join window, the join string, the request and the keepers' waiting
list, the four kinds of evidence and batch approval run in
`koi-certmesh` (`join.rs`, `links.rs`, `node.rs`, `runtime/operator.rs`)
and are reached through the local authority: `koi certmesh window open |
window close | invite | join-string | join | admit`. Status shows the
window, the waiting list (source address, whether the peer port answers,
fingerprint, invite) and, on a newcomer, its phrase and fingerprint; the
UI shows both read-only. No format change: the Phase 1 format already
carries the join window and each member's evidence, and the vectors are
unchanged. `POST /v1/certmesh/pin` and `/offer` stay, provisional, because
the Gate 2 daemon tests build their rosters by hand through them.

`koi install` asks for this user (the default) or for the whole machine
and says what the whole machine adds; `--machine`, `--user`, `--join
STRING|-` (whole machine) and `--no-firewall`. The firewall step opens the
peer port for private networks: Windows, a rule for the private profile;
Linux, UFW or firewalld, whichever is active, for the private ranges,
recorded in `/etc/koi/firewall-step.json` and closed at uninstall. A
machine-wide join writes `/etc/koi/certmesh.pin` as root.

The web-root path unit keeps `StartLimitIntervalSec=0`: with systemd's
default (five starts in ten seconds) a burst of stages leaves the path unit
failed and deaf to the next stage, and each start reads at most
`MAX_STAGED_BYTES` through `O_NOFOLLOW`, so starts are bounded by work,
not by a counter. The unit is still written by the lab script, not by
`koi install`.

### Gate 4

- Installed for the whole machine, two machines join a founded mesh; the
  operator opens the window, the installer delivers one string per machine,
  the operator admits the batch; nobody compares a fingerprint. **Passed,
  Linux, in a container**: `sh scripts/lab/certmesh-join.sh` (three
  systemd 257 containers on one Docker network; A founds as root, opens
  the window, issues one invite each; B runs `koi install --join -`, C
  `koi install --join - --no-firewall`, each with its string on standard
  input; one `koi certmesh admit` and "yes" admit both; members in 3 s;
  both record A's pin). Also as a daemon test, with C on its fingerprint:
  `gate4_two_machines_join_through_the_window_and_one_approval` (Linux, in
  a container, `sh scripts/lab/certmesh-daemons.sh`). **Open on Windows**:
  not run.
- 25 machines admitted by one approval, once with invites and once with
  fingerprints, with steps and time. **Passed here, in process** (Windows
  host, debug build, not a container):
  `cargo test -p koi-certmesh --locked -- --ignored scale_25` — one join
  string per machine, one review, one signed roster. Invites: 25 held
  3.92 s after the first join, all members 6.88 s after the approval.
  Fingerprints: held after 3.96 s, members 7.77 s after. The review is the
  keeper's in-process `join::review`, not the operator path's prepare.
- A capture of a complete join holds no private key and no invite (J6).
  **Passed, Linux, in a container**: `sh scripts/lab/certmesh-join.sh`
  captured every interface on A from the invites to the admission and
  scanned it, B's and C's state, runtime and config folders, `/tmp` and
  journals for each newcomer's private key (every 16-byte run of the key
  file not in its public request, the seed raw, hex and base64) and both
  invites. Links are TLS, so the capture shows ciphertext only.
- With the window closed no request is parsed and the sender is shown
  nothing (J4). **Passed here**:
  `cargo test -p koi-certmesh --locked -- links::tests::j4_`.
- A newcomer that reaches an impostor keeper stays Asking (J3). **Passed
  here**: `cargo test -p koi-certmesh --locked -- node::tests::j3_`.
- Two requests for one invite or one name are both held back and flagged
  (J1). **Passed here**: `cargo test -p koi-certmesh --locked -- join::tests::j1_`.
- Name and address shows as weakest evidence, and manual mode refuses it
  (J5). **Passed here**: `join::tests::j5_` and
  `join::tests::a_mesh_in_manual_mode_admits_nothing_on_name_and_address`;
  the operator path refuses a name-and-address window in manual mode:
  `gate4_a_manual_mesh_refuses_a_window_for_name_and_address` (Linux, in a
  container).
- J2, a look-alike request out of reach. **Passed here, CPU only**:
  `cargo test -p koi-certmesh --release --locked -- j2_ --nocapture` — 0.0763 s
  per phrase derivation on one core, so 2^44 derivations take 42,510
  core-years (bar: 1,000). Not measured: GPU or ASIC attackers.
- Installed with the firewall step, the other members can call the new
  machine; with the firewall left alone and the port closed, the machine
  says so and gives the step; uninstall leaves no rule. **Passed, Linux,
  in a container, UFW** (`sh scripts/lab/certmesh-join.sh`): B under UFW
  deny-incoming got 6 `koi-certmesh-peer` rules and A saw its peer port
  answer; C with `--no-firewall` under UFW did not answer, and after
  admission said "1 member cannot call this machine ... open it";
  `koi uninstall` on B left 0 rules. Command construction for UFW and
  firewalld: `platform::install_scope::tests` (here). **Open**: firewalld
  not run in a container. **Windows: written, not run**:
  `.github/workflows/gate-4-windows.yml` (dispatch only; the YAML parses):
  the user install's logon entry, the machine install's private-profile
  peer rule, `--no-firewall`, and no rule after uninstall. Rule
  construction: `windows_firewall::tests::the_peer_port_rule_is_for_private_networks_only`
  (here).

Carried from Phase 3:

- The web-root reader runs as root, so it has a fuzz target:
  `fuzz/fuzz_targets/web_root.rs` (the staged proof and the root step's
  record, now `koi_certmesh::web_root::Record`). **Passed, Linux, in a
  container**: `FUZZ_SECONDS=20 bash scripts/certmesh-fuzz-on-change.sh d7693b28`
  ran every target the change touched (the shared `lib.rs` marks them
  all), 20 s each, no crash: web_root corpus 3 -> 333 (42,180 runs).
- The local authority is not held by connections that say nothing: each
  connection has its own thread and a 2 s read deadline, and connections
  from accounts other than local administration are capped at 16. **Passed
  here**: `authority::tests::connections_that_say_nothing_do_not_hold_the_authority`.
  Not exercised: the cap itself (on Windows and as root every peer is
  local administration).

### Daemon tests with Phase 4

`sh scripts/lab/certmesh-daemons.sh` (Linux, in a container, as root,
systemd 257, one thread): 19 passed, 0 failed, in 310 s, the two Gate 4
daemon tests included; 249 in-process peers joined in 162 s. A first run,
made while the fuzz container ran beside it, failed P9 once ("C told by
both members that it cannot be called" not within its rounds); P9 alone
then passed in round 2, and so did the full rerun above. Recorded as a
timing sensitivity under load, not fixed.

## Phase 5: removal and duties

Built: removal with a preview and a delivery report (`koi certmesh remove
NAME [--preview]`; "reached X of Y; the others lapse by <UTC minute>", read
only from what each Joined link last said it holds, with a caveat when an
unreached member is a keeper); keeper duties (`koi certmesh duty suggest |
assign | release | move`, through the one prepare and approve path, ranked
by how long each link has stayed Joined here; a change leaving fewer than
two keepers carries a warning); grants across the mesh (`koi certmesh
grant add | remove | list`, `koi certmesh ask`); the attention list (status,
`koi certmesh attention`, `GET /v1/certmesh/attention`, the operator UI).
New provisional routes: `GET /v1/certmesh/attention`, `/duties`, `/grants`.

Grants: recorded in the destination's journal against the member's key and
the destination's own key (`at`), carried over the member's own Joined link
(`Links::call`); no file or token moves. The grantable set is one operation,
`status`: the smallest Certmesh can answer from its own state. Any other
operation reaches into another domain, which Certmesh does not import.

### Gate 5

1. Every connected member refuses a removed machine within 1 s; an
   unreachable one no later than its window's end. **Passed, Linux, in a
   container, daemons as root** (`sh scripts/lab/certmesh-daemons.sh gate5`,
   systemd 257): `gate5_a_removal_is_previewed_...` — the preview named the
   one connected member; B's application saw C leave 48 ms after the
   approval began; the report said "reached 1 of 1"; C reported Cut off.
   Window end: **passed here, in process, injected clock** (existing
   `links::tests` R2 test). R3's limit as recorded in Phase 2. **Not run as
   the `koi` service account**: the daemon tests run as root.
2. No member honors a removed key again, even when an operator-signed
   roster lists it (R8). **Passed here, in process, testkit operator key**:
   `node::tests::gate5_no_member_honors_a_removed_key_again_...` (adopted
   with `refused: [C]`, C stays refused on both members, attention
   `removed-listed` appears and clears when a roster drops the key).
   **Passed, Linux, in a container, daemons as root**: the same test above,
   with a stolen operator key listing C again.
3. A member acts on another only through a grant recorded there against
   its key; no file or token moves; removing the member or the grant ends
   access within 1 s (R13). **Passed here, in process**:
   `node::tests::gate5_r13_...` (no grant refused; another member refused;
   an operation outside the set refused; B's record copied into A's state
   grants nothing on A; ungrant refused the next call in 0.4 ms; removal
   ended calls 14 ms after adoption). **Passed, Linux, in a container,
   daemons as root**: `gate5_a_member_acts_on_another_only_through_a_grant_recorded_there`
   (A held no grant after B granted it; taken back: refused at the next
   call, 0 ms; C removed: its calls ended 53 ms after the approval began).
   The copied record was shown in process only.
4. With two keepers, stopping one changes nothing. **Passed here, in
   process, injected clock**: `node::tests::gate5_with_two_keepers_...`
   (one and a half windows, A and C stay members, fresh, joined; attention
   names the quiet keeper). **Passed, Linux, in a container, daemons as
   root**: `gate5_with_two_keepers_stopping_one_changes_nothing` (B given
   the duty with `koi certmesh duty assign`, every attention list empty,
   B killed, A and C stayed member, fresh, joined for 20 s; a daemon cannot
   reach a window's end, 1 h at least).
5. With the only keeper stopped, peers stop accepting at the window's end,
   every status gives the reason, and one approval naming another keeper
   restores the mesh (L3, L4). **Passed here, in process, injected clock,
   testkit operator key**: `node::tests::gate5_l4_l3_...` (both Cut off,
   reason "Stale", attention `stale` and `quiet-keeper`; the roster moving
   the duty to B, offered to B, restored B and C 1.0 to 1.3 s later). Not
   through the runtime's approve and delivery, and not on daemons.
6. The attention list is empty on a healthy mesh, and each condition
   appears when caused and clears when fixed (P5, P8, P9). **Passed here,
   in process**: `node::tests::gate5_the_attention_list_...` (healthy:
   empty; one keeper; a quiet keeper) and
   `links::tests::gate5_p5_p8_p9_...` (P8 clears when the member speaks a
   shared version; P9 on both ends, clears when the port answers again; P5
   clears 2.0 s after the second machine stops). Healthy-empty also on
   daemons (line 4). Stale and removed-listed: lines 2 and 5.

Fixed on the way: a link's "does not hold" (P5) stuck after the link held
again or its peer stopped; it now shows only while the link is Joined and
younger than its grown wait.

Limits recorded:

- P9 "cannot call" clears only when this machine's own call is answered,
  which a Joined link makes only after its connection ends. Opening the
  port alone does not clear it on a link that stays Joined.
- The removal report's "lapse by" is the end of the window this machine
  knows; an unreached member that holds a later stamp lapses later, and a
  removal never reaches a member nobody connects to before then.
- Duty suggestions rank by this machine's own view of uptime; another
  machine may see other numbers.
- Not built: the web deadline (Phase 7), the checkpoint (Phase 6). "Sheet
  never checked" cannot occur: founding requires typing words back.

Fuzz: new target `fuzz/fuzz_targets/operation.rs` (a member's call body,
`grants::parse_call`). **Passed, Linux, in a container**:
`FUZZ_SECONDS=20 bash scripts/certmesh-fuzz-on-change.sh ef854cdf` ran all
eight targets (lib.rs changed), 20 s each, no crash; operation corpus 3 ->
862 (3.56 M runs).

Checks: `cargo clippy --workspace --all-targets --locked -- -D warnings` (here);
`cargo test -p koi-certmesh -p koi-ui -p koi-serve -p koi-net`
(here) passed; `cargo clippy -p koi-certmesh -p koi-net -p koi-ui -p
koi-serve --all-targets -- -D warnings` (here) and the same with koi-crypto,
koi-config and koi-mcp on Linux in a container passed; `cargo fmt --all
--check` and `sh scripts/lint-surfaces.sh` passed.

## Phase 6: loss and recovery

Built: recovery from the words on a fresh computer or a member (`koi
certmesh recover`), the kept rosters (newest 64 and the last of each UTC day
for 365 days, at most 429, as private files beside the journal) shown only
to the holder of a recovery-level key the roster names, restoring by name
(`--since` a day or a minute, `--restore`, `--drop`), the attempt recorded
by the service before anything is signed, replacing the words with a new
sheet and the checkpoint (`koi certmesh replace-words`), adding and retiring
operator computers with the words (`koi certmesh operator add | retire`),
the standby (`koi certmesh standby enable | retire`, `recover --standby`:
off by default, refused in manual mode, its key encrypted in the command
with PBKDF2-HMAC-SHA256 at 600,000 rounds and AES-256-GCM, kept by the
service), and `koi certmesh leave`. New provisional read: `GET
/v1/certmesh/recovery`. New peer-port kinds 13 to 17 and the recovery part
(`docs/reference/certmesh-links.md` section 7). The words and a standby's
passphrase are typed into the command, never passed as arguments, and
never reach the service.

ADR reading, no deviation: ADR-048 section 14 shows the roster only to a
listed key or a holder of a recovery-level key it names, and Gate 6 line 13
wants no signature where no roster the words signed is held. Both hold: the
member answers recover with a challenge that carries, per recovery-level
key, a tag and the epoch starts up to the first that names that key,
encrypted under a key derived from the public key and the TLS exporter. Only
a caller that knows the key reads it, and it checks that a roster the key
signed is in it before it signs its possession. Anyone who knows the public
key was shown a proof holding those starters, so the evidence shows nothing
new. The full roster, kept rosters and refusals follow only a verified
possession.

### Gate 6

Daemon lines run in `sh scripts/lab/certmesh-daemons.sh gate6` (Linux, in a
container, systemd 257, daemons and commands as root, the service-account
fallback; not the installed service as `koi`). "Wiped" there is a fresh
state folder (`d-fresh`, `f-fresh`) standing in for the new computer. The
installed lines run in `sh scripts/lab/certmesh-recover.sh` (Linux, in
containers, `koi install --machine`, the service as `koi`, commands as
root). In-process lines are `crates/koi-certmesh/src/recovery/tests.rs` with
an injected clock.

1. Installed, the operator's computer wiped, a new computer with the words
   restores approval; no other machine touched, pin unchanged, every
   reachable member adopts. **Passed, Linux, in containers, installed
   service as `koi`** (`certmesh-recover.sh`): A founded, B joined through
   `koi install --join -` and one approval, A's container removed; D, a
   fresh container, `koi install --machine`, then `koi certmesh recover`
   with the words on standard input: "1 of the 2 listed members answered",
   recover took 1 s, "2 of 3 listed members hold the new roster"; B on
   epoch 1 with no command run on it, pin unchanged on B and recorded by
   root on D; D approved a mode change and B took it. **Passed, Linux, in a
   container, daemons as root**: `gate6_a_new_computer_recovers_...`.
2. While a test process keeps signing with the old operator key, every
   member ends on the recovery roster and refuses the old key after (R5).
   **Passed, Linux, in a container, daemons as root**: the thief signed 3
   rosters during `recover`; B and C ended on epoch 1 and refused an epoch-0
   roster at a higher number and the old key on epoch 1. **Passed here, in
   process**: `one_recovery_restores_every_machine_a_thief_removed_...`.
3. After the old key removed every other machine, one recovery restores
   them; every member accepts every restored machine; no step on any (R14,
   L2, L11). **Passed, Linux, in a container, daemons as root**: the same
   test; `--since` the minute before the theft listed "b is no longer
   listed", "c is no longer listed"; `--restore b --restore c`; B, C and D
   joined each other; nothing was run on B or C. **Passed here, in
   process**, the same in-crate test (kept rosters by day, injected clock).
4. A member told to refuse a machine before the recovery roster reached it
   reports it, and one more roster restores it (R15). **Passed, Linux, in a
   container, daemons as root**: `gate6_an_old_view_...`: C, away during
   recovery, adopted epoch 1, kept refusing B, attention `removed-listed`;
   a second `recover --restore b` at C restored it (C on epoch 2, joined to
   B). Limit recorded: one more roster is needed.
5. A member whose memory of removals the old key filled refuses further
   removals and reports it, adopts the recovery roster, keeps it after a
   restart (R20). **Passed, Linux, in a container, daemons as root**:
   `gate6_a_member_whose_memory_...`: C refused the fifth roster of 4,096
   removals, attention `removal-limit`; recovered; after a clean restart C
   held the same epoch-1 roster with 4,096 removals. **Passed here, in
   process**: the in-crate test of the same name. Bug found here: the local
   authority refused requests over 64 KiB, so a recovery roster carrying a
   thief's removals could not be given to the service; local administration
   may now send up to the answer limit.
6. A recovery prepared from an old roster brings no removed machine back at
   any member that saw the removal; the report names the conflict; a second
   approval converges (R6). **Passed, Linux, in a container, daemons as
   root**: line 4's test (recovery heard only B, which held the roster from
   before the removal; C kept refusing B; the second recovery converged).
   On daemons the first report could not name C, which was off; the report
   naming a refusal is **passed here, in process**:
   `a_member_told_to_refuse_before_recovery_reports_it_...`.
7. With fewer than half of the members answering, recovery warns and needs
   explicit confirmation. **Passed, Linux, in a container, daemons as
   root**: "0 of the 1 listed members answered" and the warning, confirmed
   with `few`; answering `no` printed "Not confirmed. Nothing was signed".
   **Passed here, in process**.
8. Words where no matching mesh answers sign nothing; no words or derived
   keys leave the machine. **Passed, Linux, in a container, daemons as
   root**: `gate6_words_sign_nothing_...`: another mesh, and other words at
   this mesh, both "Nothing was signed", no attempt recorded, no pin.
   Scans for every three-word run and the recovery key (PKCS#8 raw, hex,
   base64) in every file under the daemons' folders, their debug logs and
   the command output: 25, 41 and 47 files and streams, none found. **Passed,
   Linux, in containers, installed**: D's and B's Koi folders, /tmp, /root,
   the journal and a capture of every interface on D during recovery: no
   three-word run. The derived key was not scanned in the capture.
9. With every other machine off and no secret at hand, one local command
   removes the machine key, pin, checkpoint, roster, kept rosters and
   remembered removals; the machine then joins another mesh. **Passed,
   Linux, in a container, daemons as root**: `gate6_leave_...`: refused
   without confirmation; `leave --yes` removed the key, the journal (pin,
   checkpoint, roster, removals) and the kept rosters; B joined another mesh
   with a new key. **Passed, Linux, in containers, installed**: B left with
   no other machine running; `/etc/koi/certmesh.pin` removed. **The web
   half: passed, Linux, in containers, installed** (`certmesh-web.sh`,
   2026-12-18, after the Phase 7 merge): C ran `koi certmesh leave --yes`;
   no anchor in `/usr/local/share/ca-certificates`, no Chromium or Firefox
   policy, no `koi0` link, no root record, no pin record.
10. An operator computer is added and retired with the words; an operator
    key alone can do neither. **Passed, Linux, in a container, daemons as
    root**: `gate6_operators_...`: `operator add` on B, rosters from the
    old operator key dropping B or adding another operator refused while
    its plain roster was adopted, `operator retire b` on A. **Passed here,
    in process**: `only_the_words_add_or_retire_an_operator_computer`.
11. After the words are replaced, the pin is unchanged and a fresh computer
    recovers with the new words alone; no member that received the change
    follows a roster the old words sign at any epoch or number, and each
    reports it (R17, L10). **Passed, Linux, in a container, daemons as
    root**: the new sheet's pin was the pin; the old words' epoch 3 at
    number 50 and an epoch 4 on it refused by A and B, attention
    `retired-recovery`; `f-fresh` recovered with the new words (epoch 4).
    Limit recorded: a machine given only the pin followed the old words.
12. The delivery report names each member that lacks the checkpoint; a
    machine that joins with a string made after the change refuses the old
    words' rosters. **Passed, Linux, in a container, daemons as root**:
    `lacking_checkpoint: ["c"]`, and A's `GET /v1/certmesh/recovery` named
    C; a join string from after the change carried the checkpoint and J
    refused both old-words rosters. R18 on daemons: C, back while A and B
    were away, took a rival replacement from the same roster first and kept
    it after they returned; B refused it. R7: the first recovery's roster,
    offered at epoch 2, was ignored.
13. A mesh that names the words' key, with no roster those words signed,
    gets no signature from a fresh computer (L8). **Passed, Linux, in a
    container, daemons as root**: a mesh founded by another key naming the
    words' key as standby: "Nothing was signed". **Passed here, in
    process**: `words_sign_nothing_where_no_roster_they_signed_is_held`.

The standby end to end: **passed, Linux, in a container, daemons as root**,
`gate6_a_standby_is_refused_in_manual_mode_...` (refused in manual mode;
enabled in automatic mode; a wrong passphrase opened nothing; B recovered
with the passphrase alone). Not run installed.

Limits recorded: R15 (one more roster restores a machine a member saw
removed), R17 (a machine without the checkpoint follows the old words; a
join string made after the change closes it for a new machine), R18 (each
member keeps the replacement it adopted first; the report names the other
side as lacking the checkpoint). `--since` reads each member's own adoption
times, to the minute.

Fuzz: `messages` now reads the recovery part; new target `recovery` (a
challenge's evidence behind the encryption, in words and standby mode; what
a member shows, through `gather` and each kept roster's check). **Passed,
Linux, in a container**: `FUZZ_SECONDS=20 bash
scripts/certmesh-fuzz-on-change.sh 8a9d889d` ran all nine targets (lib.rs
changed), 20 s each, no crash; messages corpus 267 -> 400, recovery 0 ->
113, then 115 -> 125 seeded with the fixture's genesis as evidence and as a
shown proof. Whether a seed reaches the signature check was not measured.

Fixed on the way: a debug `koi.exe` overflowed the Windows main thread's
1 MiB stack before its runtime once the commands were added (`koi
--version` included); the binary now reserves 8 MiB, as Linux gives.

Web hooks, wired when Phase 7 merged: `leave` calls `Branch::leave` (the
staged proof goes, so the root step removes the root, the browsers'
policies and the name rule) and `leave_as_root` removes the same from its
record, the two serialized by a lock beside the record; `recovery::build`
takes the web branch (`recovery::WebChange`) when the words derive its key:
a restored machine's entry carries no authority until its new web key is
signed (below, Gate 7 line 9), the revocation list carries forward, a dropped machine's authorities join it, and recovery that retires
the operator keys replaces the web root (L2: each operator computer held the
web authority's working copy). A standby recovery derives no web key and
leaves the web branch as it was, and says so. The recovering computer gets
the working copy sealed (`web_authority_key: kept`), and so does a computer
`operator add` adds.

Found at the merge, by `gate6_operators_change_only_with_the_words_...`
on daemons: after `replace-words`, recovery with the new words failed
("These words do not derive this mesh's web authority"), because the words
derive the web authority's key. Replacing the words now replaces the web
root with the new words' first generation (the old words, possibly seen,
derived the old key), and the computer that replaced them keeps the new
working copy when it is an operator computer. Recovery with words that do
not derive the root (a mesh whose words were replaced before this) replaces
it rather than failing. An approval checks its working copy against the
roster and, when the root was replaced elsewhere, signs no web authority
and says why, instead of signing with a key no member trusts.

Found at the merge, by the Gate 7 lab: a recovery roster reached
`web::at_approval` before its members were sorted, so a lookup by key
missed listed members and the restore revoked their authorities (the list
went from 1 serial to 3). `at_approval` now sorts the roster first;
`removal_revokes_and_a_restore_...` keeps the restored roster's members out
of order and checks that a restore revokes nothing more (it failed without
the fix), and the lab checks the list's size across the restore.

Not proven: lines 2 to 8 and 10 to 13 as the installed service (daemons ran
as root); any line on Windows daemons; mDNS discovery during recovery (the
tests pass `--at`); the derived key in a capture; the standby installed.

## Phase 0 rows for the web branch

Carried from the trial ledger (`claude/certmesh-roster`, the same path), with
their original labels and dates. The trial's lab tools are copied into
`tools/certmesh-lab/` and `tools/certmesh-trials/suffix-windows.ps1` so the
commands below run from this tree. The Linux halves of 0.1, 0.2 and 0.8
use OpenSSL and the browsers only, not Koi, and were run again here.

| Row | Trial label (2026-12-16) | Run again on this tree | Windows half |
| --- | --- | --- | --- |
| 0.1 name limits | Linux half passed in a container: Chromium 156.0.8078.149, Firefox ESR 153.9.0 and curl 8.14.1 (OpenSSL 3.5.10) on Debian trixie accepted the right name and refused a name outside the suffix, another machine's name and an IP address. | **Passed, Linux, in a container**, 2026-12-18: the same three clients, the same results; refusals logged as `SSLV3_ALERT_CERTIFICATE_UNKNOWN` (Chromium, curl) and `SSLV3_ALERT_BAD_CERTIFICATE` (Firefox). `MSYS_NO_PATHCONV=1 docker run --rm --cap-add NET_ADMIN -v "<worktree>/tools/certmesh-lab:/lab:ro" koi-roster-lab:1 sh /lab/web-limits.sh` | **Passed, Windows 11, run as the person**, 2026-12-18: Chrome 159.0.8154.107, Edge 159.0.4402.55 and curl.exe 8.23.0 (Schannel) accepted the right name and refused a name outside the suffix, another machine's name and an IP address (browsers `SSLV3_ALERT_CERTIFICATE_UNKNOWN`, curl `SEC_E_WRONG_PRINCIPAL`). The test root was in `LocalMachine\Root`, the store Koi's service uses; only the kit's store half ran elevated. `pwsh -File tools/certmesh-lab/web-limits-windows.ps1`. Two earlier runs did not count: the kit passed Chrome's `--host-resolver-rules` unquoted, so the browsers exited at once (fixed) |
| 0.2 distrust one authority | Linux half passed in a container for the NSS database (`certutil -t p,p,p`) and an OpenSSL `TRUSTED CERTIFICATE` file only; Debian's system store has no distrust. | **Passed, Linux, in a container**, 2026-12-18, the same stores: after a control that all three accepted, Chromium refused (`CERTIFICATE_UNKNOWN`), Firefox (`UNKNOWN_CA`), curl with the OpenSSL file (`BAD_CERTIFICATE`). Same command. New here (Gate 7 lab): Chromium's managed policy `CADistrustedCertificates` also refuses, system-wide; Firefox has no system-wide distrust policy. | **Passed for Chrome and Edge, not for Schannel**, Windows 11, 2026-12-18, same kit: with the authority in `LocalMachine\Disallowed`, Chrome and Edge refused a chain through it (`CERTIFICATE_UNKNOWN`), and CryptoAPI chains in the machine's and the user's context report `ExplicitDistrust`. curl.exe 8.23.0 (Schannel) still accepted it, with revocation checks best-effort and off, on a port no client had asked before. Why Schannel accepts is not known. (On the port the control used, curl's acceptance could also have been a resumed session; the kit now asks a fresh port after distrust.) With Koi's own chain on the installed service (Gate 7 line 8), Schannel **refused** (`CRYPT_E_REVOKED`), with revocation checks best-effort and off |
| 0.7 one suffix through Koi | Linux half passed in a container (systemd 257, a veth link `koi0` with an address, `~home.internal`, DNS at Koi's loopback port; a dummy link gets no DNS scope), with the trial's Koi build. | Not re-run with the trial tool (it starts the trial's `koi serve`, which this tree does not have). The same mechanism is built and proven on this tree by the Gate 7 lab (line 1 and line 8 below): the root step's link `koi0` with one address `169.254.53.53/32`, routing domain `~home.internal`, DNS `127.0.0.1:53` (Koi's), never the default route. Found again: without an address, resolved gives the link no DNS scope ("Current Scopes: LLMNR/IPv6"). | **Windows half passed on this tree**, with a private daemon run as Local System (`tools/certmesh-lab/name-rule-windows.ps1`; "The Windows name rule", below). The trial kit `tools/certmesh-trials/suffix-windows.ps1` is superseded |
| 0.8 browsers refuse ML-DSA certificates | Browsers refuse (NSS refuses to import the ML-DSA root; Firefox `no_suitable_signature_algorithm`); curl with OpenSSL 3.5.10 accepts. | **Passed, Linux, in a container**, 2026-12-18, the same results. Same command. | **Differs on Windows**, 2026-12-18, same kit: Chrome 159 and Edge 159 accepted the ML-DSA-65 chain (its root imported into `LocalMachine\Root`); curl.exe (Schannel) refused it (`SEC_E_ILLEGAL_MESSAGE`). Firefox and Schannel still refuse, so the web branch's classical certificates stay what every matrix client accepts |

No stop condition: no matrix browser failed 0.1.

## Phase 7: the web branch for members

Built on `claude/certmesh-web-branch` from `8a9d889`:

- `koi_certmesh::web` (`web.rs`, `web/pki.rs`, `web/branch.rs`): the named
  limits; the root (key destroyed at founding) and the suffix-limited
  authority over the key the words derive (generation 0, and generation g
  for each replacement: format section 9); machine web authorities limited
  to `name.suffix` (path length 0, IPv4 and IPv6 excluded) and keeper
  renewal authorities limited to the suffix; the revocation list signed by
  the suffix authority; `at_approval` (signs, re-signs past each threshold,
  withdraws, revokes on removal, signs a restored machine's new web key and
  never its old one);
  `keeper_signs` (only a listed key, only that member's names); the
  member's branch (chain choice, the keeper call at most once a minute, its
  own 7-day certificate renewed below 3 days, Koi's listener through the TLS
  identity port, files with a reload hook, the staged proof plus the
  authorities it saw, the deadline and its warning, client-only serves
  nothing); `distrusted` (what the root step may refuse, read only against
  the verified roster); `replacement` (the web-root replacement, an epoch
  start signed with the words).
- Format: a member's `option der renewal authority` (a keeper's). Vectors
  regenerated (`KOI_WRITE_VECTORS=1`).
- Founding: the command line builds the root and suffix authority from the
  words and the founder's authorities from the web and renewal keys the
  service names; the service keeps the suffix key sealed
  (`koi-certmesh-web-authority-key-v1`) only if it is the one the first
  roster carries. Approval: requests carry `web_key`; keeper renewal keys
  are asked over each keeper's link (`web-renewal-key`) before the preview.
- Link calls (membership, not grants): `web-renewal-key`, `web-renew`,
  `web-chain`.
- Linux root step (`koi certmesh install-web-root`, run by the root-owned
  path unit `koi-web-root.path`, which `koi install --machine` now writes,
  and at boot): the system store, Chromium and Firefox policies, Chromium
  distrust of what the verified roster revokes (kept in its root-owned
  record), the name rule. `koi uninstall` runs it with nothing staged.
- Composition: Koi's listener takes the member's certificate; DNS answers
  the mesh names in a scope of its own (`DnsEntryScope::Certmesh`, TTL 1 s);
  on Windows the trust domain installs the root.
- Surface: `GET /v1/certmesh/web`, `GET /v1/certmesh/web/revocations`
  (provisional, in OpenAPI); `koi certmesh web status | files DIR --reload CMD |
  no-files | revocations`, `koi certmesh replace-web-root`; help entries.

Merged into mainline on Phase 6 (2026-12-18): conflicts in the member
literals, `SEALED_LABELS` (now operator, code and web keys), the HTTP
routes and help entries (both phases' kept), the fuzz target list (both),
and this ledger (both sections); the vectors were regenerated, not merged.
Built at the merge:

- The local ACME endpoint (plan, local issuance): the existing `koi-acme`
  (RFC 8555, dns-01, ES256 accounts) mounted on its own loopback listener,
  `http://127.0.0.1:<acme_port>/acme/directory` (the configured `acme_port`,
  `--acme-port` or `KOI_ACME_PORT`, standard 5643, the one the installer's
  port plan reserves; 0 asks the OS, as each test daemon does), plain HTTP. Its issuer is the
  member's branch: it signs only this machine's host name and the names one
  label beneath it, over the request's key once the request's signature
  checks, from the chain the branch serves from, for at most the
  certificate lifetime (7 days) and never past the chain's end; nothing
  else in the request is taken. dns-01 reads the TXT values Koi's DNS
  holds, which only a caller with the daemon token can publish
  (`PUT /v1/dns/txt`), so the token is the gate; the names must be inside
  Koi's DNS zone, as the mesh names already are. koi-acme fit as it was;
  nothing in it changed.
- Phase 6's hooks (above, under Gate 6).

Distrust and the name rule on Windows were built afterwards (below, "The
Windows name rule" and "Distrust on Windows"). The appliance's manual root (Phase 8).
A machine authority a keeper signed for a member that is later removed is
not on the revocation list (the list holds what the suffix authority
signed; it does names the removed keeper's renewal authority): members
refuse it (roster check, and the root step's Chromium distrust once seen),
a device without Koi accepts it until it expires (at most 90 days).

### Gate 7

Linux: `sh scripts/lab/certmesh-web.sh` (2026-12-18), three Debian 13
containers with systemd 257 on a private Docker network, Koi installed as
the `koi` service account; clients on A as the unprivileged `browser`
account: **Chromium 156.0.8078.149 on Linux, in a container**, **Firefox ESR
153.9.0 on Linux, in a container**, **curl 8.14.1 with OpenSSL 3.5.10 and the
system store, on Linux, in a container**. Windows 11, installed, ran with
two Linux machines on a real LAN: as the client, lines 1, 7, 8, 9, 11 and
12; as the serving machine, lines 1, 2, 7, 8, 9 and 11 ("Gate 7 on Windows,
installed", "Windows as the serving machine" and "Gate 7 lines 2, 7, 9 and
11 with Windows", below). The owner kit
`tools/certmesh-lab/gate7-windows.ps1` did not run; no Windows line is
ticked.

1. An application on B, a browser on A, no step on A. **Passed, Linux, in a
   container**: an HTTP backend on B behind `koi proxy add app --listen 443`;
   A resolved `b.home.internal` to B through resolved and Koi's DNS; Chromium,
   Firefox and curl on A each opened `https://b.home.internal/app`. Nothing
   was done on A after joining. **Windows as A, installed: passed for
   Chrome 159, Edge 159 and PowerShell 7's web client; curl.exe (Schannel)
   only with `--ssl-revoke-best-effort`**: by default it refuses
   (`CRYPT_E_NO_REVOCATION_CHECK`), because the leaf names no revocation
   source. **Windows as B, installed: passed for Firefox 158.0.1 and curl
   8.23.0 on CachyOS.**
2. One existing proxy serves the same name from files across a renewal.
   **Passed, Linux, in a container, for files**: nginx 1.26.3 on B serves
   `b.home.internal:8443` from `koi certmesh web files`; curl and Chromium
   on A accepted it; after the next certificate (a re-issue when the web
   root was replaced, line 11) a root-owned path unit reloaded nginx, which
   served the new serial, and curl accepted it. The clock-driven renewal
   itself (below 3 days of 7) is shown in process:
   `web::tests::a_members_branch_renews_through_a_keeper_and_fails_closed`.
   **Passed, Linux, in a container, for local ACME** (after the merge; run
   again after the follow-up with B's config naming `acme_port = 5653`: Koi
   listened on 127.0.0.1:5653 and not on 5643, and lego used 5653):
   lego 4.9.1 (Debian 13's package; it reports `version dev`) on B against
   Koi's endpoint, dns-01 through lego's exec provider and a hook that
   publishes the value with Koi's DNS API and the daemon token; nginx
   1.26.3 on B serves `b.home.internal:8444` from lego's files; curl and
   Chromium on A accepted it; `lego renew --days 30` renewed it (a 7-day
   certificate), its renew hook reloaded nginx, nginx served the new serial,
   and curl and Chromium on A accepted it. Hostile: lego asking B's
   endpoint for `c.home.internal` was refused ("not this machine's name").
   **Windows as B, installed: passed for files, with a stand-in server**:
   `koi certmesh web files` into a folder under `C:\ProgramData` with a
   `cmd /C` reload hook, which ran as Local System; a small Python TLS
   server, run as Local System and reloading when the hook touched its
   flag file, served `<windows member>:8443` from those files, and curl and
   Firefox on CachyOS accepted it. After each next certificate (the
   restore, line 9, and the root replacement, line 11) the hook ran, the
   server reloaded and served the new serial, and curl and Firefox accepted
   it. Not run on Windows: a real proxy (IIS, nginx, Caddy) and local ACME.
3. Certificates keep renewing with the operator off for longer than a
   certificate's lifetime. **Passed here, in process, injected clock**:
   `a_members_branch_renews_...` (the branch renews its certificate at day 6
   from the same authority, no approval at all) and
   `keepers_renew_every_member_with_the_operator_off` (400 days). Not on
   daemons: the daemon reads only the wall clock (it has no injected-clock
   hook; checked again at the merge), and container clocks cannot be
   advanced per container. The same holds for lines 4, 6 and 10.
4. Clocks past a machine authority's lifetime: keepers renew every member,
   operator off, HTTPS never fails. **Passed here, in process, injected
   clock**: `keepers_renew_every_member_with_the_operator_off`: four members,
   two keepers, no approval for 400 days; every six hours each member holds
   a usable chain, every fifth day its certificate validates under webpki
   with the revocation list; renewals stay between 30 and 40 (about one
   per member every 45 days). The member's daemon branch asks a
   keeper past the threshold and takes its answer
   (`a_members_branch_...`). **The link call `web-renew` between daemons was
   not exercised past a threshold** (no clock advance on daemons).
5. A keeper refuses an unlisted key and a name not given; after a keeper is
   removed, members refuse chains through its renewal authority and the list
   names it. **Passed here, in process**:
   `a_keeper_signs_only_for_listed_keys_and_their_names`,
   `removal_revokes_and_a_restore_issues_a_new_authority` (the removed
   keeper's renewal and machine authorities on the list; members and webpki
   with the list refuse a chain through it). Not on daemons (the lab removes
   a non-keeper).
6. Manual mode: no keeper signs; one approval after the threshold renews
   every member. **Passed here, in process**:
   `manual_mode_one_approval_after_the_threshold_renews_every_member`.
7. Every matrix client refuses a name outside the suffix and another
   machine's name (W1, W2). **Passed, Linux, in a container**: certificates
   signed by hand with B's machine-authority key: a control for
   `b.home.internal` that all three clients accepted, then
   `c.home.internal`, `b.example.com` and the bare suffix, each refused by
   Chromium, Firefox and curl. In process, webpki agrees
   (`w1_w2_a_machine_authority_issues_only_its_own_names`), for authorities
   an approval and a keeper signed. IP addresses: row 0.1 (above).
   **Windows, installed: passed both ways.** As A: leaves signed by hand
   with the CachyOS member's machine-authority key; Chrome, Edge and
   curl.exe (best-effort) accepted the control (that member's own name)
   and refused the Windows member's name, a name outside the suffix and
   the bare suffix (Chrome and Edge `ERR_CERT_INVALID`, curl.exe
   `SEC_E_WRONG_PRINCIPAL` in both modes).
   As B: leaves signed by hand, as Local System, with the Windows member's
   machine-authority key; curl and Firefox on CachyOS accepted the control
   and refused the same three (curl `permitted subtree violation`; Firefox
   sent a bad-certificate alert and no request). Each client mapped the
   name to the serving address itself (`--host-resolver-rules`, `--resolve`,
   Firefox's `network.dns.forceResolve`).
8. After a removal, the name stops resolving within 1 s of adopting the
   roster, and the chain is refused where 0.2 passed (W3). **Passed, Linux,
   in a container**: C removed; A and B each stopped resolving
   `c.home.internal` 0.06 s and 0.00 s after adopting (50 ms polling); the revocation list on A and B names C's authority; C's old
   chain, served by hand on C: **Chromium refused** (the root step's
   `CADistrustedCertificates`), **curl with the system store accepted** (no
   distrust there, as 0.2 found), Firefox not measured here (no
   system-wide distrust in Firefox, as 0.2 found). **Windows as A,
   installed: passed**: the removed machine's name stopped resolving
   within seconds (1 s not measured on Windows) and the service put its
   authority in `LocalMachine\Disallowed`; its chain, still served by the
   removed machine and reached at its address, was refused by Chrome and
   Edge (`ERR_CERT_AUTHORITY_INVALID`) and by curl.exe (`CRYPT_E_REVOKED`,
   revocation checks best-effort and off), while the same commands against
   a listed member were accepted. **Windows as the removed machine,
   installed**: CachyOS stopped resolving its name 0.00 s after adopting
   the roster (50 ms polling).
9. After a restore, the name resolves again and the new chain validates;
   the revoked authority stays refused. **Passed here, in process**:
   `removal_revokes_and_a_restore_issues_a_new_authority` (keeper path) and
   `manual_mode_a_restored_machine_waits_then_the_next_approval_signs_its_new_key`
   (manual mode: the branch makes a new key by itself, status says it waits
   for the next approval, a restore given the old key signs nothing over
   it, the next approval asks the machine and signs the new key; the old
   authority stays revoked). **Passed, Linux, in containers** (2026-12-18,
   after the follow-up): A ran `koi certmesh recover --since <the minute
   before the removal> --restore c --keep-operators` with the words; all 3
   listed members held the new epoch; C saw its old authority on the
   revocation list and made a new web key by itself (key file hash changed),
   its status said it waited for a keeper, and keeper A signed the new key
   (`web-renew`); A resolved `c.home.internal` again; **curl, Chromium and
   Firefox on A accepted C's new chain**. C's revoked chain, served by hand:
   **Chromium refused it** (`CADistrustedCertificates`, row 0.2's
   system-wide distrust), curl with the system store and Firefox accepted it
   (no distrust there, as 0.2 found); the revocation list still names 1
   serial, as after the removal.
   History: after the merge, before this follow-up, the restored machine
   kept its web key and Chromium refused its new chain until the web root
   was replaced, since Chromium's distrust follows the key. Now a machine
   replaces any web key that a revoked authority names (one it has seen,
   its roster entry, or a keeper's chain); a restored machine's entry
   carries no authority until a keeper (`web-renew`) or the next approval
   (which asks members with no authority, or a revoked one, for their key
   over the link, `web-key`) signs the new key, and no approval signs a
   restored machine's old key. Until then status (`web.waiting`) and the
   attention list (`web-key-waiting`) say why. **Not on daemons**: the
   manual-mode path (the lab mesh has a keeper). **Windows, installed:
   passed both ways, keeper path.** As A: after the Debian machine was
   removed and restored, Windows resolved its name again and Chrome, Edge
   and curl.exe (best-effort) accepted its new chain; its old chain, served
   by hand, stayed refused (Chrome and Edge `ERR_CERT_AUTHORITY_INVALID`,
   curl.exe `CRYPT_E_REVOKED`). As the restored machine: Windows made a new
   web key and a keeper had signed it by the first look, about 20 s after
   the restore; Koi's proxy and the files served the new chain, and curl
   and Firefox on CachyOS accepted both. Its old chain, served by hand on
   Windows, was refused there by Chrome, Edge and curl.exe (Windows had put
   its own old authority in `Disallowed`) and accepted on CachyOS by curl
   and Firefox (no distrust there, as 0.2 found), while Chromium's policy
   on CachyOS listed it. Manual mode was not run on Windows.
10. The warning at its lead time; after the deadline HTTPS fails closed and
    machine trust continues (W4). **Passed here, in process, injected
    clock**: `w4_the_web_deadline_warns_then_fails_closed` and
    `a_members_branch_...` (past the deadline the branch withdraws the
    identity; Koi's listener falls back to its self-signed certificate, which
    no client trusts). Machine trust is untouched by the web branch. Not on
    daemons.
11. After the web root is replaced with the words, every member trusts the
    new root and not the old one, with no step on any member (L2's web
    part). **Passed, Linux, in a container**: `koi certmesh replace-web-root`
    on A (words typed) offered an epoch-1 roster; A and B each installed the
    new root (the root file the step writes changed fingerprint; the step
    installs the new root and uninstalls the one its record names) with no
    step; curl and Chromium on A
    accepted B under the new root, and nginx on B was re-issued. In process:
    `replacing_the_web_root_re_signs_every_member_under_a_new_key` (the old
    chain fails against the new root; other words replace nothing). Not
    measured in the lab: a chain under the old root offered to a client
    after the replacement. L2 through recovery (after the merge): A ran
    `koi certmesh recover` with the words, retiring the operator keys; the
    recovery roster carried a new web root; A, B and C each installed it
    with no step on them; curl and Chromium on A accepted B and C under it;
    A's service kept the new web authority key (`web_authority_key:
    kept`), and `replace-web-root` afterwards replaced it again. **Passed,
    Linux, in containers.** **Windows, installed: passed**:
    `replace-web-root` on the CachyOS machine; by the time it returned,
    Windows held the new root in `LocalMachine\Root` and not the old one,
    with no step on it, and both Linux machines had swapped their anchors.
    Chrome, Edge and curl.exe (best-effort) on Windows accepted both Linux
    members under the new root and refused the line 7 control, a chain under the old root
    they had accepted before. curl and Firefox on CachyOS accepted the
    Windows member's re-issued chain (proxy and files) and refused one under
    its old authority. So a chain under the old root offered after the
    replacement, not measured in containers, is refused. The distrust lists
    emptied with the replacement (Windows' `Disallowed`, Chromium's
    policy): Koi distrusts only authorities under the current suffix
    authority, and the old ones are under a root no member trusts.
12. Names outside the suffix resolve as before; leaving restores the
    resolver and the trust store. **Passed, Linux, in a container**: B
    resolved `a` (Docker's DNS) before and after; `koi uninstall` on B left
    no anchor in `/usr/local/share/ca-certificates`, no Chromium policy, no
    Firefox root file and no `koi0` link. Leaving the mesh: **passed, Linux,
    in containers** (after the merge): C ran `koi certmesh leave --yes`; no
    anchor, no Chromium or Firefox policy, no `koi0`, no record, no pin.
    **Windows, installed: leaving passed**: `koi certmesh leave --yes`
    removed the NRPT rule, the web root and the distrusted authority, and
    `koi uninstall` the service and its 6 firewall rules (what it leaves
    behind: below). Outside names were checked on Windows by the
    name-rule kit, not in this run.

Hostile cases: W1 and W2 (line 7), W3 (line 8), W4 (line 10). W5 (a trust
check fails on a route): Koi's listener serves only TLS; with no usable
chain it serves a self-signed certificate that clients refuse, never plain
HTTP; shown in process (identity withdrawn) and by the refused chains in
lines 7 and 8; no route-level test was written.

Fuzz: new target `fuzz/fuzz_targets/web.rs` (a member's web call, a
keeper's answer, an authority or revocation list, the authorities the root
step reads).

**Passed, Linux, in a container**: `scripts/certmesh-fuzz-on-change.sh
--direct --targets "<all nine>"` in the fuzz image with volumes of this
branch's own (the format changed, so every target ran), `FUZZ_SECONDS=20`,
no crash: web corpus 4 -> 349 (38 k runs; its branch writes to a folder),
web_root 470 -> 534, document 308 -> 351, messages 267 -> 331, the others
as before.

Checks (2026-12-18): `cargo clippy --workspace --all-targets --locked --
-D warnings` here and on Linux in a container (rust:slim, own target
volume; the Linux run was before the `web status` rename, a
platform-neutral change) passed; `cargo test --locked -p koi-certmesh -p
koi-trust -p koi-dns -p koi-compose -p koi-serve -p koi-common` and `-p
koi-net --bins` passed here (one earlier run under heavy Docker load failed
the existing timing test `node::tests::the_lifecycle_stays_bounded_...`; it
passed alone and in the final run); `cargo fmt --all --check`, `sh
scripts/lint-surfaces.sh` and `cargo test -p koi-common --test
architecture` passed. The Gate 2 to 5 daemon tests
(`crates/koi/tests/certmesh_daemons.rs`) were not run again.

Checks after the merge into mainline (2026-12-18, the final tree):
`cargo clippy --workspace --all-targets --locked -- -D warnings` here and on
Linux in a container (rust:slim) passed; `cargo test --locked -p
koi-certmesh -p koi-compose -p koi-acme -p koi-common` (the architecture
test among them) and `-p koi-net --bins` passed here (two earlier
whole-crate runs each failed two different timing-bound link and node tests,
which passed alone; the next whole run passed); `cargo fmt --all --check`
and `sh scripts/lint-surfaces.sh` passed. Gate 6 on daemons, `sh
scripts/lab/certmesh-daemons.sh gate6`: 7 passed (one earlier run of the
same tree failed `gate6_leave_...` in its setup, a GET to a daemon timing
out at 20 s before leave ran; it passed alone twice and in the next full
run). `sh scripts/lab/certmesh-recover.sh` passed (installed; its recovery
retired the operator keys, so it also replaced the web root). `sh
scripts/lab/certmesh-web.sh` passed as recorded under Gate 7 above. Fuzz,
`certmesh-fuzz-on-change.sh --direct` in the fuzz image with volumes of
this branch's own, `FUZZ_SECONDS=20`, no crash: all ten targets once after
the merge (document 359 -> 365, proof 132 -> 134, cosign 33 -> 34,
container 239 -> 274, join_string 181 -> 183, messages 462 -> 483,
web_root 614 -> 687, operation 894 -> 896, recovery 125 -> 127, web 349 ->
618), then `web_root` and `web` twice more after `web.rs` changed (687 ->
751 -> 795, 618 -> 807 -> 920). The Gate 2 to 5 daemon tests were not run.

Checks after the follow-up (2026-12-18: a restored machine's new web key,
and local ACME on the configured `acme_port`): `cargo clippy --workspace
--all-targets -- -D warnings` here and `--locked` on Linux in a container
(rust:slim) passed; `cargo test -p koi-certmesh -p koi-compose --lib` and
`-p koi-net --bins` passed here; `cargo fmt --all --check` and `sh
scripts/lint-surfaces.sh` passed. `sh scripts/lab/certmesh-daemons.sh
gate6`: 7 passed (each daemon now binds local ACME on a port of its own,
`--acme-port 0`; their DNS is off, so none serves it). `sh
scripts/lab/certmesh-web.sh` passed as recorded under Gate 7 lines 2 and 9
(the first run stopped at the lab's own step: B had no config file to add
`acme_port` to; the script now writes one). Fuzz, `FUZZ_SECONDS=20
certmesh-fuzz-on-change.sh HEAD` (container), no crash: web_root 795 ->
823, recovery 127 -> 145, web 920 -> 982. `certmesh-recover.sh` and the
Gate 2 to 5 daemon tests were not run again.

## Phase 8: guests and appliances

Built on `claude/certmesh-roster-mainline` from `80f557f4`, uncommitted.

What was built:

- **Format.** A guest's `option point ACME account key` replaces the
  32-byte thumbprint, so the next holder of the duty can check the guest's
  signed requests. A member's `option der guest authority certificate` is
  allowed only on the guest-issuer duty's holder (`guest-authority`). The
  role name `acme` is reserved (`name-reserved`). The vectors were
  regenerated (`KOI_WRITE_VECTORS=1`), and two refusal vectors are new.
- **`koi_certmesh::web::guests`.** `POLICY` keeps row 0.9's choices in one
  place: the challenges each order offers (http-01 and dns-01) and a guest's
  ACME certificate lifetime (30 days). It also holds the binding request
  (`koi-certmesh/guest-binding/v1`, ML-DSA-65 by an operator or
  recovery-level key the roster names, within 5 minutes of the issuer's
  clock, an ACME guest the roster lists), the issuer's `Desk` (bindings of
  one hour, one name, single use, a request answered once, and accounts held
  until a roster records them), and `authorize` (an account obtains its own
  guest's name only).
- **The guest authority.** A key of the issuer's own (`guest.key`), given
  when an approval asks (`web-guest-key`). The approval signs it with the
  suffix authority, limited to `acme.<suffix>` and the ACME guests' names,
  for the plan's authority lifetime. It is signed again when the names
  change, at the threshold, or for a new holder. The old one is revoked
  when narrowed, when the duty moves or is withdrawn, and when its holder is
  removed. Keepers renew it like a machine authority (`web-guest-renew`,
  `keeper_signs_guest`). Each approval asks the issuer for the accounts it
  bound (`web-guest-accounts`) and records them.
- **The guest listener** (`koi-compose/src/certmesh_guests.rs`). It runs
  only on the duty's holder with a usable guest authority, on the configured
  `guest_port` (`--guest-port`, `KOI_GUEST_PORT`, standard 5644, every
  address). It serves TLS for the role name and `koi-acme` with an external
  account binding required. http-01 is checked by fetching from the guest's
  roster address on port 80, and dns-01 by asking the guest's roster address
  on port 53. No resolver answer is used. It also serves
  `/revocations.crl` with no token. The listener reloads its certificate as
  it renews and closes when the duty leaves. `koi-acme` gained external
  account binding (HS256, RFC 8555 7.3.4), http-01, and challenges, checks
  and accounts supplied by the host. Its open (local) mode is unchanged.
- **The signing-request and bundle routes.** The operator computer signs
  with the suffix authority's working copy, for 90 days. A bundle's
  certificate carries `OU=Koi bundle: the key was made by Koi and crossed
  once (weakest route)`, and every listing shows the route as the weakest.
- **LAN names.** Every member answers guests' names at their roster
  address, and the role name at the issuer's verified address. The
  LAN-names duty records which members a gateway forwards the suffix to.
- **Surface.** `GET /v1/certmesh/guests` (provisional, in OpenAPI). `koi
  certmesh guest list | add | remove | issuer | lan-names | binding | sign |
  bundle`, with help entries. `ChangeRequest` gained `guests`,
  `remove_guests` and `roles`. A SURFACES.md row was added, and
  `lint-surfaces.sh` passes.

**The revocation list for guests (recorded against ADR-048, revision
2026-12-18).** Certificates carry no distribution point, and a member's API
needs the daemon token. Guests therefore fetch the list from the guest
issuer's role address: `https://acme.<suffix>:<guest port>/revocations.crl`.
Nothing fetches it by itself.

### Gate 8

Stand-in: `sh scripts/lab/certmesh-guests.sh` (2026-12-18). Three Debian 13
members (systemd 257, Koi as its service account) and **a Linux container
standing in for the gateway** (Debian 13, no Koi: lego 4.9.1 as the ACME
client, unbound 1.26.3 as the resolver, nginx 1.26.3 as the admin page), plus
a device without Koi whose resolver is the stand-in. All on a private Docker
network. Clients on member A: Chromium 156 and curl 8.14.1. The OPNsense
gateway from row 0.9 was not used. The owner's kit for it is
`tools/certmesh-trials/gate8-opnsense.md`. **Every line below: passed on the
stand-in; open on the gateway. None is ticked.**

1. The operator approves the guest, imports the root and pastes the
   address and binding; the gateway gets its certificate; its admin page
   validates in a member's browser. **Passed on the stand-in; open on the
   gateway.** It took one approval (`guest add gw <address>`), after the
   one-time issuer and LAN-names duties. `guest binding gw` gave the root
   and three values. On the stand-in: one import (`update-ca-certificates`),
   then lego with the directory, `--eab --kid --hmac`, and the guest's name.
   lego obtained `gw.home.internal` from C's guest authority over
   **dns-01**, which the stand-in's own unbound answered (lego's exec
   provider, `unbound-control local_data`). nginx served it, and curl and
   Chromium on A accepted `https://gw.home.internal/`.
2. The gateway renews by itself at least once. **Passed on the stand-in;
   open on the gateway.** The stand-in's own schedule (a loop running `lego
   renew --days 31` every 15 s, renew hook `nginx -s reload`) renewed over
   **http-01**: C fetched the token from the stand-in's port 80. The served
   serial changed. Finding: lego 4.9.1 refuses to start against a server
   that requires a binding unless the `--eab` flags are given, even for an
   account it already holds. The schedule passes the spent values, which
   are not used.
3. After the issuing duty moves to another member, the next renewal succeeds
   with no change on the gateway (L3). **Passed on the stand-in; open on the
   gateway.** One approval (`guest issuer b`) moved the duty and recorded
   gw's account from C. A's DNS gave `acme.home.internal` as B. The
   unchanged schedule renewed three times against B (http-01). The served
   certificate's issuer became "Koi guest authority b.home.internal". In
   process with an injected clock: `web::tests::l3_the_issuing_duty_moves_
   and_the_guest_renews_unchanged`. Renewals every 20 days for 325 days:
   the duty moves at day 25, a keeper renews B's guest authority with the
   operator's computer off, and every certificate validates (webpki). C's
   authority is revoked and unusable after the move.
4. A binding works once, expires, and cannot obtain another name (W6).
   **Passed on the stand-in for once and for other names; expiry in process
   only; open on the gateway.** On the device D, guest `nas`: the binding's
   first use obtained `nas.home.internal` (http-01). The same binding with
   another account was refused ("no such binding: it is unknown, used or
   expired"). A new binding asking for `a.`, `gw.` and `acme.home.internal`
   was refused each time ("is not this guest's name"). In process:
   `web::tests::w6_a_binding_works_once_expires_and_obtains_no_other_name`.
   It covers refused requests (an unnamed key, an unlisted guest, a stale
   time, an issuer without the duty), a request answered once, a wrong MAC,
   a second use, a use after the hour, and other names (a member, another
   guest, the role, outside the suffix). Expiry is not shown on the
   stand-in: the daemon reads the wall clock and a binding lasts an hour.
5. After a member is removed, the list the gateway fetches names that
   member's authority, and the result says which gateway services act on
   it. **Passed on the stand-in; open on the gateway.** C (the former
   issuer) was removed. The stand-in fetched
   `https://acme.home.internal:5644/revocations.crl` from B with curl. It
   held 2 serials: C's machine authority and C's guest authority. On the
   stand-in, no service acts on the list by itself (lego, nginx, unbound).
   curl and openssl act on it only when given it. Which OPNsense services
   act on it is open (row 0.9). W7 on the stand-in: no member, and no device
   through the stand-in's resolver, resolves `c.` any more. `acme.` gives B.
   A certificate signed with C's old guest authority and key, served on D,
   was **accepted** by curl on the stand-in, which had not checked the
   list. That is the limit W7 records. `openssl verify -crl_check` with the
   fetched list gave "certificate revoked" for C's guest authority. In
   process: `web::tests::w7_a_removed_guest_issuer_is_revoked_and_its_role_
   name_goes`. The guest authority cannot sign a member's name.
6. A device without Koi that uses the gateway's resolver resolves a mesh
   name. **Passed on the stand-in; open on the gateway.** With the stand-in's
   unbound forwarding `home.internal` to the LAN-names holder A, D resolved
   `a.home.internal` (member), `gw.home.internal` (guest, roster address),
   `acme.home.internal` (the issuer) and `example.com` (as before).
7. The signing-request route and the bundle route each complete. **Passed
   on the stand-in; open on the gateway.** `printer` (signing-request): D's
   own request, signed by `koi certmesh guest sign` on A. `camera` (bundle):
   `koi certmesh guest bundle`, whose subject carries the label. `guest
   list` shows "bundle (weakest route ...)". curl and Chromium on A accepted
   both, served on D. In process: `web::tests::the_signing_request_and_
   bundle_routes_complete`.
8. The guide lists every step done by hand on the appliance. **Passed on the
   stand-in; open on the gateway.** The lab prints the six steps it took on
   the stand-in, and the kit maps them to OPNsense (seven, with the renewal
   interval). Line 8 on the gateway compares them with what the owner does.

Effort budget, "Add an appliance": on the stand-in, one approval, one import
and three pasted values, plus the appliance's own settings (the resolver
forward, the renewal schedule, the admin certificate, the list).

Findings and limits:

- **An account bound but not yet recorded is lost with a lost issuer.** The
  issuer holds it until the next approval records it. A guest bound just
  before its issuer is lost needs a new binding (L3 assumes an approval
  between). Any approval records it, so the window is until the operator's
  next approval.
- **Koi opens no firewall port for the guest listener.** The installer's
  rule covers the peer port only. On the holder, the operator opens the
  guest port by hand. The installer's port plan does not reserve it either.
- **One account per guest.** A second binding replaces the guest's account
  at the next approval. The old account stops at the holder that did not
  bind it.
- **The guest certificate's lifetime (30 days) needs a client that renews
  well inside it.** OPNsense's ACME plugin defaults to 60 days, so the kit
  sets 10 days.
- **ES256 accounts only**, as before. Row 0.9 records what the gateway's
  client makes.
- **http-01 follows no redirect.** It and dns-01 go to the roster address.
  A guest that moves needs an approval with its new address.

Checks (2026-12-18, this tree): `cargo clippy --workspace --all-targets
--locked -- -D warnings` passed here and on Linux in a container
(rust:slim). `cargo test --locked -p koi-acme -p koi-certmesh -p
koi-compose -p koi-common` (the architecture test among them) and `-p
koi-net --bins` passed here. `cargo fmt --all --check` and `sh
scripts/lint-surfaces.sh` passed. Fuzz: `FUZZ_SECONDS=20
certmesh-fuzz-on-change.sh HEAD` (container) ran all twelve targets with
no crash, because `document.rs` changed. The new targets are `guests` (the
binding request, a binding's key id and MAC, the names an account asks
for, a guest's account key, and the signing-request reader), 0 -> 735,
and `acme_eab` (a newAccount JWS and the binding inside it), 0 -> 1392.
The others: document 365 -> 372, proof 134 -> 135, cosign 34 -> 34,
container 274 -> 278, join_string 183 -> 183, messages 483 -> 500,
web_root 823 -> 855, operation 896 -> 899, recovery 145 -> 155, web 982
-> 1032. `sh scripts/lab/certmesh-guests.sh` passed on the final tree, as
recorded above. The two earlier runs that failed were the lab's own steps:
lego's random renewal delay, and lego 4.9.1 asking for the binding's flags.
`sh scripts/lab/certmesh-web.sh` (Gate 7, with the same binary) passed. Not run: the Gate 2 to 5 daemon tests, `certmesh-recover.sh`,
and the whole workspace suite.

## Phase 9: retire and document

Working tree on `aeb007e9`, 2026-12-18. Nothing here is committed yet.

**Retired.** Pure deletions: the workspace dependencies `rustls-pemfile` and
`ipnet` (no crate used them); `toml` from `koi-config`, `koi-config` from
`koi-dns` and `koi-proxy`, `tokio-stream` from `koi-runtime` and `subtle`
from `koi-crypto` (each unused where declared; cargo 1.100's
unused-dependency warnings named them, and the workspace checks with none
left); `koi_crypto::pinning::fingerprints_match` and its three tests (no
caller); the lock lines those freed, in `Cargo.lock` and `fuzz/Cargo.lock`;
and `tools/certmesh-lab/resolved/` (the row 0.7 resolver trial, which
nothing runs any more; its result is in the Phase 0 rows). A dependency
still used elsewhere stays. Comments that described the earlier Certmesh
(CA keys, mTLS, the enrollment pump, ceremony types) now say what the code
does.

**Documented.** [The Certmesh guide](../guides/certmesh.md) now walks the
journeys: before you start, founding, adding, serving, removing, keepers
and duties, recovering, leaving, guests and appliances, and a reference.
New: [the Certmesh security model](../reference/certmesh-security.md).
Rewritten: [ports](../reference/ports.md), every port from the code with
its default, key and who may reach it. Fixed: the Certmesh sections of
[the HTTP API](../reference/http-api.md),
[the route matrix](../reference/http-route-auth-matrix.md) and
[the CLI](../reference/cli.md); [the format](../reference/certmesh-format.md)
gains the third sealed secret (the web authority's working copy) and the
guest binding request (section 15), the two things the code had that it
lacked. The release notes are under Unreleased in the
[changelog](../../CHANGELOG.md). [The surface ledger](../SURFACES.md) gains
rows for joining, the installer's scope and firewall step, the Gate 9 token
guard and the upgrade lab.

### Gate 9

1. **No code path for an online CA key, CA backup, restore or promotion,
   request or admission files, or a token that changes a mesh. Passed after
   a fix.** `git grep -niE` over `crates`, `packages`, `scripts`, `tools`,
   `packaging`, `docker`, `fuzz`, the installers, `.github` and `site` for
   `ca[-_ ]?key|ca_cert|CaKey|issuing_ca`, `backup|restore_ca|promot`,
   `enroll|admission|request[-_]file|approval[-_]file|requests?\.json`,
   `unlock|auto-unlock|bearer|admin[-_]token|mesh[-_]token` and `mtls`
   finds none in Certmesh: the hits are openssl's `-CAkey` in lab scripts
   that make test leaves, `persist.rs` transaction backups, Windows'
   `FILE_FLAG_BACKUP_SEMANTICS`, the mDNS provider's promotion, ACME's
   "closed enrollment" (external account binding) and the authenticator
   code's enrollment URI. **Finding: a daemon token alone could pin a
   machine to any mesh.** `POST /v1/certmesh/pin` and `/offer` took the
   token, not local administration. An idle Koi for the whole machine given
   a pin follows that mesh's rosters; on Windows its service then installs
   that mesh's web root. Fixed: both moved to the local authority socket
   (`pin`, `offer`, administrators only); the HTTP routes are gone. A route
   test (`http::tests::a_token_reaches_reads_and_prepare_only`: every
   `/v1/certmesh` route is a read except `prepare`, which signs nothing)
   and the daemon test
   `gate3_http_prepares_and_nothing_with_a_token_approves` (found, approve,
   join, pin and offer refused with a token) hold it.
   `a_koi_run_as_a_user_starts_no_certmesh_and_offers_the_machine_install`
   also asks for `pin` as a user and is refused; it skips itself under a
   service account, so it did not run in the root container. What a token
   still does:
   reads, `prepare`, and `PUT /v1/dns/txt` for this machine's own ACME
   challenge. Not checked: whether a token-added static DNS entry can
   shadow a mesh name.
2. **The repository checks pass, but for the whole workspace test suite,
   which this phase did not run.** Windows: `cargo check --workspace
   --all-targets --locked`, `cargo clippy --workspace --all-targets --locked
   -- -D warnings`, `cargo fmt --all --check`, `cargo audit` (here and in
   `fuzz`, warnings only), `bash scripts/lint-surfaces.sh`,
   `bash scripts/check-doc-leaks.sh`, `bash scripts/check-publish-list.sh`,
   `./scripts/AiDocDist.ps1 -Validate` (five warnings about source paths in
   `docs/ux`, there before), `node --test scripts/ai-doc-dist.test.mjs`, the
   Node contracts of `ci.yml` but the installer test (71 passed) and the
   Python client tests. Linux, in containers: `clippy -D warnings` on the
   workspace (rust 1.100.1), the installer contract
   `scripts/bootstrap-installers.test.mjs` (it fails on Windows at its tar
   step), and `sh scripts/lab/certmesh-daemons.sh`: 28 of 29 passed in one
   run; P9 failed its rounds while Windows builds ran beside it, the timing
   sensitivity Phase 4 recorded, and passed alone in round 2. Changed crates'
   tests: `koi-certmesh` (136 passed), `koi-crypto`, `koi-config`,
   `koi-dns`, `koi-proxy`, `koi-runtime`, `koi-ui`, `koi-mcp`,
   `koi-common` and `koi-net --bins`, all passed on Windows. Not run: the
   whole workspace suite, the fuzzers (no reader they cover changed), the
   Windows GNU and MSRV jobs.
3. **No code reads, converts or detects the earlier Certmesh state, and an
   upgraded machine keeps every setting unrelated to Certmesh through
   upgrade and uninstall. Passed on Linux in a container; Windows not run.**
   The earlier file names, from `certmesh_paths.rs` before `ce029cc2`
   (`ca-key.enc`, `ca-cert.pem`, `unlock-slots.json`, `auth.json`,
   `roster.json`, `member.json`, `invites.json`, `machine.bind`,
   `totp-throttle.json`, `certmesh-audit.log`, `auto-unlock-key`,
   `acme/accounts.json`, `.koi-certmesh-credential-cleanup`,
   `pending-certificate-reload.json`), match nothing in the code but new
   names that contain them (`roster-invites.json`, `koi-acme`'s own
   `accounts.json`, the web branch's `acme-accounts.json`). The earlier
   folder `certmesh/` is not read; the new state lives in
   `state/certmesh`. `sh scripts/lab/certmesh-upgrade.sh`, run 2026-12-18
   12:45 UTC, 68 s: Debian 13 with systemd 257, OLD built from
   `git archive 2fcca529`, NEW from this tree, debug builds. OLD installed
   for the machine with an operator, then set: three config keys
   (`dns_zone`, `dns_qps`, `no_udp`), two static DNS entries, a proxy entry,
   a health check. NEW's `koi install --machine` over it kept each, working
   (Koi's DNS answers, the proxy forwards, UDP stays off) and the config and
   settings files byte for byte. `koi uninstall` removed the service, the
   web-root units and the `koi` account and kept the binary and every
   settings file; a reinstall over the kept data came back with every
   setting. An mDNS registration is a lease the CLI holds, which OLD's own
   restart drops, so there is nothing of it to carry. Three findings, two
   fixed: a reinstall over the kept data crash-looped ("Permission
   denied": the installer wrote `local-access.json` as root, and systemd
   re-owns the state folder only when its top is not the account's
   already), fixed by giving that file to the account at install; and
   uninstall left 16 entries owned by the removed account's uid, fixed by
   giving the data folder back to root before the account goes. Both pass
   in the run above. The third stays and the
   [upgrade guide](../guides/upgrading.md) now says it: `koi install`
   records the installing account as the local operator unless
   `--operator` is given again, as it did before this branch. Left after
   uninstall, all Certmesh: `/etc/koi/certmesh-web-root.lock`,
   `/var/lib/koi/sealed` and `state/certmesh/web`. Not proven: Windows,
   macOS, OpenRC, trust roots, tokens, the port keys, release builds.
4. **Every claim in the guides points at the gate that proved it. Passed
   for the Certmesh guide; checked by reading.** Each section of
   [the guide](../guides/certmesh.md) from founding to guests names its gate
   and line, and carries one of the guide's labels: proven on two real
   Linux machines, on Linux in containers, on Linux daemons as root, in
   process, or not yet proven on Windows (the Windows kits are written, not
   run). The other pages that mention Certmesh
   (README, GUIDE, CONTAINERS, SECURITY, the docs index, the launch page)
   point at the guide or the security page rather than restate them. No
   journey is described that no gate proved; the Gate 8 lines that passed only on the stand-in say
   so.

## Phase 10: review and trials

Tree: `e88ac9fb`, 2026-12-18. Nothing here is committed yet. What an agent
on the implementing side can do for Phase 10 is the long fuzz run, the
reviewer's package, the two trial kits and a check of the effort budgets
against the command line. It cannot do the review, the installed
demonstrations or the operator trials, and ticks none of them.

Written:

- [The independent reviewer's package](../reviews/certmesh-roster-review-package.md):
  scope (the format, the key check inside TLS, recovery), the threat model
  and trust boundaries, where each piece lives, the hostile cases with
  where each is proven, the named limits, what is not proven, how to run
  every test and lab, and the questions for the reviewer.
- `tools/certmesh-trials/demonstrations.md`: the six demonstrations as
  steps on fresh machines from a tagged, checksummed release, the matrix
  runs (each operating system in each role), what to record and each pass
  condition, with the lab script that rehearses each one named as a
  rehearsal only.
- `tools/certmesh-trials/operator-trial.md`: recruitment from outside the
  implementing team, the four tasks from the documentation alone, a
  recording sheet per attempt, the budgets, and the rule that all five stay
  in the count.
- `scripts/certmesh-fuzz-on-change.sh --long`: `--until-plateau 3600` with
  a cap of 4 hours per target (`FUZZ_MAX_SECONDS`), 12 targets at once
  (`FUZZ_JOBS`), each target's libFuzzer output in `FUZZ_LOG_DIR`, one
  result line per target (time, edges, features, corpus, peak RSS against
  the limit; "capped" is not a pass), and a finding in any target stops the
  others at their next chunk.

### Gate 10

1. Every review finding is fixed or accepted by the owner in writing.
   **Open**: the package is written; no independent reviewer has been
   engaged.
2. The long fuzzing run found nothing on the exact code. **Failed: a
   crash.** `bash scripts/certmesh-fuzz-on-change.sh --long --all`
   (Linux, in a container: the fuzz image, `rust:slim` with nightly cargo
   and cargo-fuzz, 12 targets at once, 2026-12-18). The `web` target
   panicked in its first chunk, after 721,607 runs (about 6 minutes):
   `crates/koi-certmesh/src/web/branch.rs:1393`, "end byte index 46 is not
   a char boundary". `hex_bytes` checks the length of a hex string in bytes
   and then slices it two bytes at a time, so a string holding a multi-byte
   character panics at the slice. Minimized with `cargo fuzz tmin` to 34
   bytes, `{"op":"web-renew","key":"䑡4"}`, kept under
   `fuzz/artifacts/web/` (git-ignored) as
   `minimized-from-a6ea4c465e206c722e4d202644f7ae3d226c21cc`; the original
   is `crash-3af538d1e04e3f7779f9d17da627e9e883facfcb`. Reproduce with
   `cargo +nightly fuzz run --fuzz-dir fuzz web
   fuzz/artifacts/web/minimized-from-a6ea4c465e206c722e4d202644f7ae3d226c21cc`
   in the fuzz image. Who reaches it, read from the code and not tested on
   a daemon: `Branch::answer` serves `web-renew` and `web-guest-renew` to a
   key this machine accepts (`node/operations.rs`), so a listed member can
   send it over its Joined link. The call runs in a task of its own, so the
   panic ends that task; the link's count of operations in flight is not
   given back (`links/joined.rs`). `hex_bytes` also reads the guest
   accounts file at start (`web/branch.rs:272`). Fixed afterwards:
   `hex_bytes` refuses a string that is not ASCII
   (`a_key_with_a_multi_byte_character_is_refused_not_a_panic`, and the
   input is kept as `fuzz/corpus/web/regression-non-ascii-key`), and a
   Joined link gives an answering place back when its task ends, panic or
   not (`links/joined.rs`, `Place`). The line still fails until the long
   run passes on the fixed tree.
   The other eleven targets stopped after their first 10-minute chunk, as
   the script does after a finding, so none reached a plateau. Their first
   chunk, for the record (no crash, hang or allocation over the limits
   64 MiB per allocation and 2,048 MB resident):

   | Target | Time | Edges (cov) | Features (ft) | Corpus | Peak RSS |
   | --- | --- | --- | --- | --- | --- |
   | document | 600 s | 882 | 1,791 | 372 -> 403 | 452 MB |
   | proof | 600 s | 825 | 1,119 | 135 -> 146 | 429 MB |
   | cosign | 600 s | 150 | 163 | 34 -> 34 | 535 MB |
   | container | 600 s | 820 | 1,431 | 278 -> 327 | 483 MB |
   | join_string | 600 s | 341 | 1,170 | 183 -> 184 | 621 MB |
   | messages | 600 s | 1,199 | 4,200 | 500 -> 586 | 382 MB |
   | web_root | 600 s | 2,133 | 5,459 | 855 -> 1,032 | 421 MB |
   | operation | 600 s | 993 | 2,745 | 899 -> 929 | 526 MB |
   | recovery | 600 s | 1,131 | 2,113 | 155 -> 183 | 491 MB |
   | web | about 370 s | 3,768 at start | 7,860 at start | 1,032, not merged | 462 MB; **crash** |
   | guests | 600 s | 2,630 | 6,711 | 735 -> 1,402 | 465 MB |
   | acme_eab | 600 s | 1,753 | 5,048 | 1,392 -> 1,711 | 527 MB |

   The new inputs of the eleven were merged into `fuzz/corpus/`, as the
   script does (uncommitted).
3. The demonstrations pass on the matrix, the third on day two. **Open**:
   the kit is written, nothing is run. Windows rows wait for the Windows
   kits; on this tree a Windows client has no name rule, so demonstration 2
   is expected to fail there.
4. The five attempts are recorded. **Open**: the kit is written; no
   operator has been recruited.
5. Every effort budget is met in those attempts. **Open**: no attempt has
   run. What the command line asks for today is below.

### Effort budgets against the command line

Counted from the code (`crates/koi/src/commands/certmesh.rs`,
`certmesh_recovery.rs`), the help of this tree's `koi` and the lab
scripts' recorded runs. No lab was run again for this check.

| Budget | Result |
| --- | --- |
| Found: one command, the sheet, one type-back | **Meets in the lab** (Linux, in containers, `certmesh-found.sh`, Gate 3): `koi certmesh found` prints the sheet, asks for three words and signs with no other prompt. Koi installed for the whole machine comes first, which this budget does not count. Windows not run |
| Add N machines: one approval to open the window, one string per machine delivered by the installer, one approval to admit; nothing typed per machine unless the phrase is the evidence | **Missed as first counted** (one `invite NAME` per machine). **After the owner's ruling, meets on Linux daemons, as root, and on Windows with private daemons as Local System** (one machine, `tools/certmesh-lab/name-rule-windows.ps1`): `koi certmesh invite all` (one approval opens a name-and-address window and prints one string for every machine), each machine joins with it, and `koi certmesh admit` with no evidence admits both with one yes, recorded as the weakest kind (`gate4_invite_all_admits_every_machine_shown_with_one_yes`; the review rule in process, `invite_all_admits_everyone_shown_as_the_weakest_and_only_in_its_window`; manual mode refuses it, `gate4_a_manual_mesh_refuses_a_window_for_name_and_address`). Not run installed |
| Serve an application: one command on the serving machine, nothing on any client | **Meets in the lab on Linux** (`certmesh-web.sh`, Gate 7 line 1: `koi proxy add`, nothing on A; Chromium, Firefox and curl). **Meets on a Windows client, installed, for Chrome, Edge and PowerShell**, against Linux machines on a LAN, with nothing done on Windows after joining ("Gate 7 on Windows, installed", below); curl.exe needs `--ssl-revoke-best-effort` |
| Add an appliance (day two): one approval, one import, three pasted values | **Missed for a mesh's first appliance as first counted** (two duty approvals and the guest port opened by hand). **After the owner's ruling (day zero), meets on Linux, in containers**: `scripts/lab/certmesh-day-zero.sh`, below. Not on the gateway; Windows not run |
| Remove a machine: one approval after a preview | **Meets in the lab**: `koi certmesh remove NAME` prints the preview's summary and asks `yes` (Gate 5 line 1 on daemons; the web lab removes a member installed) |
| Replace a duty holder: one approval | **Meets in the lab**: `koi certmesh duty move FROM TO` makes one change with both duties and one approval (code); daemons ran `duty assign` (Gate 5 line 4); restoring after the only keeper is lost is in process only (line 5) |
| Recover the operator's computer: install, the words, one confirmation; after a theft, also its date | **Meets in the lab after a loss** (`certmesh-recover.sh`, Gate 6 line 1), except that the lab passed `--at ADDRESS:PORT`: whether mDNS alone finds the members is not tested. **After a theft, missed as first counted** (`--restore NAME` per machine, the words typed twice). **After the owner's ruling, the history replaces the date**: `recover` asks for the last change the operator made and undoes the rest with one yes, the words typed once. **Proven in process** with a thief that removes two machines and admits its own (`one_recovery_restores_every_machine_a_thief_removed_while_the_thief_keeps_signing`: the history, the pick, both restored and the thief's dropped). On Linux daemons, as root, every recovery test answers the new question with Enter (undo nothing) and passes (Gate 6, 2026-12-18); no daemon run picks an earlier change |
| Replace the words: one command, the old words, the new sheet, one type-back | **Meets in the lab**: `koi certmesh replace-words` asks for the old words, prints the new sheet, asks for three words and signs with no other prompt (code; Gate 6 line 11 on daemons as root). Not run installed |
| Leave: one local command | **Meets in the lab**: `koi certmesh leave`, and `LEAVE` typed (or `--yes`); installed (`certmesh-recover.sh`, `certmesh-web.sh`) |
| Routine upkeep: none with a keeper while any approval reaches the mesh within two years; one approval every six months in manual mode or with no keeper | **Not measurable without operators** or months of time: the daemon reads the wall clock. In process with an injected clock it holds (Gate 7 lines 3, 4 and 6: keepers renew for 400 days with no approval; in manual mode one approval after the threshold renews every member). The two-year bound itself was not run |

As first counted, two budgets missed (Add N machines, and Recover after a
theft) and two missed on a row (Serve on a Windows client, the first
appliance). The owner ruled on three, 2026-12-18, and the steps changed
(ADR-048, Revisions): `invite all`, recovery's history, and a first
appliance that works on day zero. Serving on a Windows client now meets,
installed, for Chrome, Edge and PowerShell (below).

### Day zero, 2026-12-18

`sh scripts/lab/certmesh-day-zero.sh`, tree `e644b584` with the day-zero
changes. **Passed, Linux, in containers**: Debian 13 member A with systemd
and UFW active, set to deny everything incoming before Koi; G, a Linux
container standing in for the appliance (unbound, lego, no Koi).

- `koi install --machine` opened the peer port (TCP 5642), the guest port
  (TCP 5646) and DNS (UDP and TCP 53) for the private ranges, 24 UFW rules.
- `koi certmesh found`, then `koi certmesh guest add gw ADDRESS` and one
  yes. No member held the guest-issuer or LAN-names duty, so the approval
  gave both to A, the only keeper, and the command printed the root, the
  ACME directory, the key id, the HMAC key, the name and the resolver
  forward (A's address, port 53).
- G imported the printed root, forwarded the printed domain to the printed
  server, and lego obtained `gw.home.internal` with the printed directory,
  key id and HMAC key (http-01), issued by A's guest authority.
- `koi uninstall` left no Koi rule in UFW.

The first run failed and found a defect: the binding was released about a
second before the guest listener was up, so it carried no directory. The
guest issuer now refuses a binding until it serves guests, and `guest add`
asks again for up to 15 seconds. Not run: Windows (the guest port's rule is
added to the Windows firewall step, unrun), firewalld, a real appliance.
The lab scripts `certmesh-recover.sh` and `certmesh-web.sh` now answer the
history question; they were not run again.

### The Windows name rule, 2026-12-18

`koi_dns::name_rule` is the name rule as one capability with an adapter
per system. On Linux it is the systemd-resolved link the root step sets,
moved there unchanged from the command. On Windows it is one NRPT rule for
`.suffix` naming 127.0.0.1, marked as Koi's by its comment. The service
sets it from the suffix the held roster carries and removes it when the
machine leaves. NRPT asks port 53 only, so a daemon whose DNS is on another
port sets no rule and logs why.

Found while building it, and fixed: the service's web-root task acted on
the branch's empty starting value. Every service start removed the web
root from `LocalMachine\Root` and installed it again once the roster was
stepped. Both tasks now wait for the branch's first value (or 60 s with
none: a machine in no mesh) before they act.

`tools/certmesh-lab/name-rule-windows.ps1`, run twice: **passed, Windows 11
Pro, a private daemon run as Local System by a scheduled task** (not the
installed service), tree `1ec25e67` with these changes, debug build.

- The rule appeared within seconds of founding: `.home.internal` to
  `127.0.0.1`.
- `probe.home.internal`, a guest only Koi's DNS knows (127.0.0.77),
  resolved through the DNS Client (`Resolve-DnsName -DnsOnly`, which
  applies NRPT). Before the run it did not resolve.
- A name outside the suffix resolved before, during and after.
- Through a kill and restart, 27 looks over 75 s (past the 60 s wait) found
  the same rule and the same root every time.
- `leave --yes` removed the rule and the root, the probe name stopped
  resolving, and outside names kept resolving.

On this machine Internet Connection Sharing holds `0.0.0.0:53`. Koi's DNS
bound each address instead, `127.0.0.1:53` included, and answered the
rule's queries. Cleanup left no task, rule, root or folder. The first run's
folder needed Local System to remove it, because Koi's private folders
admit it alone; the kit now removes them as Local System. The installed
service and a Windows browser opening a mesh name ran later ("Gate 7 on
Windows, installed"), and so did `NT SERVICE\koi` ("Row 0.10 on Windows").

### Distrust on Windows, 2026-12-18

Row 0.2's Windows half first (the table above): Chrome and Edge refuse a
chain through an authority in `LocalMachine\Disallowed`, Schannel as
`curl.exe` uses it does not. So the service now does what the root step
does on Linux, with Windows' store: the branch publishes the authorities
`web::distrusted` names for the held roster, and `koi_trust::distrust`
keeps exactly those, among the ones Koi put there, in the machine's
Untrusted Certificates store. Koi records its own entries in the branch's
folder and touches no other certificate there. Leaving empties it.

`tools/certmesh-lab/name-rule-windows.ps1` gained a second private daemon,
B, run as Local System like A, with no DNS. **Passed, Windows 11, private
daemons as Local System**, the run after the two above:

- `koi certmesh invite all` and one yes printed a join string; B joined
  with it; one `koi certmesh admit` and a yes admitted B (roster 3).
- B was stopped, so only A acted on the machine's stores, as on a machine
  of its own. Before the removal no mesh authority was distrusted.
- `koi certmesh remove b` and a yes (roster 4): within seconds
  `LocalMachine\Disallowed` held `CN=Koi web authority b.home.internal`
  and nothing else of Koi's.
- `leave --yes` emptied it, with the name rule and the web root.

Cleanup left nothing. A browser refusing a removed machine's own chain on
Windows ran afterwards, installed (next section). Not run: a keeper's
renewal authority distrusted after the keeper is removed.

### Gate 7 on Windows, installed, 2026-12-18

At the owner's word, this Windows 11 machine's own Koi services were set
aside for the run (one stopped, one running) and this tree's build was
installed with `koi install --machine --join -`. Two Linux machines on the
same LAN (one CachyOS with UFW denying incoming, one Debian 13 with no
firewall) ran this tree's build with `koi install --machine`. The first
founded with the type-back and `invite all`; this machine and then the
second joined with join strings, each admitted with one `koi certmesh
admit`. Each Linux machine served an HTTP backend behind `koi proxy add app
--listen 443`. Clients ran on Windows as the person, unelevated, with
fresh profiles and no resolver flags: **Chrome 159.0.8154.107, Edge
159.0.4402.55, curl.exe 8.23.0 (Schannel) and PowerShell 7's
`Invoke-WebRequest`, on Windows 11**. Acceptance was read from the
backend's log of User-Agents (Koi's own backend checks carry none), since
Edge's launcher exits before its headless page prints.

- Joining: the installed service ran as Local System (the row 0.10
  fallback; `NT SERVICE\koi` did not run). It set the NRPT rule and
  installed the web root as soon as it was admitted; Windows' resolver
  answered the first machine's name with its LAN address.
- Line 1: Chrome, Edge and PowerShell opened `https://<member>/app` on both
  Linux machines; curl.exe as above.
- Line 8: the first machine removed the second (roster 4). Results as
  above; the controls were the same commands against the first machine.
- Line 12: as above. Every Koi service, rule, root, distrusted authority,
  file and firewall rule of the run was removed, and the machines' own
  services and state were put back.

Found here:

- **Linux's firewall step opened the configured ports, not the run the
  installer chose.** On the Debian machine another program held 5641, so
  install shifted the run to 5651-5654 and wrote it, but the firewall
  message named peer port 5642. Windows reloads the configuration after
  writing the plan; Linux did not. That machine had no firewall, so
  nothing was opened wrongly here. **Fixed**: the firewall step reads the
  peer port from `/etc/koi/config.toml`, the file the service reads
  (`the_firewall_opens_the_peer_port_install_wrote`). Checked on the
  CachyOS machine with UFW active and 5641 held by another program: before
  the fix install opened 5642 while shifting to 5651-5654; after it, UFW
  allowed 5652 from private networks, and uninstall removed every rule.
  An earlier attempt that re-read the configuration as Windows does passed
  its test and failed on the host: under sudo the default path is root's
  own, not the service's.
- **Row 0.2 and Schannel.** Here Schannel refused the removed machine's
  chain; in row 0.2's trial it accepted a chain through a distrusted
  authority. The difference is not explained.
- **curl.exe's default revocation check refuses mesh certificates.** Leaves
  carry no CRL distribution point and no OCSP address, so Schannel cannot
  check them and refuses unless told best-effort. Browsers do not need
  revocation data.
- **The Windows installer opened DNS (53), mDNS (5353) and Pond (5644) for
  every network profile**; only the Certmesh peer and guest ports were
  limited to private networks. This machine's network was Public, and
  Koi's DNS listened on its LAN address. **Fixed at the owner's word**:
  every rule the installer makes is for the private profile only. Checked
  with a real install on this machine (no join): all six rules (mDNS, Pond,
  DNS UDP and TCP, the peer and guest ports) had profile Private, and
  uninstall removed them. Not shown: a Public network refused. On this
  machine Windows Firewall's Private and Public profiles are off (only
  Domain is on), so nothing filters its Public network whatever the rules
  say; the service's own check logged that no enabled profile applies, for
  each port.
- **Uninstall leaves state.** On Windows it could not delete `koi.exe`
  ("Access is denied") and left `sealed` and `state` in
  `C:\ProgramData\koi`, besides the logs it keeps on purpose. On Linux it
  left `/etc/koi` (the port run and an empty lock), `/var/lib/koi` and
  `/usr/local/bin/koi`. `leave` kept the machine's web key
  (`certmesh/web/key`), which the branch reused on a later join, so a key
  that certificates still name stayed on disk after leave and uninstall.
  Gate 7 line 12 asks only that leaving restore the resolver and the trust
  store, which held. **Two fixed**:
  - The `koi.exe` uninstall ran was the one it was deleting: Windows does
    not delete a running program. Uninstall now deletes it once it exits,
    and its folder when that is then empty, through a hidden helper.
    Checked on this machine: the first attempt left `koi.exe` again,
    because Windows PowerShell started detached has no console and exits
    without running anything (started each way here: only the windowless
    one ran). Started windowless, the next uninstall from
    `C:\Program Files\Koi\koi.exe` left neither the program nor its folder.
  - Leaving replaces the web key with a new one
    (`leaving_replaces_the_web_key`). Not checked on an install.

  `sealed`, `state` and Linux's leftovers are unchanged: uninstall keeps
  application data for a reinstall, as the install guide says.

### Windows as the serving machine, 2026-12-18

The same Windows machine, installed the same way as above (Local System),
joined a mesh the CachyOS machine founded and served an HTTP backend on
loopback behind `koi proxy add app --listen 443`. Clients ran on the
CachyOS machine as its person, unelevated, with no resolver flags. The
Windows member's name resolved to its LAN address through Koi's name rule
on the CachyOS machine.

- Line 1 with Windows serving: **Firefox 158.0.1 (headless) and curl 8.23.0
  (OpenSSL 3.6.5), on CachyOS** opened `https://<windows member>/app`; the
  backend logged both User-Agents, and Firefox's screenshot shows the page.
  Firefox opened the CachyOS machine's own app too (control).
- Chromium 154 (headless) on CachyOS timed out against both apps, the
  control included, after connecting and starting its certificate check.
  Its net log shows no certificate error. Counted neither way.

Found here:

- **On Windows `koi proxy add` broke every later command.** The proxy keeps
  its entries in `C:\ProgramData\koi\config.toml`, which on Windows is also
  Koi's configuration file. With no file there, it created one holding only
  its own section, and every later `koi` command refused it ("missing field
  `version`"). The service reads the same file, strictly, at its next start.
  On Linux the two are different files. **Fixed**: a file holding only the
  proxy's section parses, and settings without a version are still refused
  (`a_file_the_proxy_created_parses_and_settings_still_need_a_version`).
  Not rechecked on an install; the run went on after `version = 1` was
  added to the file by hand.
- **Leaving left Firefox managed on Linux.** Removing Koi's entry from
  `/etc/firefox/policies/policies.json` left
  `{"policies":{"Certificates":{"Install":[]}}}`, and a removal with no file
  there created one; Firefox treats any policies file as a managed browser.
  Seen on the CachyOS machine at teardown, a file no package owns. **Fixed**:
  removal takes back the containers Koi added once they are empty, deletes
  the file when nothing is left, creates none, and keeps the owner's own
  policies as they were (`removal_takes_back_what_koi_added_and_nothing_else`).
  The CachyOS machine's file was moved aside by hand.

### Row 0.10 on Windows, 2026-12-18

The same machine, this tree's build installed with `koi install
--machine` (no join), then the service stopped and moved to `NT
SERVICE\koi` as the owner kit does. The folders its first start had made as
Local System were removed, keeping the installer's two records
(`installation.json`, `local-access.json`), so the virtual account would
make its private folders itself.

- With the kit's grant, Modify on `C:\ProgramData\koi`, the service stopped
  at once, three times, then stayed down: "icacls failed ... Access is
  denied", logged when it prepared its data folder. Koi sets that folder's
  permissions at every start, which needs Full control. The kit is fixed
  (Full control, and it takes back the folders the first start made) and
  has not run since.
- With Full control the service ran as `NT SERVICE\koi`, and status named
  the account with its `S-1-5-80` SID. It joined the CachyOS machine's mesh.
  The founder held the request back, as it should, while the machine's
  earlier entry held the name; once that was removed, one admit listed it
  (roster 4). It was issued its web certificate.
- **Refused for this account**: the web root in `LocalMachine\Root` ("requires
  elevated privileges") and the name rule ("Add-DnsClientNrptRule : Failed to
  load the NRPT information"). The service warned and retried for the rest
  of the run; neither ever settled.
- Not exercised: distrust. Koi distrusts only authorities a machine has
  seen, and this fresh member had seen no removed one. It writes the same
  machine stores the root step was refused.
- `koi certmesh leave` as `NT SERVICE\koi` left the mesh and removed its
  files.

So the virtual account can run the mesh but not the machine-wide trust and
name work, and `koi install` stays on Local System (plan D1, unchanged). The
account could do that work only if it were given write access to the
machine's root store and the NRPT policy. That would give it the reach that
makes Local System a concern; the decision is the owner's. Row 0.10 stays
open. Not run: founding as `NT SERVICE\koi`, and the kit's standard-account
check.

Cleanup: both of this machine's own Koi services and their state, and the
CachyOS machine's paused service, binary and state, were put back. No Koi
firewall rule, NRPT rule, root or distrusted authority was left on
Windows. On CachyOS only a Koi anchor from before these runs and an empty
`/etc/firefox` that no package owns were left.

Lines 2, 7, 9 and 11 with Windows ran next (below). Not run: Firefox on
Windows, and a Chromium client against a Windows member.

### Gate 7 lines 2, 7, 9 and 11 with Windows, 2026-12-18

The same Windows machine, this tree's build installed with `koi install
--machine` (Local System), joined a mesh the CachyOS machine founded with
`invite all`; the Debian machine joined too, and one admit listed both.
Clients as above: on Windows, Chrome 159.0.8154.107, Edge 159.0.4402.55
and curl.exe 8.23.0, as the person, unelevated; on CachyOS, Firefox 158.0.1
(headless) and curl 8.23.0 (OpenSSL 3.6.5). Chains served by hand (line 7,
the old chains of lines 9 and 11, and line 2's files) were served by a
small Python TLS server that logs each request's User-Agent; acceptance
was read from those logs. On Windows the hand signing (OpenSSL 3.5.7) and
those servers ran as Local System through scheduled tasks, from a folder
only Local System and Administrators could open; the signing read the
machine-authority key and deleted its converted copy when done. The
removed machines were restored with `koi certmesh recover --since
<minute> --restore NAME --keep-operators` and the words. Results are under
each line in Gate 7, above. The scripts, with the machines made
parameters, are in `scripts/lab/certmesh-gate7-windows`.

Found here:

- **On Windows the web files' key was readable by every local user.**
  `koi certmesh web files` wrote `key.pem` the way it writes the
  certificates, so the key took the folder's inherited permissions; under
  `C:\ProgramData` those let every local user read it. On Linux it was
  made 0600 only after it was written. Found by reading the code before
  the run. **Fixed**: the key goes through Koi's one private writer,
  private to Koi's account before a byte of it is written
  (`the_files_key_is_private_to_koi`). Checked on this install: an
  ordinary user was refused `key.pem` and could read `cert.pem` beside it,
  and even an elevated administrator was refused the key's permissions. A
  server that reads the key runs as root or Local System, or the reload
  command, which runs as Koi's account, gives it access (install guide).
- **The web status kept saying HTTPS fails closed after a keeper had
  signed.** Right after the Windows member's restore, `koi certmesh web
  status` showed `chain: keeper` with the note "No usable machine web
  authority: HTTPS to this machine fails closed until an approval or a
  keeper signs one", while the member served its new chain. Each step
  carried the last note forward and nothing cleared it; a failure to
  replace the web key, written during a step, was overwritten by that
  step's status; and the two guest notes had runs of spaces in the middle
  of a sentence. **Fixed**: each step rebuilds the note from what holds
  then, the guest step adds its own, and a failed key replacement is
  reported (two assertions in
  `manual_mode_a_restored_machine_waits_then_the_next_approval_signs_its_new_key`).
  Not checked on an install: the run used the build from before the fix.
- **`recover --since` given the minute the removal ran in restored
  nothing.** The removal ran seconds after 19:08:00 UTC; `--since 19:08`
  said "nothing changed" and refused the restore, and `--since 19:07`
  restored the machine. A kept roster carries each member's own adoption
  time, and recovery takes the earliest any member reports; this Windows
  machine's clock, measured afterwards, ran at least 1 s behind the two
  NTP-synchronised Linux machines, which would date its adoption of the
  removal before 19:08:00. Not proven: the service log that held that
  time went with the teardown. The guide now says to give a time clearly
  before the change.

Cleanup: this machine's own Koi services and state were put back, with no
Koi firewall rule, NRPT rule, root or distrusted authority left. Both
Linux machines' paused services, binaries and state were put back. Linux
`koi uninstall` again left `/usr/local/bin/koi`, `/etc/koi` and
`/var/lib/koi` (above); on the Debian machine, which had none of them
before the run, they were removed by hand, and on CachyOS the empty lock
the last run left in `/etc/koi` was removed. UFW on CachyOS holds its own
four rules, as before.

### Not proven, Phase 10

Everything in Gate 10 but the record of the crash. The long fuzz run has
not passed on any tree; the eleven targets that ran show one chunk each, not
an hour with no new coverage.

## The review of `be2b20a5`, 2026-12-18

The orchestrator's evaluation of `be2b20a5` found one flaw in the rules, which
stops landing, five high findings and more below them. `dev` stays where it is
until the rules and the highs are fixed and a gate report is sent. Each fix
below has one hostile-case test where it guards a real failure; only the
changed crates' tests ran, and the long runs wait for the wrap-up.

- **The stop condition, a stolen standby locks the words out**: fixed in the
  rules. See "Gate 1 again, after the 2026-12-18 revision" in Phase 1.
- **H1, the pin root records came from the service's answer.** On Linux, as
  root, for the machine service, `found`, `join`, the installer's join and
  `recover --apply` wrote the service's `pin` into `/etc/koi/certmesh.pin`,
  the only pin the web-root step trusts, so a compromised Koi account chose
  it. Each now records the pin the command knows itself: the first roster it
  signed, the join string it was given, the mesh the words found. An answer
  that names another pin is refused and nothing is recorded.
  `commands::certmesh::tests::a_service_that_answers_for_another_mesh_is_refused`:
  passed here.
- **H2, the command talked to whatever socket it found first.** The orchestrator
  ruled that checking who answers is the guarantee. `authority::ask` now
  connects through `koi_crypto::private::connect_checked`, which names the
  server before a byte is sent:
  - On Linux, by the uid the kernel recorded when the server listened
    (`SO_PEERCRED`). It must be root, Koi's service account or the caller's own.
  - On Windows, by the folder that holds the socket, opened by handle without
    following a reparse point and held without sharing delete while the
    connection is made. Its owner and every entry must be the caller, Local
    System, Administrators or `NT SERVICE\koi`, since only an account that
    may add a file there can have bound the socket. The server's token is
    not read: an ordinary account could not open a Local System token.

  A root or elevated command therefore refuses a socket that an ordinary
  account planted through `XDG_RUNTIME_DIR` kept by `sudo -E`, or through
  `KOI_DATA_DIR`. The command still looks in the session's runtime folder
  first, then the machine's. Dropping that lookup, as first proposed, would
  have cut a desktop user's `status` off from the machine service, because the
  session sets `XDG_RUNTIME_DIR`. A socket found there and refused is
  reported, never passed over.
  - `private::windows::tests::a_command_refuses_a_socket_in_a_folder_another_account_may_write`:
    **passed here**, in process, with LocalService's entry set on a throwaway
    folder.
  - `private::unix::tests::a_root_command_refuses_a_socket_another_account_serves`:
    **passed, Linux, in a container, as root** (`rust:slim`, `--include-ignored`).
    A thread of the test that changed only its own uid to 65534 serves the
    socket and is refused, then root's own is taken. A new dev-dependency
    feature, `rustix`'s `thread`, makes that change of uid for the test.
- **Koi's Linux account was found by name** (the L finding that the installer
  adopted any account named `koi`, and with it Certmesh's start rule and the
  H2 check). `koi_crypto::private::koi_service_uid` takes the `koi` line
  of `/etc/passwd` only when it is a system account (uid 1 to `SYS_UID_MAX`)
  whose shell refuses a login, and only when the name appears once. The
  installer refuses any other account named `koi` before it changes anything.
  Certmesh no longer starts for a person's account of that name.
  `private::tests::a_persons_account_named_koi_is_not_koi`: passed here and
  in the container.
- **H3, recovery restored on members' word.** `restorable()` added every key a
  member said it refused, so picking the newest roster ("undo nothing")
  restored them, and `build()` let a restore beat a drop of the same key. Now:
  - A machine is restorable only when the picked roster lists it and a
    signed roster shown after it removes it without a later one restoring it.
    With `--restore` and no `--since`, each roster shown is taken in turn as
    the one that listed it.
  - What members say they refuse is shown as a claim
    (`Gathered::claims`) and never acted on.
  - `build()` refuses a key both restored and dropped.
  - The newest roster is the highest shown, kept rosters included. Gate 1's
    rerun saw one failure when a member kept a roster newer than every
    member's own, which left the history ending above the base, so that
    "undo nothing" was not the newest.

  `recovery::tests::a_members_claim_restores_nothing_and_a_dropped_machine_stays_dropped`:
  passed here. Before the change it fails on its first check, since
  picking the newest restored the claimed machine. The other recovery tests,
  the thief's included, still pass. `cargo test --locked -p koi-certmesh`:
  141 passed, 5 ignored.
- **H4, two locks in two orders.** A keeper answering `web-renew` held the
  renewal key's lock while it took the branch's, and the branch's step held
  them the other way round. The renewal key is now reached only through
  `renewal_key()`, which copies it out. After H5, the next key has its own
  lock, and `next_renewal_point()` and `switch_renewal()` take each renewal
  lock alone. No path takes another lock while holding one of them, so there
  is one order by construction.
  `web-renew` and `web-guest-renew` also count each caller: at most four
  authorities an hour for one listed member.
  `web::tests::a_keeper_renews_one_member_only_a_few_times_an_hour`: passed
  here. The lock order has no test: a deadlock is a race that a test would
  catch only by chance. It holds because no code path holds the renewal
  lock while taking another, which the two functions above enforce.
- **H5, what keepers signed outlived a removal.** As approved, "revoke the
  issuer". A roster that removes a member or a guest, with keepers renewing,
  signs every keeper's renewal authority again, over the same key under a
  new name (its common name carries its serial), and revokes the old one. It
  also signs every listed member's machine authority and the guest issuer's
  guest authority again. `keeper_signs` and `keeper_signs_guest` sign only
  the key the caller's entry lists, or any key while the entry waits, as a
  restored one does.
  That test passed in webpki, which matches by name. The gate line below
  disproved the same-key design, and the fix that replaced it is the next
  sub-item.
  - **The H5 gate line failed, 2026-12-18.** The gate asks that, after a
    removal, Chrome, Edge, Firefox, Schannel (curl.exe) and OpenSSL refuse
    an authority a keeper signed before it, also when it is offered with
    the new renewal certificate.
    - The certificates come from the shipped approval and `keeper_signs` at
      real time, with throwaway keys: `web::tests::h5_lab_export` (ignored;
      `KOI_H5_LAB_OUT`) and `scripts/lab/certmesh-h5.sh`. Every authority
      below the root carries an AKI, and c's keeper-signed authority's AKI
      is the SKI of both renewal certificates, since they share a key.
    - Linux, in a container (Chromium 156, Firefox 153.9 ESR, curl 8.14.1
      with OpenSSL 3.5.10, openssl s_client):
      - The old child offered with the new renewal certificate, or with
        none, is refused by all four, also by a Firefox profile that had
        seen the new one. OpenSSL: "unable to get local issuer" at depth 1.
      - The controls, b under a keeper after the removal and b under the
        approval, are accepted by all four.
      - The old chain is accepted by all four with no list and no distrust,
        the residual risk.
      - With Chromium's `CADistrustedCertificates` naming the old renewal
        certificate, as Koi does on a member, Chromium also refuses b's
        chain from a keeper after the removal: it distrusts by key, and the
        re-signed renewal certificate has the old key.
    - Windows, this PC, no store changed: curl.exe 8.23.0 (Schannel) with
      `--cacert` and `--ssl-no-revoke` accepts the old child offered with the
      new renewal certificate. .NET's X509Chain (CryptoAPI) shows the path:
      the child, then the new renewal certificate, matched by key identifier
      though the names differ. Without `--ssl-no-revoke` every case,
      controls included, fails as "revocation status unknown", the open
      CRL distribution point question.
    - Not run: Chrome 159 and Edge 159 on Windows, which need the root in a
      Windows store.
    - So re-signing over the same key does not hold. As the approval said,
      a removal must move keepers to new renewal keys. The design is with
      the orchestrator.
  - **Fixed with new renewal keys, as approved (the next-key variant).**
    - An authority a roster revokes is never signed again over its key.
    - When a change removes a member or guest, `renewal_keys` at prepare asks
      every keeper for its next renewal key. It also asks a keeper whose
      entry was revoked, and one with no entry.
    - The keeper makes that key once in `renewal-next.key`, private like
      `renewal.key`, and gives the same key on every ask. It switches to it
      when a roster's entry names it (`switch_renewal`), and the old key is
      gone after.
    - At the removal, a keeper that gave no new key, or gave its old key
      again, gets no renewal authority. Its old one is revoked.
    - `koi certmesh status` lists such keepers (`web.keepers_waiting`). The
      attention list has a `keeper-renews-nothing` item naming each, with
      this machine's web deadline as a date. The preview before the yes
      warns, and when no keeper gave a key it gives the day the machine
      authorities signed now end.
    - The confirm prompt now prints the preview's web block and its warnings,
      which closes the LOW finding that it dropped them.
    - Replacing the web root no longer carries renewal keys over.
    - The founding keeper's renewal key comes the same way.
    - `web::tests::a_removal_revokes_what_keepers_signed_and_signs_only_new_renewal_keys`
      (the one hostile test): passed. After the removal, the old child's
      signature does not verify under the new renewal certificate's key, so
      a builder that goes by key identifier finds nothing. It is refused
      through the new certificate with and without the list, and
      `distrusted()` refuses it. A keeper offering its old key gets none, and
      the keeper renews a listed member under its new key.
    - `a_keeper_renews_one_member_only_a_few_times_an_hour` now takes its
      key through the shipped path: the next key, asked twice, signed, then
      switched to on adoption.
    - The whole crate passed (143, 6 ignored), as did the koi binary's
      certmesh test and clippy with `-D warnings` on koi-certmesh and
      koi-net.
  - **The H5 gate line again, on the fix.** The certificates are new, from
    the same export with keeper a giving a new key at the removal.
    - Linux, in a container, same versions:
      - The old child offered with the new renewal certificate, or with
        none, is refused by Chromium, Firefox, curl and openssl s_client.
        So is a Firefox profile that saw the new certificate.
      - Both controls are accepted by all four.
      - With the old renewal certificate distrusted in Chromium, the
        keeper's authority after the removal is **accepted**. It was refused
        before the fix.
      - The old chain is refused under distrust, and accepted with no list
        and no distrust (the residual risk).
    - Windows, this PC, no store changed: curl.exe 8.23.0 (Schannel) with
      `--cacert` refuses the old child offered with the new certificate,
      with or without `--ssl-no-revoke`: "the certificate chain is
      incomplete". The controls are accepted with `--ssl-no-revoke`.
      CryptoAPI (.NET X509Chain) stops at PartialChain after the child.
    - Chrome 159 and Edge 159 on Windows: see the run with guests below.
  - **One check where authorities are signed, and the guest key (the
    orchestrator's ruling).**
    - The guest issuer's key had the same flaw. A narrowed guest authority is
      revoked, and its successor was signed over the same key, so Chromium
      on a member would have refused every remaining guest.
    - Now `pki::Burned` holds every key that a revoked authority names, and
      `machine_authority`, `renewal_authority` and `guest_authority` each
      refuse such a key with `pki::BURNED`. They take the set as an
      argument, so no signer can leave it out.
    - The approval builds the set from both rosters and what this machine's
      branch has seen (`burned_keys`), and burns each key as it revokes.
      Keepers build it from their roster and seen list. Recovery and
      founding pass none beyond the two rosters. Root replacement carries
      the old root's burned keys.
    - Each block picks a key that is not burned, or waits, so the check
      fails a prepare only for a block that forgets.
    - The renewal and guest keys share one type, `Rotating`: the next key,
      given again on every ask, a switch when a roster names it, and both
      keys forgotten at leave. That also closes the LOW finding that leave
      kept the renewal key in memory.
    - The seen list now keeps guest authorities too.
    - `guest_gather` asks the issuer for its next key when a change touches
      guests or its entry is revoked. A waiting issuer appears in status
      (`web.guest_issuer_waiting`), the attention list
      (`guest-issuer-waiting`) and the preview's warnings.
    - `web::tests::no_authority_is_signed_over_a_key_a_revoked_authority_named`
      (the one hostile test at the check): passed.
      - Removing guest gw with the issuer offering its old key leaves the
        issuer waiting, not a same-key twin.
      - Every signer refuses the old key with the plain message: the
        approval's machine, renewal and guest authorities, a keeper for the
        waiting issuer, and a keeper for a waiting machine.
      - Given a new key, the next approval signs it.
    - The whole crate passed (144, 6 ignored), as did the koi binary's
      certmesh test and clippy with `-D warnings`.
  - **The H5 gate line with guests.** The export adds b as guest issuer for
    gw and nas; one approval removes c and gw, with keeper a and issuer b
    giving new keys.
    - Linux, in a container, same versions:
      - Everything as before for the keeper cases.
      - gw's leaf offered with the new guest authority is refused by
        Chromium, Firefox, curl and s_client.
      - nas's leaf from the new guest authority is accepted by all four, and
        by Chromium with both revoked authorities distrusted.
      - gw's old chain is accepted with no list and no distrust (the
        residual risk), and refused under distrust.
    - Windows, curl.exe (Schannel) `--cacert --ssl-no-revoke`:
      - guest-relink and relink are refused ("chain incomplete").
      - guest-fresh, fresh, approval and both old chains are accepted.
      - CryptoAPI: PartialChain for both relink cases; guest-fresh builds.
    - **Windows, Chrome 159 and Edge 159: passed, 2026-12-18, on the
      owner's word for elevation.**
      - The same certificates. `scripts/lab/certmesh-h5-windows.ps1`,
        elevated, put the test root in `LocalMachine\Root`; later, as Koi
        does on a member, it put the old renewal and guest authorities in
        `LocalMachine\Disallowed`. `scripts/lab/certmesh-h5-windows-open.ps1`,
        as the person, served each case on loopback and opened it with
        Chrome and Edge, headless with throwaway profiles, and with curl.exe
        on the system store. Acceptance is counted from the server's log.
      - Root trusted, nothing distrusted:
        - Chrome and Edge refuse relink, relink-bare and guest-relink
          (`ERR_CERT_AUTHORITY_INVALID`). They accept old, fresh, approval,
          guest-old and guest-fresh.
        - curl.exe with `--ssl-revoke-best-effort` gives the same results;
          it refuses the relink cases with `SEC_E_UNTRUSTED_ROOT`. By
          default it refuses every case as "no revocation check", the open
          CRL distribution point question.
      - With both revoked authorities distrusted:
        - Chrome and Edge refuse old, relink, guest-old and guest-relink.
          They accept fresh, approval and guest-fresh.
        - curl.exe refuses old and guest-old with `CRYPT_E_REVOKED`, refuses
          the relink cases, and accepts the rest with
          `--ssl-revoke-best-effort`.
      - Every net log also shows `ERR_NAME_NOT_RESOLVED`, accepted cases
        included: it comes from the browsers' own background lookups.
      - Restored and checked after the run: the three certificates are in
        no store; there are no Koi roots and no Koi distrusts, as before;
        the elevated script and the servers have exited; the owner's Koi
        services are as they were.
    - So the H5 gate line holds on every client it names: Chrome, Edge,
      Firefox, Schannel and OpenSSL refuse an authority's child offered
      with a successor, and keep accepting what the successor signs.
- `links::tests::a_removal_reaches_every_joined_member_within_a_second_and_never_the_removed`
  failed twice under the whole suite's load at its check that C, calling
  again, was refused. It slept a fixed 3 s first. It now waits up to 15 s
  for that state, and the whole crate passed: 143, 5 ignored.

Checks for these: `cargo test --locked` for koi-crypto (15 here; on Linux 12
plus the two root cases), the authority test in koi-certmesh, and the `koi`
binary's tests. Clippy with `-D warnings` on koi-crypto, koi-compose, koi-net
and koi-certmesh passed here and on Linux in a container, apart from the
known `winresource` warning on Linux. The daemon tests, which drive the real
command against private daemons through this check, were not re-run: they run
as root in containers at the wrap-up.

### The medium findings

- **M1, the operator's side showed each waiting request's fingerprint.**
  Status, its HTTP and MCP surfaces, the local page and the admit review all
  carried it, so "fingerprint matches" could be read off the very list it
  was meant to check, by a person or by an agent.
  - Fixed: the waiting list and the review carry no fingerprint (the field
    is gone, so nothing can fill it). Only the joining machine shows its
    own. `koi certmesh admit --fingerprint` asks for each fingerprint at a
    prompt, typed from that screen. `prepare` over HTTP or MCP refuses any
    fingerprint ("an agent cannot give one"), so an agent's preview can
    rest on an invite, a phrase or an expected address, never on a
    fingerprint.
  - The guide's lines landed a commit early, in `029f53fd`, which shared
    the file.
  - Tested: `gate3_http_prepares_and_nothing_with_a_token_approves` now
    also posts a fingerprint to `prepare` and reads the refusal;
    `gate4_two_machines_join_through_the_window_and_one_approval` types c's
    fingerprint at the new prompt. Both passed, Linux, in a container
    (`scripts/lab/certmesh-daemons.sh` with those two names). koi-ui (56),
    koi-serve (146), koi-certmesh (144) and the `koi` binary's certmesh test
    passed here, and clippy with `-D warnings` on all four.

- **M2, recovery carried only the newest roster's removals.** `build()`
  kept the removals of the roster it built on, plus the drops, and ignored
  those the kept rosters showed. A thief with the operator key could list a
  removed machine again and drop its removal, and recovery on the thief's
  roster would keep it listed. ADR-048 already said recovery carries every
  removal it knows; its bullet named only the newest roster, and the code
  followed the bullet. The bullet now says what the principle does.
  - Fixed: `recovery::build` takes the rosters shown (`Gathered::history`)
    as a required argument. It folds them, with the newest proof's epoch
    starts, in rank order: a removal holds unless a later epoch start
    restored the key or this change restores it. A key still listed is
    taken off the members, and the web branch revokes its authorities as
    for any removal. Within the bound, the drops and keys still listed come
    first, then the latest removed; more of those than the bound refuses.
  - The four commands that sign an epoch start with the words (recover,
    words rotate, operator add or retire, standby) build through one
    function that names any machine this removes again and how to restore
    it.
  - Tested: `recovery::tests::a_removal_any_roster_shown_made_outlives_a_newer_roster_that_lists_the_key_again`
    passed. On the thief's roster m2 is removed again; restored by the
    operator, it stays; after an earlier recovery restored it, the old
    removal is over. koi-certmesh passed (145, 6 ignored), with the `koi`
    binary's certmesh test and clippy with `-D warnings`. The daemon tests
    that sign epoch starts by hand pass no rosters shown; they were
    compiled, not run, and run at the wrap-up.

- **M3, `replace-web-root` signed from this computer's own view.** It built
  the epoch start from the proof this computer held and signed it with the
  words without recording the attempt, so a computer behind the members
  could sign a start under their newest roster, and two runs could sign the
  same number.
  - Fixed: it is now one of the commands that sign an epoch start with the
    words. It records nothing until the attempt, finds the mesh, builds on
    the newest roster the members show (carrying every removal shown, M2),
    asks for a yes, records the attempt, then signs and delivers.
  - It runs only on an operator computer: only that keeps the new web
    authority's key, and approvals sign with it. `recover-prepare` now says
    whether this computer is one.
  - `--at ADDR:PORT` asks a member at that address too, as the other
    commands do.
  - The lab kits (`scripts/lab/certmesh-web.sh` line 11,
    `scripts/lab/certmesh-gate7-windows/lin.py`) now type the yes.
  - No new test: the command now runs the same gather, build, record and
    sign path as recover and words rotate, whose tests cover it. Line 11 of
    `certmesh-web.sh`, which runs it end to end, re-runs at the wrap-up.
    The `koi` binary's tests (184) and clippy with `-D warnings` on
    koi-certmesh and koi-net passed.
  - The old path, the service's `web-replace` operation and
    `web::replacement`, is deleted in the next commit.

- **M4, a Windows private file got its access list after it was made.**
  The stage was created with the folder's inherited list and restricted a
  moment later; a handle another account opened in between keeps its
  access after the list changes.
- **M6, two Windows private-storage implementations.** koi-common's persist
  ran icacls by path and took the grantee from `USERNAME`, for the data
  root at every start, the daemon's token, the local access policy, the
  breadcrumb and the installer's manifest and backups. Under
  `NT SERVICE\koi` that name is the machine account, which icacls skipped,
  so the service lost its own folder.
  - Fixed together: persist's `AtomicWriteOptions::with_stage_creator`
    lets a caller create the stage. koi-crypto's `private::new_private_file`
    (Local System and Koi's account) and `new_local_file` (also an elevated
    administrator) create it with `CreateFileW`, a security descriptor that
    sets the owner and the protected list, `CREATE_NEW` and no sharing. The
    account is the process token's, by SID. Every private writer uses one:
    `write_private` and the secret files, the token, the breadcrumb, the
    local access policy and the installer's state. The data root goes
    through `authority_folder`.
  - koi-config is a foundation crate beside koi-crypto and may not depend
    on it (`crates/koi-common/tests/architecture.rs` refused the edge). So
    the kernel's persist module has `LocalPrivacy`, a file creator and a
    folder maker, and koi-config's `prepare_data_root`, `write_breadcrumb`
    and `local_access::save_commit` take it as a required argument. The
    binary, the composition layer, passes `koi_crypto::private::LOCAL`.
    Nothing falls back to icacls. Unix keeps its modes.
  - Tested: `private::os::tests::a_private_file_is_created_private_unshared_and_never_over_a_name_in_use`
    passed, three runs here. While the file is held, another open fails
    with a sharing violation. Read back through a handle, its owner and
    protected list pass the private check. A second creation at the name is
    refused as AlreadyExists, and a planted junction as access denied, with
    its target untouched. A local file passes the same check.
  - koi-common (89, 16 and the architecture test), koi-config (20),
    koi-crypto (16) and the `koi` binary (184) passed here.
  - Not run: the installed Windows service on this tree. It runs at the
    wrap-up with the other Windows runs. Not run on Linux either, where
    these paths are unchanged; the wrap-up's Linux clippy covers the build.
  - icacls and the helpers this left unused are deleted in the next commit.

- **M5, a flood of authorities took one out of distrust.** A member keeps
  at most 2048 authorities it has seen, and it trimmed the excess in byte
  order. Distrust was worked out again from what was left, and the Windows
  Untrusted store followed it. Two things fed that set: each `web-renew` a
  keeper answered, and the chains members serve. So one listed member
  renewing on and on could push a removed machine's authority out, and the
  store would trust it again.
  - Fixed: what a member distrusts is now a union under the web root,
    saved beside `seen`. An authority leaves it only by expiring, or when
    the web root changes or the machine leaves. What the roster refuses is
    added before `seen` is trimmed, and the trim never drops what the
    current roster lists.
  - Read back from disk, the union keeps only what is under the mesh's
    suffix authority (`web::under_suffix`), as `distrusted` admits it. The
    root step's record on Linux was already a union.
  - What a keeper issues no longer enters `seen`. Distrusting the keeper's
    revoked renewal authority refuses those authorities (H5). Keepers never
    revoke them one by one, so `pki::Burned` loses nothing.
  - What feeds `seen` is now limited per member. The roster is signed by
    the operator. A member's served chain is asked for at most every six
    hours, two certificates each time. Issuance keeps H4's count, four an
    hour per member.
  - `web::tests::a_flood_of_authorities_never_takes_one_out_of_distrust`
    passed here. Another member serves 2056 authorities, which pushes b's
    out of the staged `seen`. b's stays distrusted, and is still distrusted
    after a restart that lost `seen`. Against the old branch code the test
    failed where distrust is checked after the flood.
  - koi-certmesh (146 passed, 6 ignored) and clippy passed here. Not run:
    the Windows Untrusted store on this tree. Its task applies the branch's
    list unchanged; that run is at the wrap-up.

- **Review low: one request could fail a whole `invite all` batch.** A
  request named `acme`, the guest issuer's name, or a guest's name passed
  review. Then the roster's own name check refused the whole change, and
  every other machine in the batch with it. `join::review` now holds such
  a request back with its reason.
  `join::tests::invite_all_holds_back_a_request_for_a_reserved_or_guest_name`
  passed here.
- **Review low: `invite all` opened its window with no security key.** A
  mesh that requires a co-signature refused that window. `koi certmesh
  invite all --security-key FILE` now passes the key to the window's
  approval. A named invite signs nothing, so it refuses the flag. No test:
  it is the same `confirm_and_approve` path every other change uses.

- **Review low: the local authority's deadline was per read.** A client
  could send its request a byte at a time, each byte inside the two-second
  read deadline. It then held a connection and its thread until the line
  limit; sixteen such clients fill every slot another account has. Now one
  deadline covers the whole request: each read waits only for what is left.
  - `authority::tests::a_request_sent_a_byte_at_a_time_ends_at_the_deadline`
    passed here. It cannot catch the old code on Windows, though. A probe
    found Windows' AF_UNIX receive timeout already ended the request 2.25 s
    in, though each read set the timeout again.
  - The per-read gap is Linux's `SO_RCVTIMEO`. The test runs there at the
    wrap-up; not yet run on Linux.
- **Review low: the approval code.** The code was compared with `==`; it is
  now compared in constant time. A code state that could not be read was
  taken as a fresh one, which forgot the lockout and the steps already
  used. Now it is an error, and the state kept in its place
  (`code::unreadable`) accepts no code from the next five minutes of steps
  and counts the free tries as spent. The operator is told why.
  `code::tests::an_unreadable_state_accepts_no_code_a_lost_state_could_have_seen`
  passed here. The constant-time comparison has no test: timing is not
  something a unit test measures.

- **Review low: one member could backdate a kept roster.** Recovery dated
  each kept roster by the earliest time any member claimed. One lying
  member could therefore date the thief's roster before the theft, and
  `recover --since DATE` would start from it. Now it takes the latest
  claim. A liar can only make a roster look newer, so `--since` picks an
  older one, and every restore there is still named by the operator.
  `recovery::tests::one_member_cannot_backdate_a_kept_roster` passed here,
  and failed with the earliest claim.
- **Review low: web files went through a fixed stage name.** `write_files`
  wrote each certificate to `.NAME.koi` in the operator's folder with
  `fs::write`, which follows a link planted there. It now uses persist's
  atomic writer: a new file under an unguessable name, then a rename. No
  new test. persist's `preexisting_stage_symlink_is_not_followed` and
  `preexisting_stage_collision_is_skipped_without_modification` cover that
  stage.

- **Review low: PowerShell quoting.** The uninstall helper and the
  firewall's script doubled only `'`. PowerShell also ends a single-quoted
  string at the curly quotes, U+2018 to U+201B. So a path holding one ran
  what followed as a command, with the uninstaller's rights.
  - `koi_common::encoding::powershell_literal` doubles all five quote
    characters, and both callers use it.
  - `encoding::tests::a_path_with_any_quote_reaches_powershell_as_itself`
    passed here. It runs Windows PowerShell on such a path, and the path
    comes back unchanged. With the old quoting, the test failed and
    PowerShell printed `INJECTED`.
- **Review low: the installer adopted another account named koi.** It
  accepted any system account named koi that cannot log in. It now also
  requires the comment it gives the account it makes, which is the mark
  uninstall already checks. No test, and not yet built on Linux: the
  wrap-up's Linux clippy compiles it.

- **Review low: `koi_common::firewall::ensure_firewall_rules` is
  deleted.** It ran netsh with no snapshot and no undo, and nothing called
  it once koi-embedded was gone (ADR-049). The installer's own rules use
  `koi_serve::windows_firewall`. Its own commit. Clippy for koi-common and
  the binary passed here.

- **Review low: guest signing went around approval.** `guest binding`,
  `guest sign` and `guest bundle` signed with the operator key or the web
  authority's working copy on request: no confirm, and no code where this
  computer requires one.
  - Each now passes the gate an approval passes, before anything about the
    guest is looked at. The operator confirms (`confirmed`) and, with a
    code required, a session a code opened must be live. One signing
    spends that session, as a batch does.
  - The approval that adds a guest opens the gate for that name, once,
    for one session. So `guest add` still prints the binding with no
    second code.
  - The command line asks for `yes`, and for the code when status says one
    is required. `certmesh-guests.sh` pipes `yes` to the three commands.
  - Not applied: a mesh's co-signature. It is defined over a roster's
    bytes, and these sign no roster.
  - `gate3_with_a_code_required_no_code_and_a_used_code_are_refused` now
    also refuses a bundle with no confirm, and a confirmed one with no
    code. Compiled here; it is a daemon test, run in the Linux lab at the
    wrap-up. Not run yet.

- **The fix-set verdict's Windows H2 gap.** `connect_checked` admitted a
  folder that this process's account owned or was listed in. An elevated
  command's token carries the same user SID as that user's unelevated
  programs. One of them could set `KOI_DATA_DIR` in the user's
  environment, which an elevated process inherits, and serve a socket from
  a folder it owns. `koi certmesh found`, run elevated, would then have
  taken that socket.
  - Now an elevated process running as a person names Administrators
    where it named its own SID (`identity_for`). That holds both for what
    the socket check admits and for the folders and files for local
    administration it creates. So an elevated command refuses a folder its
    user's account owns or is listed in, and what an elevated process
    makes for local administration no longer lists that account. Local
    System and `NT SERVICE\koi` stay themselves, elevated or not. An
    unelevated process is unchanged, so the private multi-daemon runs work
    as before. Linux is unchanged.
  - `an_elevated_command_refuses_a_folder_its_user_s_programs_could_write`
    runs at `admits_only`'s level, with the identity an elevated process
    gets. Under the old rule, where that identity was the user's SID, its
    two refusals pass instead. `koi-crypto` passed here, 16 tests, and its
    clippy is clean.
  - Not run elevated: this shell is not, and a process cannot elevate
    itself here. The elevated case runs when the Windows installed lines
    run again, and on CI's Windows runner, whose account is elevated.

### The wrap-up, 2026-12-18

The fix set's Linux code, first built at the wrap-up, in `rust:slim`
(rustc 1.100.1) in a container.
- `cargo clippy --workspace --all-targets --locked -- -D warnings` stopped
  on one error: the PowerShell quoting test's module imported `super::*` on
  Linux, where its only test does not build. The module is now Windows
  only, and clippy is clean.
- Every crate the fix set changed passed its tests on Linux: `koi-common`
  (90, 16, 1), `koi-crypto` (12, 3 ignored), `koi-config` (21),
  `koi-certmesh` (150, 6 ignored), `koi-serve` (134) and the `koi` binary
  (205). The exception is one `koi-certmesh` test.
  `words_sign_nothing_where_no_roster_they_signed_is_held` gave a machine
  the bare temporary folder as its state folder. On Linux `tempfile` makes
  that folder 755, and Koi checks a state folder and never changes it, so
  it refused, as it should. The test now gives the machine a folder inside
  it, as every other test does; it passes. Koi did not change.
- `authority::tests::a_request_sent_a_byte_at_a_time_ends_at_the_deadline`
  passed on Linux. It also ran against `authority.rs` as it stood before
  `8d920cc1`, with only the test added: it **failed**, "a byte at a time
  held the connection", after 8 s. So on Linux it tells the two apart; on
  Windows it does not (above).
- Cargo warned on Linux that `winresource` was unused: the build script
  uses it only when it runs on Windows. It is now a Windows-only build
  dependency; `Cargo.lock` is unchanged.

- The fuzz crate no longer built. Since the H5 fix, the web branch names
  the renewal key an approval signs next (`next_renewal_point`), and
  `fuzz/src/lib.rs` still called the old method. No fuzz build had run
  since then. It now calls the new one, as founding does.
- The fuzzer's nightly is pinned to `nightly-2026-12-17` in one place each:
  - `scripts/certmesh-fuzz-on-change.sh` (`FUZZ_NIGHTLY`), which also
    passes it to the image;
  - `fuzz/Dockerfile` (`ARG NIGHTLY`);
  - CI's `certmesh-fuzz` job.

  A newer nightly once stopped the build, so it now moves only on purpose.
  With the pin, `FUZZ_SECONDS=20 bash scripts/certmesh-fuzz-on-change.sh
  --targets web` built the image and the target and ran it: 74,911 runs in
  21 s, peak RSS 464 MB, OK.

#### Windows at the wrap-up

**Ran on Windows 11 Pro, this PC, with the owner's word, elevated once**,
tree `ddb08402` with the distrust fix below. The PC's own Koi services, its
stores and its state were set aside and restored, and checked against a
record taken before. The CachyOS machine founded the mesh with this tree's
Linux build: its paused service, binary, state and firewall were restored.
Its one Koi anchor, from 2026-09-06, predates these runs.

- **Elevated tests.** The `koi-crypto` (16) and `koi-certmesh` (150, 6
  ignored) tests passed in the elevated process, whose identity for local
  administration is now Administrators (`identity_for`).
- **The H2 gap, hostile.** A program running unelevated as the user made a
  folder with a protected list naming the user, Local System and
  Administrators, owned by the user, and served a socket in it.
  - Unelevated, `koi certmesh status` with `KOI_DATA_DIR` naming that folder
    sent `{"op":"status"}` and printed the program's answer. A command at
    the user's own level gains nothing from that.
  - Elevated, the same command refused: "...\state\certmesh\authority is
    not Koi's: owned by S-1-5-21-…-1001. Nothing was sent to the socket in
    it". The program's log shows no connection.
- **Distrust, private daemons as Local System**
  (`tools/certmesh-lab/name-rule-windows.ps1`). **The first run failed**:
  - Before any removal, the Untrusted store held the founder's own guest
    authority. After B's removal it held B's web authority plus two of the
    founder's guest authorities and its old renewal authority.
  - The cause dates from `25683ba3` (review H5). It recorded guest
    authorities for distrust, so that a revoked one can be refused. But
    `web::distrusted` refuses an authority that permits no listed member's
    name. A guest authority permits only the role name and the ACME guests'
    names, so every guest authority a member saw was refused, the current
    one included. M5's union then kept them.
  - On every member running the root step, that refuses the gateway's and
    every guest's certificates. The Linux guests lab ran on the tree
    before the fix and failed too (below).
  - Fixed: the names `distrusted` counts are the members' and the guests'
    (`guests::guest_names`, the role name included). So a guest authority
    is refused only once the revocation list names it, as W7 has it.
  - `web::tests::no_authority_is_signed_over_a_key_a_revoked_authority_named`
    now also checks that the revoked guest authority is refused and the
    listed one is not. Against the old rule it **failed**, "the listed guest
    authority is distrusted"; with the fix the `web::` tests pass (20).
  - **The rerun passed**, every line. Before the removal nothing was
    distrusted. After it, the Untrusted store held B's web authority and
    the founder's renewal authority from before the removal. H5 revokes a
    keeper's renewal authority at every removal, so that entry is intended.
    Leaving emptied the store.
- **Installed as Local System** (`koi install --machine`, then join with
  the CachyOS machine's join string, one admit there):
  - Status named `NT AUTHORITY\SYSTEM (S-1-5-18)`, roster 2.
  - The name rule and the web root settled.
  - Chrome 159.0.8154.107 opened `https://lin.home.internal/app` with no
    step on Windows. Edge 159.0.4402.55's request reached the app five
    times, logged with its user agent, but its `--dump-dom` printed nothing
    to the redirected output; acceptance is read from the backend hit, as
    `removed.ps1` does.
  - curl.exe 8.23.0 (Schannel) with `--ssl-revoke-best-effort` opened it.
    By default it refused, CRYPT_E_NO_REVOCATION_CHECK: the open CRL
    question, unchanged.
- **Windows serving.** `koi proxy add app --listen 443`.
  - On CachyOS, the name resolved to this PC. curl 8.23.0 (OpenSSL)
    opened the app, and so did Firefox 158.0.1 (headless, screenshot); the
    backend logged both.
  - Chromium 154 headless on CachyOS printed nothing, as in the earlier
    run, where it timed out against both apps.
- **Leaving and uninstalling.** Leave removed the name rule and the web
  root. Uninstall removed the six firewall rules, the service and
  `koi.exe` itself, after it exited. The quoting change runs that
  removal.
- **Row 0.10 after M6**, `NT SERVICE\koi` with a fresh data folder holding
  the installer's two records:
  - With the kit's old grant, Modify, the service stopped at once: "Cannot
    open C:\ProgramData\koi: Access is denied". Koi still sets the data
    folder's owner and list at every start, now through the folder's
    handle, not icacls, and that needs Full control. The kit grants Full
    control.
  - With Full control the service ran. The data folder's list then named
    Local System, `NT SERVICE\koi` and Administrators only. Status named
    `NT SERVICE\koi (S-1-5-80-…)`. The elevated `join` reached its
    authority, and one admit listed it (roster 4) with its web
    certificate.
  - The web root ("requires elevated privileges") and the name rule
    ("Failed to load the NRPT information") were refused, as before.
  - `leave` left. Row 0.10 stays as the ledger has it, and the decision
    stays the owner's.

#### The Linux labs at the wrap-up

The four kits ran on Linux, in containers, on the tree before the guest
distrust fix (`29a422fa`). `sh scripts/lab/certmesh-recover.sh` passed.
The other three failed, and each failure was a defect, three of them
Koi's:

- **The guests lab** (`certmesh-guests.sh`): Chromium refused the
  gateway's page on member A. This was the guest distrust defect above.
  **On the fixed tree it passed.**
- **Gate 5, two keepers, one stopped**
  (`gate5_with_two_keepers_stopping_one_changes_nothing`): the attention
  lists never emptied. The test now names what is left. It was
  "keeper-renews-nothing" on all three machines: "Keeper b holds no
  renewal authority".
  - The approval that makes B a keeper asks B for its next renewal key.
    B refused, "this machine is not a keeper", because its roster did not
    list it as a keeper yet. B got no renewal authority, so it renewed
    nothing until a second approval.
  - The refusal predates the fix set. Before H5, a keeper's first
    renewal key came the same way, so this case was never signed at its
    own approval. H5's attention line now says so.
  - Fixed: any listed machine gives its next renewal key.
    `web::tests::a_member_gives_its_renewal_key_before_it_is_a_keeper`
    checks it. Against the old answer it **failed**, "this machine is not
    a keeper".
- **P9** (`p9_a_member_no_one_can_call_joins_by_calling_and_says_how_to_fix_it`)
  failed in both full runs. In each it ran right after the 249-peer test,
  the first time beside three other labs. It passed in round 2 in two
  shorter runs, one of them right after the 249-peer test. The test now
  prints C's links at the end of a failed round. They show the cause, the
  timing sensitivity Phase 4 recorded:
  - A link fixes at its join whether this side's own last call was
    answered.
  - C came back and called A before A had called C at its new address.
  - So A said "answered" for the whole round, and only a later round,
    after A's call failed, says it.

  Koi did not change, and neither did the test's rounds.
- **The web lab, Gate 7 line 11** (`certmesh-web.sh`): after recovery
  retired the operator keys and so replaced the web root, C did not serve
  under the new root within 90 s. B did. Two defects:
  - **A keeper counted refused renewals.** A member's renewal asks used
    up its four an hour even when the keeper signed nothing, as when it
    could not sign yet. Four such asks shut the member out for the hour.
    A refused ask now gives its count back.
    `web::tests::a_keeper_renews_one_member_only_a_few_times_an_hour`
    adds five refused asks before the four signed ones. Against the old
    count it **failed** ("too often"); now it passes.
  - **A new web root signed nothing for a restored machine.** C was
    restored at line 9. Its entry then carried no machine authority, and
    a keeper signed its new key. A new root signs every entry's key
    again. Since H5 it also signs no keeper a renewal authority, because
    a keeper's old renewal key is never carried over. So C had nothing
    under the new root, and no keeper could renew it. The failed run's
    log, which the kit now prints, shows C's keeper refusing: "this keeper
    holds no renewal authority yet".
  - Fixed: the three commands that replace the web root ask the local
    service to gather keys on the links, as an approval does:
    - the web keys of members waiting for one to be signed;
    - every keeper's next renewal key.

    The new root signs them; a waiting member's key goes before the one
    its entry names.
    `web::tests::a_new_web_root_signs_the_keys_keepers_and_waiting_members_gave`
    checks the signing. It cannot run against the old
    `replace_root_with`, which took no renewal keys.

The reruns, on Linux, in containers, on this tree:
- `sh scripts/lab/certmesh-web.sh` **passed**, every line:
  - L2: after recovery retired the operator keys, A opened B and C under
    the replaced root, with curl and Chromium.
  - Line 11 passed, then line 2's re-issue under the new root, line 9 of
    Gate 6 and line 12.
- `sh scripts/lab/certmesh-guests.sh` **passed**: every Gate 8 line on the
  stand-in.
- `sh scripts/lab/certmesh-daemons.sh`, all 30 daemon tests: 29 passed,
  gate5 and every test M2 touched among them. P9 failed as above.
- `cargo test --workspace --locked` (rustc 1.100.1, as root):
  1399 passed, 0 failed, 49 ignored.

On Windows 11 Pro, this PC, unelevated, on `9bcbb3e1`:
- `cargo test --workspace --locked`: 1397 passed, 0 failed, 49 ignored.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: clean.
- `scripts/check-doc-leaks.sh` and `scripts/lint-surfaces.sh`: OK.

The long fuzz run has not run on this tree. It is the owner's to start, and
Gate 10 line 2 stays open until it passes.

#### CI at the wrap-up

The branch was pushed at `28b72a9b`, and `ci.yml` was dispatched on it
(run 50413503729), the first CI run on this branch. Ten jobs passed:
- fmt, clippy, MSRV, audit;
- the Windows GNU cross-check, the architecture boundaries, surfaces;
- the contracts, change scope and publish list.

Four failed. `cargo test` stops at the first crate that fails, so the
test jobs ran no crate after `koi-certmesh`.
- **Certmesh fuzz on change**: the `recovery` target called
  `Gathered::shown_removed`, which `17279d85` removed. Every target had
  not been built since; the local smoke runs built `web` only. It now calls
  `history`, and `cargo fuzz build` builds all twelve targets (Linux, in
  the fuzz container).
- **test (ubuntu-latest)**:
  `authority::tests::connections_that_say_nothing_do_not_hold_the_authority`,
  "Broken pipe".
  - The authority holds at most 16 connections from an account other
    than local administration. The test opened 24 silent ones and then
    expected its own read answered at once.
  - That holds only for root, which is not counted, and every Linux run
    here ran as root. The test predates the fix set (`95101b51`).
  - The test now waits as such an account must, until the deadline cuts
    the silent connections, and asserts an answer within twice the read
    deadline. Koi did not change.
- **test (macos-latest)**: the same authority test, "Certmesh runs on
  Linux and Windows only". Two links tests failed too: macOS answers only
  127.0.0.1 on loopback, so the strangers they make from 127.0.0.10 and
  up cannot connect. Certmesh has no macOS row. These three tests no
  longer build on macOS.
- **test (windows-latest)**:
  `node::tests::the_lifecycle_stays_bounded_and_returns_to_its_baseline`,
  "The state folder is already in use or cannot be locked". It reopened B's
  folder right after stopping it, and something still held the folder's
  lock.
  - This is the timing-sensitive node test the ledger already records.
    It passed in both Windows runs here.
  - Not changed, and not established.

Before CI ran again, the workspace suite ran on Linux in a container as an
account other than root, with `--no-fail-fast`: 1395 passed, 4 failed, 49
ignored. All four are this run's, not CI's:
- The two strangers tests failed with "Too many open files": that
  session's soft limit was 1024. With 65536 they passed.
- `koi-proxy`'s `cancelled_runtime_shutdown_converges_without_retry`
  passed alone.
- `koi-serve`'s `supervision_reconciles_loaded_desire_and_preserves_it_on_shutdown`
  failed alone as well ("initial supervision did not settle"). The fix
  set did not touch `pond.rs`, and dev's CI passes it on GitHub's
  runners; the cause in this container is not established.

`bonjour-windows.yml`, `gate-4-windows.yml` and `row-0-10-windows.yml`
could not be dispatched. GitHub dispatches only workflows the default
branch holds, and these exist only on this branch.

The second dispatch (run 50415955406, on `b6372ba4`) was **cancelled**
while its fuzz job ran. The owner had ruled that no fuzz runs during this
stage, and dispatching `ci.yml` started its fuzz job anyway. By then:
- fmt, clippy, MSRV, audit, the cross-check and the checks had passed, and
  so had `test (windows-latest)`.
- `test (ubuntu-latest)`: the strangers test
  (`a_member_at_a_known_address_joins_while_strangers_keep_the_door_full`)
  counted 21 strangers in the door, not 24. The flood renews strangers as
  the door times them out, and the count is read at one instant. It
  passed in the first run, and it predates the fix set (`8406381b`).
- `test (macos-latest)`: the node lifecycle test, with the lock refusal
  Windows showed in the first run. Two platforms in two runs: the stopped
  machine's lock outlives `stop()` for a moment. This is recorded, not
  established, and not fixed.

**The owner's ruling, 2026-12-18: CI runs no fuzz.** The `certmesh-fuzz`
job is removed from `ci.yml`. The short run of changed readers and the long
run of every target are `scripts/certmesh-fuzz-on-change.sh`, run locally
at boundaries. The plan's short run names no place (its fuzzing table), so
no plan line changes; Gate 1's CI fuzz line no longer applies.

#### After the landing: the Orchestrator's follow-ups

dev was fast-forwarded to `438e995f`. Its CI (run 50418856935) failed two
test jobs; every other job passed.
- **macos-latest**: `a_koi_run_as_a_user_starts_no_certmesh_and_offers_the_machine_install`
  expects the reason to offer `koi install`. On macOS Certmesh does not
  run at all, and the reason says that instead. The test no longer builds
  on macOS. `koi-certmesh` itself passed there.
- **ubuntu-latest**: `koi-certmesh` passed, the strangers test included.
  Five `koi-proxy` tests then failed:
  - Four listeners stopped within 30 ms of the start, before Running; the
    fifth, a runtime test, waited its 10 s.
  - Corrected after the first report, which said they pass on Linux in a
    container: in the non-root container run of the whole suite at the
    wrap-up, `cancelled_runtime_shutdown_converges_without_retry` failed
    the same way and passed alone.
  - This branch changed only that crate's dependency list (`4f0acfd3`
    removed `koi-config`, which its code does not use).
  - The cause: see 4 below.

**1. A stopped machine frees its folder.** This is the node lifecycle
failure: macOS CI, and Windows before.
- The daemon does reopen a machine in the same process. Leave stops the
  machine and deletes its files, and a later `join` or `found` in the same
  daemon opens a new one on that folder (`open_node`). The lock was held by
  the journal for as long as any `Arc<Node>` lived. That includes:
  - an asker's conversation task;
  - an `ask_loop` whose abort had not landed yet;
  - a save in progress.

  So a user could meet "The state folder is already in use".
- Fixed in the product. When `run` ends, it takes the writing turn, so a
  save in progress ends first. Then it closes the journal, which gives up
  the lock. A closed journal writes nothing ("The machine has stopped"), so
  a late save cannot rewrite a journal that leaving deleted.
- `node::tests::a_stopped_machine_frees_its_folder_while_a_task_still_holds_it`
  keeps a clone of the machine and opens the folder again. Against the old
  code it **failed** at the same line and with the same error as CI. With
  the fix the `koi-certmesh` tests pass on Windows (153).

**2. The strangers tests wait for the door's count.** Ubuntu CI read 21 of
24: the flood renews strangers as the door times them out, and the count
was read at one instant. All three reads now wait for a full door with
`until`. They pass on Windows (the four strangers tests).

**3. P9: status misled, and the product is fixed.** C's status warns that
members cannot call it only on evidence: a member's own last call to C's
address got no answer. It never says that members can call.
- Two rounds were needed because a member forgot that evidence. Told C's
  address again, by another member or by mDNS, a link took the same address
  again. That cleared its unanswered call and marked the address unproven.
- So when C called in, the member said its call was answered, and C's
  status gave no warning while its port was closed.
  - The printed links showed it: A "calling", unproven, no unanswered call;
    B "refused" with one.
- Fixed in the link rules: the address a link holds is not taken again.
  ADR-048's table is unchanged. `docs/reference/certmesh-links.md` records
  the reading (reading 7).
- The table test now checks it in Calling and in Refused. Against the old
  rule it **failed** ("Told(10.0.0.1:7447) changed the link").
- P9 no longer hopes a round catches the failed call. It waits until A and
  B have each called C and got no answer, then brings C back. On Linux, in
  a container, it passed **in round 1, in 5.5 s**. Before, it took two
  rounds and 45 to 95 s, and failed when three were not enough.

**4. The proxy tests' listeners met a port already in use.** dev's next CI
run (50420923845, on `061746d7`) stopped at `koi-certmesh` on Ubuntu (see
5), so `koi-proxy` did not run there.
- The tests now fail with the listener's last status and whether its task
  ended. Before, they said only that Running never came.
- In a Linux container, as a non-root account, CI's order ran 30 times:
  `koi-net`'s tests, `koi-preferences`, then `koi-proxy`. Once,
  `bind_conflict_reports_error_state` failed: its first listener ended
  with "address in use". Alone, `koi-proxy` passed 20 of 20.
- The tests chose a port by binding 127.0.0.1 with port 0 and letting it
  go; the listener then binds 0.0.0.0 on that port. A port free on
  127.0.0.1 can still be held on another local address (an IPv6 one, for
  instance), so the listener's bind fails. Both port helpers now choose on
  0.0.0.0, the address the listener binds.
- **Not established**: which socket held the port, and whether the
  landing added it. Three facts point at the landing: the run that failed
  put five listeners out in 30 ms; this branch's tests are the only new
  ones before `koi-proxy`; and dev was green at `2fcca529`. CI's next run
  on Ubuntu is the check.

**5. The window test waits as long as the link rules allow.**
`the_end_of_the_window_closes_joined_links_and_a_stamp_rejoins_them`
failed on Ubuntu in run 50420923845: "joined again: not within 10s".
- Each refused call doubles B's wait, so after the stamp the next call can
  be the longest wait and its random part away.
- In a Linux container, alone, 40 runs with the link rules as they are and
  40 with the rules before the held-address change (`52185aa4`): the same
  tail. 4 of 40 runs took 5 to 6 s with the new rules, and 3 of 40 with
  the old.
- The limit is now 45 s: the longest wait and its random part. The test
  prints how long the rejoin took.

**6. The install-lock tests each have their own folder.** In dev's CI run
50424519352, on `6954b6e1`, Ubuntu's tests passed: the fixes in 4 and 5
held there. macOS failed in
`platform::install_lock::tests::only_one_installer_can_hold_the_machine_lock`,
with "dropping the owner releases the lock … Resource temporarily
unavailable".
- The cause: both lock tests named their folder by process id and the time
  in nanoseconds. macOS gives microseconds (the path in the log ends in
  000), so two tests that start together share a lock file. One of them
  holds the lock while the other takes it again.
- The file predates the landing (`d3d46398`); the Orchestrator found it.
- Each folder now carries a counter, too. The three install-lock tests pass
  on Windows. The macOS case has not been rerun.

#### The owner's rulings on the open items (2026-12-18)

Relayed by the Orchestrator, with the owner's words: "1 - C, 2 - A, 3 - A,
4 - we already discussed. On user install attempt, show options unless user
-force it. if user selects anything other than current account, we must
facilitate to them to have it installed correctly. B is acceptable as
default. 5 - A, 6 - A". Recorded in the documents:
- **Guests (5A)**: the four decisions in ADR-048's revision "2026-12-18,
  guests" are confirmed as built.
- **curl.exe (6A)**: mesh certificates stay without a revocation address.
  The guide and the security page give `--ssl-revoke-best-effort`, or the
  same line in curl's config file. Browsers and PowerShell need nothing.
- **Install and Windows (4)**: recorded in the plan's D1 and row 0.10, and
  in ADR-049, with a revision there. The build follows in the commits
  after this one.
- The plan's line that a host below systemd 256 runs Koi as root is
  corrected: item d) above passed the service as `koi` on systemd 255.
- **Fuzz (1C, 2A)**: a short pass of every target now, with the corpus
  minimized and committed; the long run waits for release.

**The install question and elevation (ruling 4).**
- With no flag, `koi install` asks. With no terminal to ask, it installs
  nothing and lists `--user`, `--machine` and `--force`. `--force` takes
  the default, this user. Before this change it installed for the user.
- The whole machine, chosen without administrator rights, runs again
  elevated with the same flags (`platform/elevate.rs`). Declined, nothing
  is installed and Koi says so.
  - Linux: `sudo` at a terminal (checked with `sudo -v` first, so a refusal
    is told apart from a failed install), `pkexec` without one. A join
    string goes on standard input as `--join -`.
  - Windows: the UAC prompt (`ShellExecuteExW` "runas"). The elevated run
    reads Koi's settings, any join string and its output through a named
    pipe. Only this account and Administrators may open it, it is the first
    and only instance, and it hands nothing to a client that is not the
    elevated process.
  - Unless `--operator` is given, the person who started it stays the
    operator, as `SUDO_UID` and `PKEXEC_UID` record on Linux.
- The Windows recovery step that ran before the question refused every
  unelevated `koi install`, the per-user one included. It now runs only
  when elevated.
- Tests:
  - `elevate::tests::the_elevated_command_line_carries_the_choice_and_never_the_join_string`
    covers both spellings of `--join`.
  - The scope test covers the refusal with no terminal and `--force`.
  - The Windows quoting test covers spaces, quotes and trailing
    backslashes.
  - Clippy is clean, and the tests pass, on Windows and on Linux (in a
    container).
- **Not run yet**: a UAC prompt on this PC (the owner's word first), and
  `sudo` or `pkexec` on a real Linux machine. The LAN trials run them.

**Windows, option B, as built.** This is the owner's ruling, with the
Orchestrator's approval of a demand-start service as the trigger and its six
conditions.

The installer (`koi install --machine`):
- Registers `koi` as `NT SERVICE\koi`, with its service SID unrestricted.
- Gives it the data folder (`give_to_koi_service`). Every entry is checked
  through its handle before anything changes: no link or junction, one name
  per file, and an owner that is the system, Administrators or Koi's
  account. Then each gets owner Administrators and a protected list naming
  Local System, Administrators and Koi's account.
- Registers `koi-system`:
  - Local System, demand start.
  - The same program, with `--koi-system-step` on its command line, quoted,
    under Program Files. Program Files is Windows' known folder, not the
    environment's.
  - Checked: Koi's account cannot change the program or its folder, through
    any group its token holds.
  - Its list is set and read back. Local System and Administrators get full
    control, `NT SERVICE\koi` start and query, signed-in accounts query.
    Any right beyond start and query for Koi's account is refused.

The step:
- `main` sends the step's command line to the step before Koi's own service
  entry, since an own-process service's dispatcher ignores the name it is
  given.
- The step ignores what `StartService` passes.
- It reads the pin (`%ProgramData%\koi-system\certmesh.pin`) and its record
  through their handles, only if the system and Administrators alone may
  change them and their folder. A folder that neither owns is never
  adopted.
- It reads the stage in Koi's data folder through no link at its name,
  bounded, and verifies it from the pin.
- It refuses a roster older than the installed root's. That rule is now
  `Record::after`, shared with Linux.
- It installs or replaces the root. Distrust becomes what the verified
  roster refuses under its suffix authority.
- It sets the NRPT rule for the verified suffix. PowerShell is now named by
  its full path.
- It records what it said and stops. With nothing staged, it removes what it
  installed.

Koi's service and the commands:
- Koi starts the step at its own start (after its first stage, or after
  60 s) and after each change to the stage, and asks again every 60 s while
  it fails.
- Status's Certmesh line shows the step's last result. When it failed, the
  line says "WARNING: the system step failed" and the rung is unhealthy.
- The elevated found, join, `install --join` and recover record the pin (H1
  on Windows).
- The elevated leave removes the pin and the stage, then runs the step.
- Uninstall runs the step once with nothing staged, then deletes
  `koi-system`. The pin stays, as on Linux.
- A machine whose mesh an earlier Local System install sealed keeps Local
  System, D1's fallback, and the installer says so. Its keys are
  DPAPI-sealed for that account.
- The Windows service no longer applies the root, the rule or the distrust
  itself.

Tests:
- `koi_s_account_may_only_start_the_system_step`: a list giving Koi's
  account change-config, a group write-DAC, or ownership of the service is
  found.
- `the_step_trusts_only_what_the_system_keeps`.
- `a_replayed_older_proof_brings_no_retired_root_back`.
- `only_the_pinned_meshs_root_is_allowed` already refuses another mesh's
  proof.
- Lint and the changed crates' tests pass on Windows and on Linux (in a
  container).

Installed and run on a LAN the same day, with the owner's word for the
elevation: see "Row 0.10 on Windows (option B)" below.

Known gap: an install that fails and rolls back leaves a `koi-system` it
registered. Only Koi starts it, and it trusts only the recorded pin.

### Row 0.10 on Windows (option B), 2026-12-18

A real LAN, three machines:
- The Windows 11 machine with this tree's build (a4128c6e) installed by
  `koi install --machine`, elevated once with the owner's word. The
  owner's Koi services were set aside for the run.
- The CachyOS machine founded the mesh (A).
- The Debian 13 machine joined as a second member (C).

Clients on Windows ran as the person, unelevated, each run fresh: Chrome
159.0.8154.107, Edge 159.0.4402.55 and curl.exe 8.23.0. Acceptance was
read from the serving app's log of User-Agents.

The scripts are in `scripts/lab/certmesh-windows-b`, with Gate 7's Linux
side.

Each line held, and on Windows nobody acted between the operator's step
on A and the result:
- **Install.** `koi` runs as `NT SERVICE\koi`. `koi-system` is a
  demand-start Local System service on the quoted program with
  `--koi-system-step`.
  - Its list as Windows reads it back: Local System and Administrators
    full control, Koi's service SID `LCRP` (query status and start),
    signed-in accounts query.
  - The step's folder is protected: Local System and Administrators full
    control, Users read.
  - The elevated join recorded the pin.
- **Installed with no one present.** Within a minute of A's admit, Koi
  staged the proof and started the step. It installed the web root and
  set the NRPT rule `.home.internal -> 127.0.0.1`.
  - `koi status` read "System step: web root installed; name rule
    .home.internal -> 127.0.0.1; 0 distrusted", and Certmesh's status
    named the account `NT SERVICE\koi`.
  - Chrome and Edge accepted this machine's own name, served by Koi's
    proxy, and A's name.
  - curl.exe refused by default (`CRYPT_E_NO_REVOCATION_CHECK`, the
    certificates name no revocation point, as in Gate 7) and accepted
    with `--ssl-revoke-best-effort`.
- **Distrust.** Before C's removal, Chrome and Edge accepted the chain C
  had kept. Within a second of adopting the roster that removed C, the
  step put C's authority, and the renewal authority A had used for it,
  in Disallowed.
  - The same chain was then refused: Chrome and Edge said
    `ERR_CERT_AUTHORITY_INVALID`, curl.exe `CRYPT_E_REVOKED`.
- **Replaced with no one present.** `replace-web-root` on A: within a
  second of the new roster, the step installed the new root and removed
  the old one; distrust under the old root went with it.
  - Chrome and Edge accepted both names, signed again under the new root.
- **Hostile.** For one start, the koi service ran `probe.cmd` as
  `nt service\koi`; its groups matched what the installer's check
  assumes.
  - It staged another mesh's proof and started `koi-system`, which it may
    do. The step refused: "The staged root was refused (pin); nothing was
    installed". The root store was unchanged.
  - Windows refused it, error 5, each change to `koi-system`: its command
    line, account, start type, access list, stop and delete.
  - Opening the step's program, the pin and the record for writing was
    refused, and so was creating a file beside the program or in the
    step's folder.
  - The administrator's readback afterwards: configuration, list, pin,
    record and program unchanged; nothing the probe asked for ran.
  - Koi, started again, staged its own proof, and the step answered ok.
- **Removed.** `koi certmesh leave` (elevated): the step removed the root
  and the NRPT rule; the pin and the stage were gone.
  - A's chain, reached by its address, was then refused: Chrome and Edge
    `ERR_CERT_AUTHORITY_INVALID`, curl.exe `SEC_E_UNTRUSTED_ROOT`.
- **Uninstall** ran the step once more and removed `koi-system`. Only the
  step's folder was left, as designed; the run removed it.

Found by the run:
- **The step ran 59 s after Koi started, not at once.** The branch can
  stage its proof before the task that starts the step subscribes, and a
  change made before subscribing is never seen; the task then waited out
  its 60 s fallback.
  - **Fixed**: a stage already counted at subscription starts the step.
  - Not run again on Windows.
- **`recover` counted a removed machine as holding the new roster** ("3 of
  2 listed members"). C, removed but still connected, answered that it
  held the roster.
  - **Fixed**: only listed members are counted.
  - Not run again.
- **The kit's restore failed to register the owner's old service again.**
  The service had just been deleted, and Windows still held it marked
  for deletion.
  - The run's program and data were put back, and Koi-Rebuild runs again.
  - The owner chose to leave the old, stopped `koi` service unregistered.
  - The kit now waits for the deletion before creating the service.
  - Not run again.

Not covered:
- One Windows machine, one Windows build, Chrome and Edge only.
- A Windows machine upgraded from a Local System install that holds a
  mesh (D1's fallback) was not installed.
- An install that fails after registering `koi-system` leaves it
  registered (above).

### The short fuzz pass and the corpus, 2026-12-18

The owner ruled for a short pass now and the long run at release.
`scripts/certmesh-fuzz-on-change.sh --all` ran every target for its
default 300 s, one after another, in the `koi-certmesh-fuzz` container
(nightly-2026-12-17). The code was this branch's at the Windows B commit.

Results:
- All 12 targets ran with no crash, leak, timeout or out-of-memory, and
  the script ended "OK".
- The corpus grew by 139 inputs: web 80, guests 27, web_root 16,
  container 4, document 5, acme_eab 3, messages 2, proof 1 and recovery
  1; cosign, join_string and operation found nothing new.
- Then `cargo fuzz cmin` minimised each target's corpus in the same
  container, with the run's memory and time limits.

| Corpus | Files | Bytes |
|---|---|---|
| Committed before | 7,970 | |
| On disk before the pass (with earlier local runs' inputs) | 11,365 | 8,226,700 |
| After the pass | 11,504 | 8,310,459 |
| After `cmin` | 9,861 | 4,242,661 |

What changes in the committed corpus:
- 3,178 inputs that were never committed come in (2,104,370 bytes).
- 1,287 committed inputs that `cmin` found to add no coverage go, in a
  commit of their own.

Files after `cmin`, per target: acme_eab 2,293, container 316, cosign 31,
document 346, guests 2,049, join_string 213, messages 530, operation 904,
proof 93, recovery 258, web 1,547, web_root 1,281.

The long run waits for release, as the owner ruled. CI runs no fuzz.

### The Orchestrator's two notes on step 4, and status on Linux, 2026-12-18

- **The root step no longer drops distrust at its bound.**
  - `Record::after` trimmed the union of distrusted authorities to
    `MAX_SEEN` (2,048), so once a root's list was full a new revocation
    was dropped without a word.
  - Now a union past the bound refuses the step and keeps the record
    whole. The answer says that replacing the web root (`koi certmesh
    replace-web-root`) clears the list.
  - A new root starts an empty list.
  - Both steps word a refusal from the record as "Nothing was changed:
    …".
  - The existing test now also fills a root's list to the bound and checks
    that one more is refused, naming the fix, and that a new root is not.
- **Linux status now shows the root step's answer, as Windows' does.**
  - The root step (`koi certmesh install-web-root`, run by the path unit)
    writes `{ok, at_ms, said}` to `/etc/koi/certmesh-web-root-step.json`,
    beside its root-owned record.
  - After each stage, Koi's service waits up to 120 s for an answer no
    older than the stage, and puts it in status, with the same "System
    step: …" or "WARNING: the system step failed: …".
  - Before this, a refused or failed root step on Linux reached only the
    journal.
  - Linux clippy and the `koi` tests pass, in a container. Not yet seen on
    a running machine; the LAN trials will.
- **A failed Windows install no longer leaves `koi-system` behind.**
  - `register` says whether it made the service. A check inside it that
    fails deletes a service it made.
  - An install that fails afterwards, or whose commit fails, deletes it
    before rolling back.
  - A `koi-system` that was there before belongs to the install the
    rollback restores, and stays.
  - Compiled and linted; not exercised by a failing install.

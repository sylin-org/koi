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
  0.10 is not run.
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
   no other machine running; `/etc/koi/certmesh.pin` removed. The web root
   and the name rule: **not built, Phase 7** (hooks below).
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

Web hooks left for Phase 7: `runtime/recovering.rs` `leave` and
`commands/certmesh_recovery.rs` `leave_as_root` (the name rule; removing the
web root installed at join, from its record, is written but ran only with no
root installed); `recovery::build`
(L2: replace `authority.web` when the web key was on the stolen disk).

Not proven: lines 2 to 8 and 10 to 13 as the installed service (daemons ran
as root); any line on Windows daemons; mDNS discovery during recovery (the
tests pass `--at`); the derived key in a capture; the standby installed.

# Certmesh signed roster: the independent reviewer's package

This package is the input to the independent security review that Gate 10
of the [signed-roster plan](../plans/certmesh-signed-roster.md#phase-10-review-and-trials)
requires. It was assembled on the implementing side. It states what the
build claims and where each claim is proven; it is not a review, and it
reaches no verdict. Every claim below links to code or to a line of the
[evidence ledger](../plans/certmesh-roster-evidence.md), which is the
authority when the two differ.

## 1. How the review counts

- **Reviewer.** Someone outside the team that built Certmesh. An agent or a
  person who wrote or tested this code is not independent.
- **Scope.** The plan names three parts: **the format**, **the key check
  inside TLS**, and **recovery**. Section 3 below draws each boundary.
  Findings outside them are welcome and are recorded the same way.
- **Findings.** Each is fixed, or accepted by the owner in writing (Gate 10,
  line 1). Record each with its severity, the code or document it concerns,
  and a reproducer where one exists.
- **The stop condition.** A flaw in the **order, removal or recovery rules**
  sends work back to Phase 1, and no later gate counts until Gate 1 passes
  again ([plan, stop conditions](../plans/certmesh-signed-roster.md#stop-conditions)).
  Say plainly whether a finding is of that kind.
  - The orchestrator's evaluation of `be2b20a5` met this condition. A
    stolen standby could lock the words out. The rules were revised,
    and Gate 1 was reopened and run again on them.
  - Two later fixes changed what recovery builds, not the rules a member
    checks. M2 makes an epoch start carry every removal recovery knows. A
    low fix dates a kept roster by the latest member claim. Gate 1's lines
    passed again on the tree with both fixes: the chain tests, every
    vector and the five-property model.
  - The ledger section ["The review of
    `be2b20a5`"](../plans/certmesh-roster-evidence.md#the-review-of-be2b20a5-2026-12-18)
    lists every finding, with its fix and test.
- **The tree.** Record the commit you reviewed. A release claim holds only
  for the exact code reviewed and fuzzed (Gate 10, line 2); a later change
  to code in scope reopens the parts it touches
  ([rules of evidence](../plans/certmesh-signed-roster.md#rules-of-evidence)).

## 2. What to read first

| Document | What it is |
| --- | --- |
| [ADR-048](../adr/048-certmesh-signed-roster.md) | The design. Sections 1 to 3 (authority, membership, order and removal), 8 (loss and recovery), 10 (what stays true) and 14 (machines, links and the door) carry the scope |
| [ADR-049](../adr/049-koi-runs-only-as-a-service.md) | Certmesh runs only in Koi installed for the whole machine, under Koi's own account |
| [The plan](../plans/certmesh-signed-roster.md) | Gates, [hostile cases](../plans/certmesh-signed-roster.md#hostile-cases), [named limits](../plans/certmesh-signed-roster.md#named-limits) and [effort budgets](../plans/certmesh-signed-roster.md#effort-budgets) |
| [Format, version 1](../reference/certmesh-format.md) | Exact bytes, labels, limits and fault codes of every document |
| [Vectors](../reference/certmesh-vectors.json) | Valid and invalid cases, with the fault each must produce |
| [Link rules](../reference/certmesh-links.md) | The link table, the rules above one link, and the peer-port messages (section 7) |
| [Security model](../reference/certmesh-security.md) | What each credential can and cannot do, and the named limits |
| [Ports](../reference/ports.md) | Every port, its default, and who may reach it |
| [The ledger](../plans/certmesh-roster-evidence.md) | What ran, where, when, and what stays open |

## 3. Scope

### 3.1 The format

Everything a member reads from bytes another party controls, and the rules
it applies to them:

- the frame, the roster body (head, authority section, operational
  section), the stamp, the request and the co-signature
  ([format sections 2 to 7](../reference/certmesh-format.md#2-the-frame));
- the order (epoch, then number, then the lower hash), validity of first
  and linked rosters, the epoch chain and proofs, the checkpoint, and the
  remembered removals with their bound
  ([format 3.4 to 3.8](../reference/certmesh-format.md#34-validity-of-a-first-roster),
  [section 12](../reference/certmesh-format.md#12-member-state-and-inputs));
- freshness and clock tolerance ([section 5](../reference/certmesh-format.md#5-freshness));
- the limits ([section 10](../reference/certmesh-format.md#10-limits)) and
  the fault codes ([section 11](../reference/certmesh-format.md#11-fault-codes));
- the words and what they derive ([section 9](../reference/certmesh-format.md#9-the-recovery-words));
- the join string and invite (`join_string.rs`, `request.rs`), the mDNS tag
  ([section 13](../reference/certmesh-format.md#13-the-mdns-tag)), the
  sealed secrets ([section 14](../reference/certmesh-format.md#14-secrets-the-service-seals));
- the peer-port messages a stranger or a member can send
  ([links, section 7](../reference/certmesh-links.md#7-messages-on-the-peer-port)).

### 3.2 The key check inside TLS

How a peer is accepted on the peer port: mutual TLS 1.3 with hybrid
X25519MLKEM768 key agreement and an ML-DSA-65 handshake signature, where
chain validation is replaced by one question to the caller's roster (is the
key listed, never seen removed, and the roster fresh). No resumption, no
fallback. Include the door (the capacity in front of the handshake), the
knock (the bounded exchange when either side does not accept), and the
roster check's freshness answer
([ADR-048 section 2](../adr/048-certmesh-signed-roster.md#2-membership-five-parts),
[section 14](../adr/048-certmesh-signed-roster.md#14-machines-links-and-the-door),
[format section 8](../reference/certmesh-format.md#8-machine-keys-in-tls)).

### 3.3 Recovery

Taking the mesh back with the words or the standby: finding members,
the challenge and the proof of possession, the kept rosters and who may see
them, restoring by name, the epoch attempt recorded before signing,
replacing the words and the checkpoint, adding and retiring operator
computers, the standby's encryption, and leaving
([ADR-048 section 8](../adr/048-certmesh-signed-roster.md#8-loss-and-recovery),
[plan Phase 6](../plans/certmesh-signed-roster.md#phase-6-loss-and-recovery)).
The web root's replacement by recovery (L2) touches the web branch; review
it here only as far as recovery decides it.

### 3.4 Adjacent, not in the named scope

The web branch (Phase 7), guests and appliances (Phase 8), the installer and
firewall step, the local authority socket's account checks, and the HTTP
surface. They hold keys and accept input, so a reviewer with time may take
them; the ledger sections for Gates 3, 4, 7, 8 and 9 are their evidence.

## 4. Threat model and trust boundaries

### 4.1 What is protected

- **Who is a member**: the roster, and every member's view of it.
- **Who may change it**: the recovery key (from the words, on no machine),
  the optional standby, and the operator keys.
- **Each machine's key**: made on the machine, never moved.
- **The web root** that every member installs in its trust store, and the
  suffix authority's key, which the words derive.

### 4.2 Who attacks, and what the design says they get

| Adversary | Expected outcome | Where it is stated |
| --- | --- | --- |
| Anyone on the network, with no key | Nothing: a roster is accepted on its signatures alone, a roster is shown only to a key it names, and nothing on the network accepts a command. The door bounds what they cost | ADR-048 sections 2 and 14; R10, R12, P6 |
| A stranger with the pin | The same. The pin identifies the mesh; it authorizes nothing | Gate 2 line 1 (an outsider with the pin stays "asking") |
| A removed machine | Refused at once by every member that saw the removal, and at its window's end by one that did not | R2, R3, P7 |
| A compromised member | Is that member, with its names and the grants others gave it, until it is removed. It cannot change the roster | [Security model](../reference/certmesh-security.md#credentials); ADR-048 section 1 |
| A removed or stolen keeper | Can stamp an old roster for a member that reaches no other member, until that member reaches any honest one (R3). Its renewal authority is limited to the suffix, not to members' names | R3; security model, keeper duty |
| A thief with the operator key | Day-to-day changes only. Cannot change who may approve (R9), restore a removed key (R8, R16), or alter the words. Loses to recovery whatever it signs (R5, R14) | ADR-048 sections 1 and 3 |
| A thief with the old words, after replacement | Leads no member that holds the checkpoint (R17). A machine given only the pin follows the old words until it holds the checkpoint | R17, R18, L10 |
| A local account that is not administration | Reads status; changes nothing. On Linux only root changes the mesh, and only root opens the sealed operator key | Gate 3; the owner's account rulings |
| A holder of the daemon token, an MCP client or an agent | Reads and prepares; signs nothing | Gate 3 (R9 line), Gate 9 line 1 |
| An impostor keeper | A newcomer stays Asking and accepts no roster that fails the pin; the impostor learns only the public request | J3 |
| Someone repeating mDNS advertisements | One call per link to the false address, no faster than its wait; no Joined link is disturbed. The tag names no key | P3, P10 |

### 4.3 Trust boundaries

| Boundary | What crosses it | Who may cross | Code |
| --- | --- | --- | --- |
| The peer port (TCP 5642) | TLS, then the opening, the knock, the recovery part and the link messages | Any address reaches the door; only a listed key becomes a link; a holder of a recovery-level key the roster names may run the recovery part | `crates/koi-certmesh/src/keycheck.rs`, `links.rs`, `links/door.rs`, `links/asking.rs`, `links/joined.rs`, `links/talk.rs`, `messages.rs` |
| The local authority socket | Founding, approval, joining, recovery, leave | Linux: reads for every account, changes for root only (`SO_PEERCRED`). Windows: Local System, Koi's account and elevated administrators | `crates/koi-certmesh/src/authority.rs`, `runtime/operator.rs`, `runtime/recovering.rs`; `crates/koi/src/commands/certmesh.rs` |
| The command line | The words, the standby passphrase, the join string on standard input | The person at the terminal. The words never reach the service | `crates/koi/src/commands/certmesh.rs`, `certmesh_recovery.rs` |
| HTTP with the daemon token | Reads and `prepare` | The token's holder | `crates/koi-certmesh/src/http.rs` |
| The root step (Linux) | The staged web-root proof, read by a root-owned path unit | Written by the `koi` account, read by root | `crates/koi-certmesh/src/web_root.rs`; `koi certmesh install-web-root` |
| Sealed secrets at rest | The operator key, the authenticator secret, the web authority's working copy | DPAPI on Windows; `systemd-creds` with the host key on Linux, opened for the service by systemd | `crates/koi-crypto/src/private.rs` (module `koi_crypto::private`) |
| mDNS | A tag keyed by the pin and the UTC day, and addresses | Anyone on the link; addresses are hints only | `crates/koi-certmesh/src/mdns_tag.rs` |

## 5. Where each piece lives

All paths are under `crates/koi-certmesh/src/` unless stated.

| Piece | Code | Specification |
| --- | --- | --- |
| Frame, roster, stamp, request: encoding and reading | `document.rs` | Format sections 2 to 6, 10, 11 |
| Order, validity, proofs, checkpoint, remembered removals | `chain.rs`; the plain model in `chain/model.rs` | Format 3.4 to 3.8, 12 |
| Co-signature | `cosign.rs` | Format section 7 |
| Words, derived keys, phrase (PBKDF2-HMAC-SHA-256) | `words.rs` | Format section 9 |
| Request, invite tag (HKDF, HMAC) | `request.rs` | Format section 6 |
| Machine-key certificate container | `container.rs` | Format section 8 |
| Join string | `join_string.rs` | Format and Phase 4 |
| Key check inside TLS | `keycheck.rs` | Format section 8; ADR-048 section 2 |
| Machine key and its storage | `machine.rs`; `koi_crypto::private` | ADR-048 section 14 |
| Peer-port messages | `messages.rs` | Links section 7 |
| Link rules (pure) | `link.rs` | Links sections 1 to 5 |
| Links, the door, the knock, Joined links | `links.rs`, `links/*.rs` | Links section 6 |
| What a member holds, and adoption | `trust.rs` | Format section 12 |
| The journal (saved before acting) | `journal.rs` | ADR-048 section 14 |
| The machine, its state and reason | `node.rs`, `node/operations.rs` | ADR-048 section 14 |
| Founding and the sheet | `founding.rs` | Phase 3 |
| Joining and the waiting list | `join.rs` | Phase 4 |
| Recovery: gather, challenge, restore, build | `recovery.rs`; daemon side `runtime/recovering.rs`; command `crates/koi/src/commands/certmesh_recovery.rs` | ADR-048 section 8; links section 7 (kinds 13 to 17) |
| Kept rosters | `kept.rs` | Named limits (kept rosters) |
| Standby (PBKDF2-HMAC-SHA256, 600,000 rounds, AES-256-GCM) | `standby.rs` | Security model |
| Approval path and the local authority | `runtime/operator.rs`, `authority.rs`, `code.rs` | Phase 3 |
| Web-root step's reader (runs as root) | `web_root.rs` | Phase 3 rulings, Phase 7 |

## 6. Hostile cases in scope, and where each is proven

"In process" means one test program with an injected clock; "daemons" means
real Koi processes as root in a Linux container
(`scripts/lab/certmesh-daemons.sh`); "installed" means Koi installed as the
`koi` service in Linux containers. The ledger line gives the run.

### Order and removal

| Case | Proof | Where it ran |
| --- | --- | --- |
| R1 old roster replayed | `chain::tests::r1_…`, `trust::tests::r1_…` | In process ([Gate 2 core](../plans/certmesh-roster-evidence.md#gate-2)) |
| R2 removed machine connects | `links::tests::r2_…`; daemons `gate5_a_removal_is_previewed_…` | In process; daemons for the connected half ([Gate 5](../plans/certmesh-roster-evidence.md#gate-5) line 1) |
| R3 removed keeper's old stamp | `trust::tests::r3_…` | In process; the limit is recorded |
| R4 two operators at one number | `chain::tests::r4_…` | In process |
| R5 stolen key keeps signing | `chain::tests::r5_…`; `recovery::tests::one_recovery_restores_every_machine_…`; daemons `gate6_a_new_computer_recovers_…` | In process and daemons ([Gate 6](../plans/certmesh-roster-evidence.md#gate-6) line 2) |
| R6 recovery shown an old roster | `recovery::tests::a_member_told_to_refuse_before_recovery_…`; daemons `gate6_an_old_view_…` | In process and daemons (Gate 6 lines 4, 6) |
| R7 earlier recovery replayed | daemons, inside the Gate 6 line 12 run | Daemons |
| R8 listed key seen removed | `chain::tests::r8_…`; `node::tests::gate5_no_member_honors_…` | In process and daemons (Gate 5 line 2) |
| R9 operator key changes who may approve | `chain::tests::r9_…`; daemons `r9_an_operator_signed_change_…` | In process and daemons ([Gate 3](../plans/certmesh-roster-evidence.md#gate-3)) |
| R10 roster from another mesh | `chain::tests::r10_…` | In process |
| R11 clocks | `chain::tests::r11_…`, `trust::tests::r11_…` | In process |
| R12 strangers' malformed input | `links::tests::r12_…`; the fuzz targets | In process; fuzz in a container |
| R13 grants | `node::tests::gate5_r13_…`; daemons `gate5_a_member_acts_…` | In process and daemons (Gate 5 line 3) |
| R14 thief removes everyone, then recovery | vectors "R14 …"; `recovery::tests::one_recovery_restores_…`; daemons | Vectors, in process, daemons (Gate 6 line 3) |
| R15 a member told to refuse before recovery | vectors "R15 …"; daemons `gate6_an_old_view_…` | Vectors and daemons (Gate 6 line 4); limit recorded |
| R16 operator roster restores a key | vector "R16 an operator roster restores a key"; the model | Vectors, in process |
| R17 old words after replacement | vectors "R17 …"; `recovery::tests::replaced_words_are_refused_…`; daemons `gate6_operators_change_only_with_the_words_…` | Vectors, in process, daemons (Gate 6 lines 11, 12); limit recorded |
| R18 two replacements from one roster | vectors "R18 …"; daemons | Vectors and daemons (Gate 6 line 12); limit recorded |
| R19 new recovery key without its signature; standby changes recovery keys | vectors "R19 …"; the model | Vectors, in process |
| R20 removals past the bound | vector "R20 …"; `recovery::tests::a_member_whose_memory_…`; daemons `gate6_a_member_whose_memory_…` | Vectors, in process, daemons (Gate 6 line 5) |
| The five properties | `chain::model::the_five_properties_hold_against_a_plain_model` (SplitMix64, seed `0x4b4f495f524f5354`) | In process ([Gate 1](../plans/certmesh-roster-evidence.md#gate-1)) |
| Signatures over received bytes | `chain::tests::signatures_cover_the_received_bytes`; `vectors::published_vectors_hold` | In process (Gate 1) |

### The key check and the peer port

| Case | Proof | Where it ran |
| --- | --- | --- |
| Listed accepted, unlisted refused, classical key refused, certificate without its key refused, recorded handshake refused, no resumption, removal refuses the next handshake | `keycheck::tests::*` | In process |
| An independent TLS implementation | `keycheck::tests::rust_listener_accepts_a_listed_openssl_peer_…` and `rust_dialer_…` (ignored by default; OpenSSL 3.5) | In process, run once ([Gate 2 core](../plans/certmesh-roster-evidence.md#gate-2)) |
| Listed machines accept each other; an outsider with the pin is shown nothing | daemons `listed_machines_accept_each_other_and_an_unlisted_key_is_refused` | Daemons ([Gate 2](../plans/certmesh-roster-evidence.md#gate-2-1)) |
| P1 unexpected message, unjustified ask, operations past the bound | `links::tests::a_message_the_link_does_not_expect_…`, `an_ask_the_numbers_do_not_justify_…`, `operations_past_the_bound_…` | In process |
| P2 says ahead, never delivers | `links::tests::a_member_that_says_it_is_ahead_…` | In process |
| P3 false address | `links::tests::a_false_address_costs_one_call_…` | In process |
| P4 crossing calls, restart on an old connection | `links::tests::calls_that_cross_…`; daemons `crossing_calls_and_a_restart_…` (restart half) | In process; daemons for the restart half |
| P5 two machines, one key | `links::tests::two_machines_with_one_key_…` | In process |
| P6 the door full of strangers | `links::tests::a_member_at_a_known_address_joins_while_strangers_keep_the_door_full`; daemons `a_full_door_does_not_stop_…` | In process and daemons |
| P7 a removed machine keeps calling | daemons, the removal test (Cut off with the count) | Daemons |
| P8 no shared version | `links::tests::machines_with_no_version_in_common_…` | In process |
| P9 peer port closed | `links::tests::a_member_no_one_can_call_…`; daemons `p9_…` (a loopback stand-in, not a firewall) | In process and daemons |
| P10 repeated mDNS advertisement | `node::tests::p10_…` | In process |
| J3 impostor keeper | `node::tests::j3_…` | In process ([Gate 4](../plans/certmesh-roster-evidence.md#gate-4)) |
| J4 request while the window is closed | `links::tests::j4_…` | In process |
| J6 a captured join | `scripts/lab/certmesh-join.sh` (capture and file scan) | Installed |

### Loss

| Case | Proof | Where it ran |
| --- | --- | --- |
| L1 operator's computer destroyed | `scripts/lab/certmesh-recover.sh`; daemons `gate6_a_new_computer_recovers_…` | Installed and daemons (Gate 6 line 1) |
| L2 stolen and active | R5 and R14 above; the web-root replacement through recovery | Daemons; installed ([Gate 7](../plans/certmesh-roster-evidence.md#gate-7) line 11) |
| L5, L6 both lost | Not run as one journey; L1 and L3 run separately | See section 8 |
| L7 everything and the words lost | `gate6_leave_is_one_local_command_…`; founding again | Daemons and installed (Gate 6 line 9) |
| L8 words where no matching mesh answers | `recovery::tests::words_sign_nothing_…`; daemons `gate6_words_sign_nothing_…` | In process and daemons (Gate 6 lines 8, 13) |
| L9 the sheet check | `founding::tests::the_sheet_check_…`; daemons | In process, daemons, installed (Gate 3) |
| L10 words replaced | as R17 | |
| L11 the thief pushes the past out | `recovery::tests::one_recovery_restores_…` (kept rosters by day) | In process (Gate 6 line 3) |

### Fuzzing

Every reader a stranger or a member can reach has a target in
`fuzz/fuzz_targets/`: `document`, `proof`, `cosign`, `container`,
`join_string`, `messages`, `web_root`, `operation`, `recovery`, `web`,
`guests`, `acme_eab`. The long run's result is in the ledger's
[Phase 10 section](../plans/certmesh-roster-evidence.md#phase-10-review-and-trials).
The `words` reader has no target: only an operator typing reaches it (the
owner's ruling, Gate 1). The mDNS reader has none: it compares an instance
name with tags it computed ([Gate 2](../plans/certmesh-roster-evidence.md#gate-2-1)).

## 7. Named limits

The design accepts these; each is measured or stated, not closed. The full
table with reasons is the plan's
[named limits](../plans/certmesh-signed-roster.md#named-limits); the
security model's [list](../reference/certmesh-security.md#named-limits)
says where each applies.

- A removed machine is accepted by a member nobody reaches until that
  member's window ends (24 hours by default). R3: a removed keeper's stamp
  holds a cut-off member until one honest contact.
- R15: one more roster signed with the words restores a machine a member saw
  removed. R17: a machine given only the pin follows the old words until it
  holds the checkpoint. R18: each member keeps the replacement it adopted
  first.
- The remembered-removals bound (16,384) and what a member forgets at an
  epoch start ([format section 10](../reference/certmesh-format.md#10-limits)).
- J2: one phrase derivation costs 0.0763 s of one CPU core, about 42,510
  core-years for a look-alike request; GPU and ASIC attackers not measured
  ([Gate 4](../plans/certmesh-roster-evidence.md#gate-4)).
- P2, P3, P6: the delays and failed calls they cause are recorded, not
  prevented.
- The mDNS tag lets an observer without the pin follow a laptop for one UTC
  day at most.
- Without systemd (OpenRC and the like) a restarted Linux service cannot
  open the operator key.

## 8. What is not proven

Taken from the ledger; each item names where it stands.

**Platforms**

- **Windows.** One Windows 11 machine ran installed in a mesh with two
  Linux machines on the owner's LAN ([Phase 10](../plans/certmesh-roster-evidence.md#gate-7-on-windows-installed-2026-12-18)).
  - It joined with a join string and was admitted with one `admit`.
  - Gate 7 ran with Chrome 159, Edge 159, curl.exe (Schannel) and
    PowerShell as clients. It ran with Windows serving, too, and Gate 7
    lines 2, 7, 9 and 11 ran with Windows.
  - The H5 line ran with Chrome 159 and Edge 159 on Windows, with the
    test root trusted for the run and removed after.
  - Row 0.10 ran: the service moved to `NT SERVICE\koi`. It joined and
    was issued its web certificate. The web root and the name rule were
    refused for that account, and the ledger says so.
  - Not run on Windows: founding, recovery, and the `gate-4-windows` and
    `row-0-10-windows` workflows. Not exercised: the firewall step, since
    that machine's firewall profiles were off.
  - The Windows service still runs as Local System
    ([Gate 3](../plans/certmesh-roster-evidence.md#gate-3)).
  - Since those runs, every private file on Windows is created with its
    access list (review M4, M6). At the wrap-up, the installed lines ran
    again on that tree ([Windows at the wrap-up](../plans/certmesh-roster-evidence.md#windows-at-the-wrap-up)):
    - as Local System, Chrome and Edge 159 opened a Linux member's
      application;
    - Windows served one to curl and Firefox on Linux;
    - the distrust kit passed;
    - row 0.10 ran under `NT SERVICE\koi`, with the same refusals.
- **macOS**: no row and no claim.
- **Two real machines** ran only the Gate 2 removal timing and the mDNS
  rejoin ([Gate 2](../plans/certmesh-roster-evidence.md#gate-2-1)). Every
  other installed line ran in Linux containers on one host.

**Accounts**

- Gate 5 and most Gate 6 daemon lines ran as **root**, the fallback account,
  not as the `koi` service account. Gate 6 lines 1 and 9 ran installed as
  `koi` ([Gate 6](../plans/certmesh-roster-evidence.md#gate-6), "Not proven").
- The local authority's cap on connections from other accounts was not
  exercised ([Gate 4](../plans/certmesh-roster-evidence.md#gate-4)).

**Clocks**

- The daemon reads only the wall clock. Every line that needs time to pass
  (a window's end, renewal past a threshold, the web deadline, a binding's
  expiry) is proven **in process** with an injected clock and not on
  daemons ([Gate 2](../plans/certmesh-roster-evidence.md#gate-2-1) window
  line; Gate 5 line 5; [Gate 7](../plans/certmesh-roster-evidence.md#gate-7)
  lines 3, 4, 6, 10; [Gate 8](../plans/certmesh-roster-evidence.md#gate-8)
  line 4).

**Gate lines still open**

- [Gate 1](../plans/certmesh-roster-evidence.md#gate-1): the 250-member
  frame measurement on the slowest matrix machine. CI runs no fuzz, by the
  owner's ruling at the wrap-up: the short and long runs are local, at
  boundaries.
- [Gate 2](../plans/certmesh-roster-evidence.md#gate-2-1): idle traffic
  counted; a capture showing no roster bytes to an unnamed key; the largest
  state on a daemon; the crossing half of P4 on daemons; the window's end on
  daemons.
- The co-signature was tried only with a **software stand-in**, never a
  hardware security key (row 0.4).
- Recovery's **mDNS discovery** was not tested: the tests pass `--at`.
- The **derived recovery key** was not searched for in a capture; the words
  were ([Gate 6](../plans/certmesh-roster-evidence.md#gate-6) line 8).
- The **standby** never ran installed.
- **L5 and L6** (both lost) were not run as one journey.
- **firewalld** was not run; only UFW
  ([Gate 4](../plans/certmesh-roster-evidence.md#gate-4)).
- Whether a token-added static DNS entry can shadow a mesh name was not
  checked ([Gate 9](../plans/certmesh-roster-evidence.md#gate-9) line 1).
- The whole workspace suite was not run at Gate 9. At the wrap-up it
  passed on Linux in a container (1399 passed, 49 ignored) and on Windows
  (1397 passed, 49 ignored), on the final tree.
- Timing-sensitive tests: two link and node tests failed under load in
  some runs and passed alone; their cause is recorded as load, not
  established.
  - P9 failed in both full daemon runs at the wrap-up and passed in round
    2 when run on its own. Its cause is now recorded
    ([the Linux labs at the wrap-up](../plans/certmesh-roster-evidence.md#the-linux-labs-at-the-wrap-up)).
    A link fixes at its join whether this side's last call was answered.
    So a member that calls first can be told "answered" for a whole
    round, from a call made before it moved.

**Found at the wrap-up, fixed**

Each has a test. The ledger says which of them failed against the old code;
the new-root test cannot run there.

- Since H5, every member distrusted every guest authority, the current one
  included: browsers on members refused the gateway. A guest authority is
  now refused only once revoked.
- An elevated command run by a person trusted a socket in a folder that
  person's unelevated programs could write (H2 on Windows). It now names
  Administrators as its identity and refuses such a folder.
- A keeper counted renewal asks it refused against a member's hourly
  share.
- The approval that makes a member a keeper could not get its renewal key.
- Since H5, a new web root signed no keeper a renewal authority. So a
  machine restored before the replacement was served by no one until the
  next approval. The new root now signs the keys members give on the
  links.

The Linux web, guests and recover labs passed after these fixes; the
daemon lab passed except P9 (above).

**Found by the long fuzz run, fixed, not run again**

- The `web` target panicked on a member's `web-renew` call whose `key`
  held a multi-byte character. `hex_bytes` in `web/branch.rs` sliced the
  string by bytes; it now refuses a string that is not ASCII. The long run
  has still not passed on any tree: it runs on the final tree at the
  wrap-up ([Phase 10](../plans/certmesh-roster-evidence.md#gate-10),
  line 2).

**CI**

- Pushing this branch starts no CI: `ci.yml` runs on pushes to `main` and
  `dev` and on pull requests to them. At the wrap-up it was dispatched on
  this branch twice ([CI at the wrap-up](../plans/certmesh-roster-evidence.md#ci-at-the-wrap-up)).
- `ci.yml` no longer holds a fuzz job (the owner's ruling).

**Not measured**

- Whether a fuzz seed reaches the signature check in the `recovery` target
  ([Gate 6](../plans/certmesh-roster-evidence.md#gate-6), fuzz).
- J2 against GPU or ASIC attackers.

## 9. How to build and run every test and lab

Prerequisites: Rust 1.100 or newer, Docker for the Linux labs and the
fuzzer. On Windows, set `CARGO_TARGET_DIR` to a drive with space. Nothing
below changes the host it runs on: daemons are private processes on
loopback ports the OS assigns, and every install runs in a container.

| What | Command | Notes |
| --- | --- | --- |
| Library and in-process tests | `cargo test -p koi-certmesh --locked` | The format, chain, links, recovery and web tests |
| Ignored in-process tests | `cargo test -p koi-certmesh --locked -- --ignored` | OpenSSL interop, the largest state, `scale_25` |
| J2's cost | `cargo test -p koi-certmesh --release --locked -- j2_ --nocapture` | Prints seconds per derivation and core-years |
| Vectors | `cargo test -p koi-certmesh --locked vectors::published_vectors_hold` | Regenerate with `KOI_WRITE_VECTORS=1 … vectors::write_vectors` |
| OS layer | `cargo test -p koi-crypto --locked private` | DPAPI here; in a container as root for `systemd-creds` |
| Daemon tests (Gates 2 to 6) | `sh scripts/lab/certmesh-daemons.sh` (or `… gate5`, `… gate6`) | Linux container, systemd 257, daemons as root; about 5 minutes |
| Founding, installed | `sh scripts/lab/certmesh-found.sh` | Gate 3 |
| Account rulings | `sh scripts/lab/certmesh-account.sh` | Gate 3, rulings b to d |
| Joining, installed, with capture | `sh scripts/lab/certmesh-join.sh` | Gate 4, J6, UFW |
| Recovery and leaving, installed | `sh scripts/lab/certmesh-recover.sh` | Gate 6 lines 1 and 9 |
| Web branch, installed, real clients | `sh scripts/lab/certmesh-web.sh` | Gate 7 with Chromium, Firefox ESR and curl |
| Guests, on a stand-in gateway | `sh scripts/lab/certmesh-guests.sh` | Gate 8 on the stand-in |
| Upgrade and uninstall | `sh scripts/lab/certmesh-upgrade.sh` | Gate 9 line 3 |
| mDNS in containers | `sh scripts/lab/certmesh-mdns.sh` | Written; not run (the LAN kit ran instead) |
| Two real Linux machines | `scripts/lab/certmesh-lan-trial/trial.py`, `scripts/lab/certmesh-lan.sh` | Owner's LAN; hosts and addresses are settings |
| Short fuzz of changed readers | `bash scripts/certmesh-fuzz-on-change.sh <base-ref>` | Five minutes per changed target; in a container off Linux |
| Long fuzz of every target | `bash scripts/certmesh-fuzz-on-change.sh --long --all` | Until an hour with no new coverage, at most 4 hours per target, 12 at once |
| Windows, installed | `scripts/lab/certmesh-h5-windows.ps1`, `scripts/lab/certmesh-h5-windows-open.ps1` and the runs the ledger's Phase 10 describes | Ran on one Windows 11 machine with the owner's word; it changes the machine's trust store and services, and undoes each change |
| Windows workflows | `.github/workflows/gate-4-windows.yml`, `.github/workflows/row-0-10-windows.yml` | Written, not run |

## 10. Questions for the reviewer

**The format**

1. Is there exactly one encoding of every value, and does every reader
   check signatures over the bytes it received, never a re-encoding?
2. Does every signature carry a distinct label, so that no signed object of
   one kind verifies as another (roster, stamp, request, co-signature,
   invite tag, guest binding, sealed labels)?
3. Do the limits in format section 10 hold before allocation in every
   reader, the proof read frame by frame included?
4. Is the order (epoch, number, lower hash) total, and can any sequence of
   valid rosters make two members that saw the same rosters settle apart,
   other than the checkpoint cases the design names?
5. Can any roster an operator key signs change the recovery-level keys or
   the operators, restore a removed key, or move a member off its
   checkpoint?
6. Is the remembered-removals bound sound: can an attacker who holds an
   operator key make a member forget a removal it should keep, or refuse a
   recovery roster?
7. Are the derivations from the words (HKDF with per-key info strings, the
   P-256 scalar by counter) and the phrase (PBKDF2) correct and separated?

**The key check inside TLS**

8. Does `keycheck.rs` make rustls verify the handshake signature over
   exactly the key it looked up in the roster, on both sides, with no path
   where a certificate's contents other than the key matter?
9. Is resumption impossible on both sides, so that every connection asks
   the roster again?
10. Is the hybrid key agreement the only group offered, and is there any
    downgrade to a classical signature or group?
11. Between the handshake and the roster check, can a member be shown
    anything (a roster, a stamp, an address) before the peer is accepted,
    other than what the knock and section 14 allow?
12. Does the door bound a stranger's cost before TLS completes, and can a
    stranger hold a place for longer than the door's 10 seconds?

**Recovery**

13. The recovery challenge is encrypted under a key derived from the
    recovery-level public key and the TLS exporter. Is that binding sound,
    and does a caller who does not hold the key learn anything a public
    proof does not already show?
14. Can a recovery prepared from an old or partial view bring back a
    removed machine at a member that saw the removal (R6), or lose a
    removal it should carry?
15. Is the epoch attempt recorded before signing in every path, so a second
    attempt always goes higher?
16. Can the kept rosters be shown to anyone but a holder of a
    recovery-level key the current roster names?
17. After the words are replaced, is there any path by which the old words
    lead a member that holds the checkpoint?
18. Is the standby's encryption (PBKDF2-HMAC-SHA256, 600,000 rounds,
    AES-256-GCM) used correctly: salt, nonce, associated data?
19. Do the words or any derived key leave the command, in memory dumps,
    logs, errors or the service's state?

**Across all three**

20. Is there a flaw in the order, removal or recovery rules? If so, it is
    the plan's stop condition: say so first.

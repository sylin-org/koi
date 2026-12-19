# Certmesh signed-roster execution plan

**Executes [ADR-048](../adr/048-certmesh-signed-roster.md) · proposed 16 December 2026 · accepted 17 December 2026 · builds on mainline from `692483f`**

> A mesh is a signed list of machine keys. Only keys the operator holds can sign it.

The owner accepted ADR-048 on 17 December 2026 and ruled that work starts at
once, on mainline only. The [launch ledger](../../fleet/launch/LEDGER.md)
tracks this plan as task C01, and it takes the place of the parts of
[Epic 004](../../fleet/epics/004-container-lan-adoption.md) that build on the
earlier Certmesh. Building is an owner-authorized task, not a fleet
assignment. Installed trials on fleet hosts are fleet assignments, each run on
its own host.

Revised on 17 December 2026 with ADR-048. A recovery roster can restore removed
keys, a retired recovery-level key stays retired, and what a member remembers
as removed is bounded. Phases 1, 2, 4, 5, 6 and 7, the hostile cases, the
effort budgets and the named limits changed. Under the rules of evidence below,
a result gathered against the earlier rules does not count for a line that
changed.

Revised again the same day with ADR-048 section 14, which designs what
connects machines: what a machine holds, a link to each listed key, and a door
for everything else. Phase 2 and Gate 2 are rebuilt around it. Phases 4, 5 and
6, Gates 4 and 5, cases R3, R12, J3 and J4, the named limits, the stop
conditions, the traceability table and the choices that block work changed.
Cases P1 to P9 and choice D1 are new. The same rule of evidence applies.

Accepted the same day, with the owner's rulings. The build moves to mainline,
and its first step deletes the earlier Certmesh, with nothing kept for
compatibility. Keepers renew web authorities, a mesh can be set to manual
mode, the installer opens Koi's peer port, and D1 is decided subject to row
0.10. The appliance waits for day two. Where the build lives, the
choices, Phases 0, 1, 2, 3, 4, 6, 7, 9 and 10 with their gates, the effort
budgets, the named limits, the traceability table and what is outside this
plan changed. Later the same day the owner added mDNS as a source of addresses
(Phase 2, Gate 2, case P10) and replaced 24 CPU-hours of fuzzing with a short
run on every change and a long run before a release (Gates 1 and 10).

Each phase says what to build, what to prove and what its gate requires. A gate
is a list of observable results, and the next phase starts when every line has
evidence. Terms such as roster, stamp, keeper, guest, web root, link, knock and
door are defined in ADR-048.

## What done looks like

Six demonstrations on installed machines define the outcome.

| # | Demonstration | Gates |
| --- | --- | --- |
| 1 | Found a mesh, add machines without visiting them, and remove one | 3, 4, 5 |
| 2 | A person on A opens `https://b.<suffix>/app` in an ordinary browser, with no step on A | 7 |
| 3 | A gateway appliance obtains and renews its own certificate and resolves mesh names. Day two. | 8 |
| 4 | The operator's computer is lost, and a new computer with the recovery words restores approval | 6 |
| 5 | A machine holding duties is lost, one approval replaces it, and nothing else stops | 5 |
| 6 | Both are lost, and the mesh is recovered with the words or founded again without them | 6 |

## Rules of evidence

These apply [ADR-046](../adr/046-container-lan-adoption.md) section 5 to every
gate.

- A line about an installed result passes on the real thing: the real
  application, the operating system's own resolver and normal certificate
  validation. A direct query to Koi's resolver, disabled validation, a mock or
  a run from a checkout does not pass it.
- Every result names the client, the operating system, the versions, the
  artifact and the date.
- Automated fixtures, installed trials and independent operator trials are
  reported separately. One never stands in for another.
- A line that cannot be met is a finding for the owner. It is never waived
  inside a phase.
- "Nothing secret crossed" is shown with a packet capture and a search of files
  and logs. Reading the code does not show it.
- A change to the product invalidates the evidence it touches.
- A failure is recorded with its stage and the intervention it needed.

## How to test

Few tests, each worth its upkeep. The owner ruled on 17 December 2026 that
work was slowed by low-value tests and by long checks after small changes.

- Write a test only for a hostile case, a property or a gate line of this
  plan, or for a bug that happened. Do not write a test that only mirrors a
  build item, counts something, or checks that other tests exist.
- One table-driven test covers a table, not one test per row.
- While working, run the tests of the crate that changed. The workspace suite,
  the linters, every fuzz target, runs with several daemons and measurements
  run once, at the gate.
- No mutation runs, and no second implementation of any format.
- Evidence is one line for each gate line: the result, where it ran, and when.

## Support matrix

The first rows are Windows 11 x64 and Linux glibc x64, each as a member, as the
operator's computer and as a duty holder. The clients are Edge or Chrome and
Firefox on both, and curl with the system TLS library on both. The appliance is
one OPNsense gateway, on day two. Any other platform, browser or appliance earns
a row with its own evidence and inherits no claim from these.

Installed trials on a real LAN use the owner's Linux machines `test-01` and
`stone-golden-summit`, and the fleet's Windows host for the Windows rows, each
confirmed as [the dispatcher](../../fleet/task.md) requires. No trial runs on
the owner's daily desktop.

## Order

| Phase | Needs | Notes |
| --- | --- | --- |
| The move to mainline | Acceptance | Starts at once, before any gate. See [where the build lives](#where-the-build-lives). |
| 0. Facts before code | Nothing | Rows are independent and can run in parallel |
| 1. Documents and verification | 0.3, 0.5 | A library and tests, with no daemon |
| 2. Machine trust on the wire | Gate 1 | |
| 3. Founding and approval | Gate 2, 0.6, 0.10 | 0.4 waits for a security key and blocks nothing |
| 4. Introducing machines | Gate 3 | |
| 5. Removal and duties | Gate 4 | |
| 6. Loss and recovery | Gate 5 | |
| 7. The web branch for members | Gate 4, 0.1, 0.2, 0.7, 0.8 | Can run alongside 5 and 6 |
| 8. Guests and appliances | Gates 5 and 7, 0.9 | Day two |
| 9. Retire and document | Gates 6 and 7 | |
| 10. Review and trials | Gate 9 | Permits a release claim |

## Choices

The owner ruled on each of these on 17 December 2026.

| Choice | Ruling | Shapes |
| --- | --- | --- |
| D0: which source tree hosts the build | Mainline only | Every phase |
| ADR-048 choices 4, 8, 9, 10 and 12: concurrent approvals, who may approve, what undoes a removal, what a standby may sign, retiring the recovery key | As written | Phase 1, because they shape the format |
| Manual mode | Offered, off by default, carried in the roster | Phase 1, and Phases 4, 6 and 7 apply it |
| Choice 11: a mesh with no keeper | As written | Phase 2 |
| Choice 14: no notice of removal | As written | Phase 2 |
| Choice 13: a link to every member | As written, and members also find addresses through mDNS | Phase 2 |
| D1: the account the Koi service runs as | Koi's own account, unless row 0.10 fails. A Koi that runs as a user runs no Certmesh. | Phase 3 |
| The peer port in the firewall | The installer opens it, and an option leaves the firewall alone | Phase 4 |
| Choice 6: admission on name and address | Offered, off by default, not in manual mode | Phase 4 |
| Choice 10: the standby holder | Offered, off by default, not in manual mode | Phase 6 |
| Choice 5: who renews web authorities | Keepers, and the operator in manual mode | Phase 7 |

**D1, the service account.** Local authority comes from the operating system
account, and the operator key is wrapped for the account the service runs as.
An account that other services share gives every one of them that authority.
Koi runs under an account of its own: the virtual service account
`NT SERVICE\koi` on Windows (not LocalService, which many services share) and
the system user `koi` on Linux. Row 0.10 tests whether that account can install
and replace the web root with no person present. Where it cannot, Koi runs as
the system account on that platform (Local System or root), and status says
which account runs it and what that account can reach.

Where Phase 3 left it: on Linux, `koi install` creates `koi` and the unit runs
as it (founding as that account passed in a container running systemd 257).

Windows, as built after the owner's ruling below (B):
- `koi install` registers the service as `NT SERVICE\koi` and gives it Koi's
  data folder.
- It also registers `koi-system`, a demand-start Local System service running
  the same program. The Orchestrator approved this trigger over a scheduled
  task or a resident watcher: as on Linux, nothing runs as Local System
  between changes.
- Koi stages the proof in its data folder and starts `koi-system` at its own
  start and after each new stage. The step verifies the stage against the pin
  in `%ProgramData%\koi-system`, then installs the web root, the NRPT rule and
  the distrust that proof allows, records what it said, and stops.
- The approval's six conditions, each failing closed:
  1. The access list gives `NT SERVICE\koi` start and query only. The
     installer reads it back and checks every group that account's token
     holds.
  2. The step ignores what `StartService` passes.
  3. The folder is made with its list; one that neither the system nor
     Administrators owns is refused. The pin and the record are read through
     their handles.
  4. Everything applied comes from the verified proof.
  5. The program is quoted, under Program Files (Windows' own folder, not
     the environment's), and Koi's account cannot change it or its folder;
     the installer checks.
  6. Status shows the step's last result, with a warning when it failed.
- A machine whose mesh an earlier install sealed for Local System stays on
  Local System, D1's fallback, since Koi's account could not open its keys;
  the installer says so.

**The owner's ruling, 2026-12-18 (install and Windows).**
- `koi install` asks whether Koi is for this user or for the whole machine
  when no flag says. `--force` skips the question and takes the default,
  this user; `--user`, `--machine` and `--join` skip it as before.
- A choice other than the person's own account is carried through, not
  refused with "run it again elevated". On Windows Koi relaunches itself
  through the UAC prompt; on Linux it runs again through `sudo`, or
  `pkexec` with no terminal. The choice and the flags go with it, and a
  secret such as a join string never goes on the relaunched command line
  (it travels as `--join -` takes it). Declined, nothing is installed, and
  Koi says so.
- Windows, the whole machine, is B by default: the service runs as
  `NT SERVICE\koi`, and a small piece running as Local System does only the
  machine-wide steps, as Linux's root path unit does. It installs, replaces
  and removes a web root signed for the pinned mesh, sets the NRPT rule for
  that mesh's suffix, and distrusts only authorities under that mesh's
  suffix authority. It trusts only the pin the elevated command records (at
  found, join, `install --join` and recover) in a file only SYSTEM and
  Administrators can write. Uninstall removes both. Local System for the
  whole service stays only where B cannot work.

Certmesh starts only under that account. A Koi that runs as a user, started by
hand or installed for the user, offers no Certmesh, since any program the user
runs could read its keys ([ADR-049](../adr/049-koi-runs-only-as-a-service.md)).
One function decides from the account the process runs as, injected the way
the clock is; no option overrides it.

## Where the build lives

Mainline only. The trial build of Phases 0 to 5 is on the branch
`claude/certmesh-roster`, which grew from the rebuild line. It moves onto a
branch from `dev` and lands on `dev`. Nothing of this plan is built on the
rebuild line again.

1. The move starts by deleting the earlier Certmesh from mainline: everything
   ADR-048 section 11 lists from mainline, with nothing kept for
   compatibility, no migration and nothing that reads its old state. The
   guides, tutorials and reference pages that describe it go in the same
   change, and the Certmesh screen shows only what the new build provides.
   The fleet builds from `dev`, so mainline builds and its repository checks
   pass after each step.
2. What Phases 7 and 8 can use stays as infrastructure where a phase names it:
   installing a root in the trust store, answering names locally, the proxy
   and ACME. What no phase uses by Gate 9 is deleted.
3. The trial's documents, library, journal, links, door and daemon come over
   next, with the post-quantum TLS profile that row 0.3 proved.
4. Evidence follows the rules of evidence. A platform fact from Phase 0 still
   counts. A line proven on the trial build counts again only when it passes
   on mainline.

## Phase 0. Facts before code

Every later phase rests on a platform fact that has not been tested. Each row
is a small experiment with a pass condition and a fallback.

| # | Question | Test | Passes when | If it fails |
| --- | --- | --- | --- | --- |
| 0.1 | Do clients enforce name limits on an intermediate authority? | Build a root, a suffix-limited authority, a machine-limited authority and a leaf. Offer each matrix client four leaves: the right name, a name outside the suffix, another machine's name and an IP address. | Every client accepts the first and refuses the other three | A client that fails is documented as unprotected by the limit. A failing matrix browser stops Phase 7 for an owner decision. |
| 0.2 | Can Koi mark one authority as distrusted? | Install the root, then distrust one machine authority using only what the operating system provides. Open a site whose chain passes through it. | The result is recorded for each operating system and browser | Where it fails, removal for browsers rests on names and expiry, and the guide says so |
| 0.3 | Can TLS accept a peer by its key? | Two processes complete mutual TLS 1.3 with hybrid key agreement and ML-DSA-65. Each accepts the peer only if its key is in a supplied list, through the TLS library's public interfaces. Repeat against an independent TLS implementation. | A peer is accepted exactly when its key is listed and its handshake signature verifies. An unlisted key, a classical key and a recorded handshake are refused. | Stop. The design depends on it. |
| 0.4 | Can a security key co-sign through the SSH agent? | On each matrix operating system, obtain a signature over a labelled digest from a hardware-backed agent key, and verify it together with its proof of touch. | Both operating systems pass | The co-signature is offered only where it passes |
| 0.5 | Do the recovery words yield the same keys everywhere? | Derive the recovery key and the web authority's key from a seed, in the chosen library and in a second implementation. | The keys are identical for the same vectors on both operating systems | Choose another library or derivation before Phase 1 |
| 0.6 | What protects the operator key at rest? | Wrap a service-held key on each operating system, copy the file to another machine and try to use it. | The copy is useless elsewhere | Where only file permissions protect it, status says so |
| 0.7 | Can one suffix resolve through Koi without replacing the resolver? | After one privileged setup step, an unprivileged browser resolves a name under the suffix through the operating system. | Both operating systems pass, and every other name resolves as before | That platform's guide carries the manual step |
| 0.8 | Do browsers still refuse post-quantum certificates? | Offer each matrix browser a chain signed with ML-DSA. | Refused, which confirms the web branch must be classical | If one accepts, the deferred item in ADR-048 goes back to the owner |
| 0.9 | Day two. What does a real gateway do? | On the OPNsense box: import a root, test its own outbound connections, run its ACME client against a test endpoint with a custom address and an external account binding, and fetch a revocation list. | Each answer is recorded: the challenges that work unaided, the renewal schedule, the lifetimes it accepts and the services that honor the list | Phase 8 adopts the routes that work |
| 0.10 | Can Koi's own account keep the web root installed? | Run the service under Koi's own account on each operating system. With no person present, it installs a root in the system trust store, replaces it and removes it. | Both operating systems pass, and an ordinary browser follows each change | That platform runs Koi as the system account, as D1 says |

Row 0.10 as the owner ruled it on 2026-12-18: on both systems the service
runs as Koi's own account, and the trust-store steps belong to a small
system piece that trusts only the recorded pin (a root path unit on Linux,
already passed in a container; B on Windows, see D1). The row passes on
Windows when a fresh machine install runs as `NT SERVICE\koi`, the root is
installed, replaced and removed with no person present, the NRPT rule is
set, distrust works, and a browser follows each change. Run on a LAN on
2026-12-18 with Chrome and Edge; each of those held (the ledger's "Row 0.10
on Windows (option B)", with what the run found and what it did not cover).

Open question beside row 0.10: which mode of `systemd-creds` can Koi's own
system user seal and open with on Linux? Sealing with the host key needs
root, since only root can read `/var/lib/systemd/credential.secret`. In
systemd 257 an unprivileged caller, in every mode (`--with-key=host`,
`tpm2`, `null`, or `--user`), goes through the `io.systemd.Credentials`
service of a running systemd, so a container without systemd as its first
process cannot answer this; a plain container refused every mode. The
candidates are `--user` (a credential bound to that account, through the
service), `--with-key=tpm2` through the service, and a host-key credential
that the unit itself opens and hands to the service
(`LoadCredentialEncrypted=`), which covers opening but not sealing a new key.
The fallback stays inside D1: Koi's own account (A), and Local System or
root (B) only if A cannot work.

Phase 3 answered part of it in a container with systemd 257 as its first
process: a system user seals and opens with `--user` through the service, and
another account cannot open the result (`--with-key=host` and the default
mode are refused to it). Koi now seals with `--user` whenever it is not root.
Below systemd 256 an unprivileged account cannot seal at all, but Koi still
runs as `koi` there: the root command seals with the host key and the unit
opens the credential for the service (`LoadCredentialEncrypted=`). Item d)
of the owner's account rulings passed this in a container running systemd
255 (see the evidence ledger). Without systemd, a restarted service cannot
open the key: not handled.

Row 0.4 waits for a hardware security key, which the owner does not have yet.
Until it passes, the co-signature is built and tested against a software
stand-in, offered as untested on hardware, and status says so. An
authenticator app is the second confirmation offered meanwhile. Row 0.9 waits
for day two with Phase 8.

**Gate 0** passes when:

- [ ] every row but 0.4 and 0.9 has a dated result that names the client and
      its version;
- [ ] every failure has its fallback written into this plan;
- [ ] the owner has ruled on any stop.

Fallbacks written in from the results so far (see the evidence ledger):

- 0.6: where no TPM is present, the Linux key is bound to a host secret on
  disk and the Windows key to the service account's DPAPI secrets. Status
  names which protection holds.
- 0.7: systemd-resolved routes the suffix only through a link it considers
  relevant; a bare dummy link without networkd is not one. Koi's Linux setup
  step uses a networkd-managed link, or a veth pair where networkd is absent.
- 0.8: the browsers refuse ML-DSA chains, but curl with OpenSSL 3.5 accepts
  one. The web branch stays classical; the deferred item is unchanged.

## Phase 1. Documents and verification

**Build**

- A written format for the roster, the stamp and the request: exact bytes, one
  canonical encoding, a distinct label inside every signature, and named size
  limits. The labels are new names and leave the frozen ones alone. A roster
  that starts an epoch carries the keys it restores. One that changes the
  recovery-level keys is signed by the recovery key, and one that names a new
  recovery key carries that key's signature as well. The roster carries the
  mesh's mode, automatic or manual.
- A verification library with no network, clock or disk of its own. Given a
  pin, an optional checkpoint and documents, it validates, orders and judges
  freshness for a supplied time. It keeps the member's checkpoint and its
  remembered removals. When it adopts a roster it takes each epoch start it
  does not yet hold, in chain order: it keeps the remembered removals of keys
  that roster lists, drops those it restores and adds those it carries. Then
  it adds the removals of the roster itself, and refuses the roster if that
  passes the limit.
- Derivation of the recovery key and the web authority's key from the words, as
  0.5 settled.
- Published test vectors, valid and invalid, for each document.

**Prove**

- Hostile cases R1, R4, R5, R8, R9, R10 and R14 to R20 at the level of
  documents.
- Five properties. A model in the test computes what each member should hold
  from the rosters delivered to it. No property takes its expected answer from
  the library's own state.
  1. The order is total.
  2. Any delivery order of the same valid rosters ends at the same one, unless
     one of them sets a checkpoint that another does not descend from.
  3. A member never adopts a lower roster, and never one that does not descend
     from its checkpoint.
  4. A removal is forgotten only when a roster that starts an epoch restores
     the key, or neither lists it nor carries its removal. A member never
     remembers more removals than the limit.
  5. After every delivery, a member holds the roster and the checkpoint the
     model gives, and accepts exactly the machines the model gives.
- The vectors cover what a member holds after a sequence of rosters: its
  roster, its checkpoint and the machines it accepts.
- Every reader that a stranger or a member can reach is fuzzed.

**Gate 1** passes when:

- [ ] signatures are checked over the bytes received, never over a re-encoding;
- [ ] the library agrees with every vector;
- [ ] the five properties hold over generated cases that include recoveries,
      restores and replaced recovery keys, with generator and seed recorded;
- [ ] every reader that a stranger or a member can reach has a fuzz target.
      The repository checks run each target for its short run whenever its
      reader, format or limits change, keep its corpus, and find no crash, no
      hang and no allocation above its limit;
- [ ] a 250-member roster that restores every other member fits the frame
      limit. Size, verification time and the recovery-level changes the proof
      limit leaves room for are recorded at 3, 25 and 250 members on the
      slowest matrix machine;
- [ ] the format, the vectors and the limits are published under
      `docs/reference`.

## Phase 2. Machine trust on the wire

ADR-048 section 14 is the design of this phase. It has three parts: what a
machine holds, the links and the door. A defect here is fixed inside one of
them. One that seems to need another table, counter or limit beside them is a
finding for the owner.

**Build**, in this order:

1. Machine key generation and private storage. No interface exports the key.
2. The journal. What a machine holds, and the last proven address of each
   listed key, are saved in one place behind the Phase 1 library. A change is
   saved before anything acts on it.
3. The link rules, as one function from a link's state and an event to its new
   state and what to do. Like the Phase 1 library it has no network, clock or
   disk of its own. The table is published under `docs/reference` with the
   exact condition of every cell.
4. The machine's state, computed from what it holds, the clock and the links,
   with its reason in plain words. Nothing stores it.
5. Mutual TLS by key, as 0.3 proved, and the opening of a conversation: the
   protocol versions each side speaks, and whether each accepts the other by
   the three checks of ADR-048 section 2.
6. The door and the knock. One capacity covers every connection that is not
   yet a link. A roster goes only to a machine it lists or to the holder of a
   recovery-level key it names, and a roster's signature is checked before
   anything else in it is read.
7. What a Joined link carries: presence, with whether this side's own last
   call to the other got an answer, catching up on rosters and stamps,
   addresses when asked, and operations bounded in flight.
8. Keepers that stamp on a schedule.
9. The answer applications get when they ask which peers are verified: the
   Joined links.
10. Clock handling with a named tolerance and a stated reason for every
    refusal.
11. Addresses from the local network: each member advertises its peer port
    over mDNS under the day's tag, through Koi's own mDNS publication and
    browsing. What a machine hears under a tag it matches is told to that
    key's link as a guess. An address with no key yet is called with the link
    rules until it shows a key.

**Prove**

- R1, R2, R3, R11, R12 and P1 to P10.
- Every cell of the link table, the cells where nothing happens included, in
  one test that reads the table from the reference page.
- Two copies of the link rules, joined back to back and driven by generated
  orders of events, always settle: both ends Joined on the same connection, or
  neither. The generator and seed are recorded.
- The lifecycle: first answer, live change, withdrawal and recovery. Work and
  memory stay bounded, and resources return to their baseline.

**Gate 2** passes when, with three daemons and a hand-built roster:

- [ ] listed machines accept each other, and an unlisted key is refused;
- [ ] an application that asks which peers are verified gets the Joined links,
      and follows a removal without asking again;
- [ ] a removal reaches every connected member within one second on a quiet
      LAN, measured between `test-01` and `stone-golden-summit`;
- [ ] a member whose peer port is closed to calls from outside joins through
      its own calls and says itself that it cannot be called, with the step
      that fixes it;
- [ ] after every member's address changes at once and nothing saved points
      to the new ones, the members find each other through mDNS and join
      their links again within a minute, with no step by anyone. A capture of
      the advertisements shows no machine key;
- [ ] a member that cannot reach the others accepts a removed machine until its
      window ends, refuses it afterwards, and learns of the removal at its
      first conversation with any member;
- [ ] a machine whose roster went stale while it was off comes up to date at
      its own first call to a member, and no member has to reach it;
- [ ] a removed machine reports itself Cut off and says how many members refuse
      it. A machine that can reach nobody says so and is not Cut off until its
      window ends;
- [ ] a restart keeps the roster, the checkpoint and every remembered removal,
      after a clean stop and after a crash at any point, and never yields a
      lower roster. The machine's state afterwards is the one its saved state
      gives, and its links join again with no step by anyone;
- [ ] a member holding the largest proof, the most remembered removals and the
      most stamps the limits allow saves its state and restarts on it;
- [ ] one test reads the link table under `docs/reference` and checks every
      cell against the rules, and fails if a cell is missing, added or
      different;
- [ ] two machines that call each other at once, and a machine that restarts
      while its peer still holds the old connection, each settle on one
      connection with no step by anyone;
- [ ] while strangers keep the door full, a roster change still crosses the
      Joined links within the one-second line, and a member at a known address
      joins a link. What happens to a call from an unknown address is
      recorded;
- [ ] an idle mesh sends nothing beyond stamps and each link's message at the
      presence interval, counted in messages and bytes for each machine;
- [ ] one daemon holds links to 249 peers that the test runs. Its memory, its
      idle traffic and the time a roster change takes to reach all of them are
      recorded;
- [ ] a capture shows no roster bytes sent to a key the roster does not name.

## Phase 3. Founding and approval

**Build**

- Founding: the keys, the first roster and the sheet. Founding completes when
  the operator types back a sample of the words. A separate check confirms a
  sheet later and signs nothing.
- The service account D1 chose, created by the installer and removed at
  uninstall. On Linux the unit then runs as that account and makes the state
  folder with `StateDirectory=koi` and `StateDirectoryMode=0700`; Koi checks
  the folder and refuses one another account owns or that admits group or
  other access. The unit sets neither today.
- Certmesh only under that account. A Koi that runs as a user starts no
  Certmesh, binds no peer port, makes no machine key and advertises nothing.
  Its status and its Certmesh screen say in one sentence that Certmesh needs
  Koi installed for the whole machine, and offer that install.
- The operator key, held by the Koi service and wrapped as 0.6 found. Local
  authority comes from the operating system account. No bearer token authorizes
  a mesh change.
- One approval path: preview, confirm, sign, deliver, report.
- Founding in manual mode, and an approval that changes the mode.
- Three confirmations. The prompt. A code from an authenticator app that opens
  a bounded session, is accepted once, tolerates the adjacent time step and
  names clock skew when that is the failure. The security key's co-signature,
  as 0.4 proved, or labelled untested on hardware until it has.
- Agent-facing interfaces that read and prepare, with no call that approves.

**Prove**

- R9.
- An account without local administration cannot approve, and neither can an
  MCP client.

**Gate 3** passes when:

- [ ] a mesh is founded on Windows and on Linux with one command and the
      type-back;
- [ ] the sheet check accepts the right words, rejects one wrong word and signs
      nothing;
- [ ] after founding, the words and the recovery key appear in no file, log or
      capture. Once Phase 7 adds the web authority, its working copy exists
      only wrapped, beside the operator key;
- [ ] the service runs under the account D1 and 0.10 settled, status names
      that account, and no other service's account can approve or unwrap the
      operator key;
- [ ] a Koi that runs as a user holds no Certmesh key, binds no peer port and
      offers the install for the whole machine;
- [ ] with a co-signature required, every member refuses a roster signed by the
      operator key alone. Until 0.4 passes, this line passes with a software
      stand-in and says so;
- [ ] with a code required, an approval without a fresh code is refused, and so
      is a used code;
- [ ] status says in plain words what protects the mesh and what can take it
      over.

## Phase 4. Introducing machines

**Build**

- The join window, as a roster field with a deadline and a cap on waiting
  requests.
- The join string: the pin, with an optional invite, optional address hints
  and, once the mesh has one, the checkpoint.
- The request, and the keepers' waiting list. A keeper records the address a
  request came from and whether the newcomer's peer port answers, and the
  preview shows both. The request travels in a knock and is repeated with
  every call, so the list need not survive a keeper's restart.
- The installer's question, asked before it installs: for this user, the
  default, or for the whole machine. It says what the whole machine adds:
  Certmesh, DNS on port 53 and the firewall step. An install that carries a
  join string is for the whole machine. On Windows an install for the user
  starts at logon and needs no administrator rights. Started from its file,
  Koi runs as the user, or opens the Koi already running (ADR-049).
- The installer's firewall step: Koi's peer port opened for private networks
  on Windows and on the Linux firewalls the matrix names, and closed at
  uninstall. An installer option leaves the firewall alone.
- The four kinds of evidence. The phrase's derivation is costly enough that a
  look-alike request is out of reach, as J2 requires. A mesh in manual mode
  does not offer admission on name and address.
- Batch approval: one preview that shows each request with its evidence and
  flags duplicate and unexpected names.
- A roster entry that records the evidence behind each admission.

**Prove**

- J1 to J6.
- Scale: 25 machines in one batch.

**Gate 4** passes when:

- [ ] installed for the whole machine, two machines join a founded mesh. The
      operator opens the window, the installer delivers one string per
      machine, and the operator admits the batch. Nobody visits a machine,
      moves a file or compares a fingerprint;
- [ ] 25 machines are admitted by one approval, once with invites and once with
      pasted fingerprints, with steps and time recorded;
- [ ] a capture of a complete join contains no private key and no invite;
- [ ] with the window closed, no request is parsed, and the machine that sent
      it is shown nothing;
- [ ] a newcomer that reaches an impostor keeper stays Asking and accepts no
      roster that fails the pin;
- [ ] two requests for one invite or one name are both held back and flagged;
- [ ] a member admitted on name and address shows as weakest evidence until it
      is verified another way, and a mesh in manual mode refuses that kind;
- [ ] installed with the firewall step, the other members can call the new
      machine.
      Installed with the firewall left alone and the port closed, the machine
      says it cannot be called and gives the step, and uninstall leaves no
      firewall rule behind.

## Phase 5. Removal and duties

**Build**

- Removal with a preview and a delivery report, such as "reached 18 of 20; the
  others lapse by 14:10". The report is read from what each Joined link last
  said it holds, and nothing else tracks delivery.
- Duties: assign, move, and suggest from observed uptime, which is how long
  each machine's link has stayed Joined. Koi never assigns a duty without an
  approval.
- Grants across the mesh. A destination records what a member may do against
  that member's machine key, and the member's own link carries each operation.
  Setting one up moves no file and no token between machines.
- The attention list, computed from what the machine holds and from its links.

**Prove**

- R2, R3, R8, R13, L3 and L4, and P5, P8 and P9 as the attention list shows
  them.

**Gate 5** passes when:

- [ ] every connected member refuses a removed machine within one second, and a
      member that cannot reach the others refuses it no later than the end of
      its window;
- [ ] no member honors a removed key again, even when a roster signed by an
      operator key lists it;
- [ ] a member acts on another machine only through a grant recorded there
      against its key, set up without moving a file or a token. Removing the
      member or the grant ends the access within one second;
- [ ] with two keepers, stopping one changes nothing;
- [ ] with the only keeper stopped, peers stop accepting each other when the
      window ends, every member's status gives the reason, and one approval
      naming another keeper restores the mesh;
- [ ] the attention list is empty on a healthy mesh, and each condition appears
      when caused and clears when fixed.

## Phase 6. Loss and recovery

**Build**

- Recovery from the words, on a fresh computer and on an existing member. It
  finds the mesh and trusts only a chain that contains a roster its own words
  signed. It collects the newest roster, warns when fewer than half of the
  listed members answered, shows what changed since a chosen date, and signs
  the roster that starts a new epoch. A fresh computer is not a member until
  that roster lands, so it works through knocks. It proves it holds the
  recovery key to be shown rosters, and its own roster reaches each member as
  evidence in a knock.
- Kept rosters. Each member keeps rosters it adopted, with the time it adopted
  each, inside the named limit. It shows them only to the holder of a
  recovery-level key that its current roster names. Recovery reads them to show
  what changed and to list a machine again as it was.
- Restoring. Recovery offers the machines that were listed on the chosen date
  and have been removed since, and restores those the operator confirms by
  name. It never offers a key it was not shown removed. When a member reports
  that it still refuses a listed machine, one more roster signed with the words
  restores it. The recovery roster carries the removals of the roster it builds
  on and each machine it drops, less the keys it restores.
- A record of the epoch about to be signed, written before signing, so that a
  second attempt always goes higher.
- Replacement of the recovery key, which prints a new sheet. The old recovery
  key and the new one both sign the roster, members keep it as their
  checkpoint, and the delivery report names every member that lacks it. Join
  strings made afterwards carry the checkpoint.
- Changing who may approve, with the words: adding an operator computer, and
  retiring one that is no longer used.
- Leaving, as one local command.
- The standby holder, offered off by default and refused in manual mode.
  Retiring it sets a checkpoint in the same way.

**Prove**

- R5, R6, R7, R14, R15, R17, R18 and R20 on daemons, and L1, L2 and L5 to L11.
  Replacing the web root in L2 is proven in Phase 7.

**Gate 6** passes when:

- [ ] installed, the operator's computer is wiped, and a new computer with the
      words restores approval. No other machine is touched, the pin is
      unchanged and every reachable member adopts the new roster;
- [ ] while a test process keeps signing with the old operator key, every
      member ends on the recovery roster and refuses the old key afterwards;
- [ ] after the old operator key has removed every other machine, one recovery
      restores them. Every member accepts every restored machine, and no step
      was taken on any of them;
- [ ] a member that the old key told to refuse a machine, before the recovery
      roster reached it, reports that machine, and one more roster signed with
      the words restores it;
- [ ] after the old operator key has filled a member's memory of removals,
      that member refuses its further removals and reports it, adopts the
      recovery roster, and is still on it after a restart;
- [ ] a recovery prepared from an old roster brings no removed machine back at
      any member that saw the removal. The delivery report names the conflict
      and a second approval converges;
- [ ] with fewer than half of the members answering, recovery warns and needs
      an explicit confirmation;
- [ ] words typed where no matching mesh answers sign nothing, and no words or
      derived keys leave the machine;
- [ ] with every other machine off and no secret at hand, one local command
      removes the machine key, the pin, the checkpoint, the roster, the kept
      rosters, the remembered removals, the web root and the name rule. The
      machine can then join another mesh;
- [ ] an operator computer is added with the words and later retired with
      them, and an operator key alone can do neither;
- [ ] after the recovery key is replaced, the pin is unchanged and a fresh
      computer recovers with the new words alone. No member that received the
      change follows a roster the old words sign, at any epoch or number, and
      each reports the offer;
- [ ] the delivery report names each member that lacks the checkpoint, and a
      machine that joins with a string made after the change refuses the old
      words' rosters;
- [ ] a mesh that names the key the words give, with no roster those words
      signed, gets no signature from a fresh computer.

## Phase 7. The web branch for members

**Build**

- The suffix, chosen at founding. The installed root, and the suffix-limited
  authority whose key is derived from the words.
- Installing the root at join and removing it at leave.
- A machine web authority signed at approval.
- Renewal by keepers. Each keeper generates its own renewal key, and the
  approval that gives it the duty signs its renewal authority, limited to the
  suffix. Any approval after the renewal authority's threshold signs it again.
  A keeper signs a machine web authority only for a member the current roster
  lists and only for that member's names, and signs it again after its
  threshold.
- In manual mode and in a mesh with no keeper, no renewal authority exists. A
  machine web authority is signed again for every member by any approval made
  after its threshold, with the manual-mode lifetimes.
- Local issuance: Koi's listener, files with a reload hook, and a local ACME
  endpoint.
- Local answers for mesh names, for verified members only, through the
  operating system's resolver as 0.7 found.
- The web deadline on every member, with a warning ahead of it.
- Distrust on removal where 0.2 passed, and the revocation list. A restored
  machine is issued a new authority.
- Replacement of the web root, signed with the words. Members install the new
  root and drop the old one by themselves.
- The client-only role.

**Prove**

- W1 to W5, and the web-root part of L2.

**Gate 7** passes when, installed, with Windows and Linux in both roles:

- [ ] an application is registered on B, and an ordinary browser on A opens
      `https://b.<suffix>/app` with normal validation, no warning and no step
      on A. curl with the system store agrees, and each result names its
      client;
- [ ] one existing proxy on B, named in the result, serves the same name from
      files or local ACME across a renewal;
- [ ] certificates keep renewing with the operator's computer off for longer
      than a certificate's lifetime;
- [ ] with clocks advanced past a machine web authority's lifetime, a keeper
      renews every member's authority with the operator's computer off, and
      HTTPS between members never fails;
- [ ] a keeper refuses to sign for a key the roster does not list or for a
      name the roster does not give that member. After a keeper is removed,
      members refuse chains through its renewal authority wherever 0.2 passed,
      and the revocation list names it;
- [ ] in manual mode no keeper signs, and one approval after the threshold
      renews every member's authority;
- [ ] every matrix client refuses a name outside the suffix and another
      machine's name;
- [ ] after a removal, the name stops resolving on every member within one
      second of adopting the roster, and the chain is refused wherever 0.2
      passed;
- [ ] after a restore, the machine's name resolves again and its new chain
      validates with no step on it, while the authority that was revoked stays
      refused wherever 0.2 passed;
- [ ] with clocks advanced, the warning appears at its lead time. After the
      deadline HTTPS fails closed and machine trust continues;
- [ ] after the web root is replaced with the words, every member trusts the
      new root and no longer trusts the old one, with no step on any member;
- [ ] names outside the suffix resolve as before, and leaving restores the
      resolver and the trust store.

## Phase 8. Guests and appliances

**Build**

- The guest entry: a name, an address and the route its certificate takes.
- The guest-issuer duty: ACME on the LAN under a role name, with the challenges
  0.9 found workable, an external account binding, and the guest's account
  recorded in the roster.
- The binding, created by the issuer and released once to a request signed by
  an operator key.
- The signing-request route and the bundle route. The bundle carries its label
  wherever it is shown.
- The LAN-names duty, with the gateway's resolver forwarding the suffix to its
  holder.

**Prove**

- W6, W7 and L3.

**Gate 8** passes when, on the gateway from 0.9:

- [ ] the operator approves the guest, imports the root and pastes the address
      and binding. The gateway obtains its certificate, and its admin page
      validates in a member's browser;
- [ ] the gateway renews by itself at least once;
- [ ] after the issuing duty moves to another member, the next renewal succeeds
      with no change on the gateway;
- [ ] a binding works once, expires, and cannot obtain another name;
- [ ] after a member is removed, the list the gateway fetches names that
      member's authority, and the result says which gateway services act on it;
- [ ] a device without Koi that uses the gateway's resolver resolves a mesh
      name;
- [ ] the signing-request route and the bundle route each complete;
- [ ] the guide lists every step done by hand on the appliance.

## Phase 9. Retire and document

**Build**

- Removal of whatever the move to mainline kept as infrastructure and no phase
  used.
- Guides for founding, adding, serving, recovering and leaving, and reference
  pages for the format, the security model and ports.
- A row in the [surface ledger](../SURFACES.md) for each new guard.
- Release notes that say the earlier Certmesh is gone and nothing carries
  over.

**Gate 9** passes when:

- [ ] no code path remains for an online CA key, for CA backup, restore or
      promotion, for request and admission files, or for a bearer token that
      authorizes a mesh change;
- [ ] the [repository checks](../../CONTRIBUTING.md) pass;
- [ ] no code reads, converts or detects the earlier Certmesh state, and an
      upgraded machine keeps every setting unrelated to Certmesh through
      upgrade and uninstall;
- [ ] every claim in the guides points at the gate that proved it, and nothing
      describes a journey no gate proved.

## Phase 10. Review and trials

**Build**

- An independent security review of the format, the key check inside TLS, and
  recovery.
- A long fuzzing run of every target on the code to be released, until each
  has run for an hour with no new coverage.
- A complete installed run of the demonstrations, the third on day two, from
  pinned artifacts on fresh machines.
- Five operators from outside the implementing team. Each founds a mesh, adds
  two machines, serves an application and recovers a lost operator computer,
  from the documentation alone.

**Gate 10** passes when:

- [ ] every review finding is fixed or accepted by the owner in writing;
- [ ] the long fuzzing run found no crash, no hang and no allocation above a
      limit, on the exact code released, and each target's time and coverage
      are recorded;
- [ ] the demonstrations pass on the matrix, the third on day two;
- [ ] the five attempts are recorded with time, steps, interventions and
      failures, and all five stay in the count;
- [ ] every effort budget below is met in those attempts.

This gate permits a release claim for the rows tested. It is not a verdict that
the source is stable.

## Hostile cases

Each case has an expected result, and a gate cites it by number. Several record
a limit the design accepts, so that the limit is measured and stated.

### Order and removal

| # | Case | Expected |
| --- | --- | --- |
| R1 | An old roster is replayed to a member holding a newer one | Ignored |
| R2 | A removed machine connects to a member that saw the removal and to one that did not | The first refuses at once. The second refuses when its window ends. |
| R3 | A removed keeper stamps an old roster for a member that can reach no other | Accepted until that member reaches any honest member. The test records this limit and shows that one contact ends it. |
| R4 | Two operator computers sign at the same number | Every member ends on the same roster. The other computer is told and proposes again. Members that saw a removal in the losing roster keep it. |
| R5 | A stolen operator key keeps signing while the owner recovers | Every member ends on the recovery roster and refuses the stolen key's later rosters |
| R6 | A fresh computer is shown only an old roster during recovery | Members still refuse each machine it lists that they saw removed. The delivery report names the conflict, and a second approval converges. |
| R7 | An earlier recovery roster is replayed after a later recovery | Ignored, because the later one has the higher epoch |
| R8 | A roster lists a key a member has seen removed, and does not restore it | The member adopts the roster, refuses that entry and reports it |
| R9 | An operator key signs a change to who may approve | Every member refuses it |
| R10 | A valid roster from another mesh is offered | Ignored |
| R11 | A stamp from the future, a clock set back, a clock far ahead | Refused with the reason stated. Acceptance returns when the clock is right. |
| R12 | A stranger sends oversized or malformed input | Dropped at the door, within its capacity. Joined links are not affected. |
| R13 | A removed member asks for an operation it was granted, or a grant record is copied to another machine | Refused in both cases. A grant names a key, and only that key's own connection can use it. |
| R14 | A stolen operator key removes every other machine, and the owner then recovers | Every member that adopts the recovery roster accepts every machine it restores, whatever that member saw before. No machine takes a step. |
| R15 | The stolen key tells a member to refuse a machine before the recovery roster reaches that member, and the recovery did not restore that machine | The member adopts the recovery roster, refuses the entry and reports it. One more roster signed with the words restores it. The test records this limit. |
| R16 | An operator key signs a roster that restores a key | Every member refuses the roster |
| R17 | After the recovery key is replaced, the old words start the same epoch again with a higher number, and then later epochs | No member holding the checkpoint follows them, and each reports the offer. A machine without the checkpoint follows them. The test records this limit, and shows that a join string made after the change closes it for a new machine. |
| R18 | Two rosters replace the recovery key from the same roster | Each member keeps the first it adopted and never follows the other. The delivery report names the members on the other side. The test records this limit. |
| R19 | A roster names a new recovery key without that key's signature, or a standby key signs a change to the recovery-level keys | Every member refuses it |
| R20 | A stolen operator key signs rosters that remove thousands of keys nobody holds, and the owner then recovers | A member refuses the roster that would take it past its limit and reports it. Every member adopts the recovery roster, forgets the removals it neither lists nor carries, saves its state and is still on that roster after a restart. |
| R21 | A stolen standby signs epoch start after epoch start, each on the last, until a proof has no room for the words' | Every member refuses the second, so the words always have room (ADR-048 revision 2026-12-18) |
| R22 | A stolen key signs a roster numbered far past its anchor, up to the top of the counter | Every member refuses a roster more than 2^32 above its anchor, so a later roster can always be numbered |

### Joining

| # | Case | Expected |
| --- | --- | --- |
| J1 | An invite is used twice, with the wrong name, or after the window | Flagged and held back. Nothing is admitted unseen. |
| J2 | An attacker searches for a second request with the same phrase | The measured cost of one derivation puts the search above 1,000 core-years |
| J3 | A newcomer reaches an impostor keeper | It stays Asking and accepts no roster that fails the pin. The impostor learns only the public request. |
| J4 | A machine knocks with a request while the window is closed | The request is not parsed, and the machine is shown nothing |
| J5 | During a name-and-address window, an attacker asks with the expected name | Two requests for one name are flagged. A single forged request is admitted only as weakest evidence, and the test records this limit. |
| J6 | A complete join is captured | No private key and no invite appear |

### Peers

| # | Case | Expected |
| --- | --- | --- |
| P1 | A member sends a message its link does not expect, asks for what the two sides' numbers do not justify, or sends an operation past the bound | Its connection is closed, and it is not accepted again until the link's wait has passed. No other link is affected. |
| P2 | A member says it holds a newer roster or stamp and does not deliver it | Its connection is closed at the answer deadline, and the next link that is ahead is asked. The delay is one deadline for each such member, measured. The test records this limit. |
| P3 | A member gives a false address for another member | One call goes to that address for each link that had no address or whose last call got no answer. A Joined link is not disturbed, and the link joins as soon as either end reaches the other. The test records this limit. |
| P4 | Both ends of a link call at once. One end restarts while the other still holds the old connection. | The link settles on one connection each time, with no step by anyone. The time it takes is recorded. |
| P5 | Two machines present the same key | Each connection replaces the other, and each of the two waits longer every time. Status on the machines that see it says the key's link does not hold. |
| P6 | Strangers keep a machine's door full | Its Joined links are not affected, and a member at an address a link knows still joins. A call from any other address may fail while the flood lasts. The test records this limit. |
| P7 | A removed machine keeps calling | Every member that holds the removal refuses it and shows it nothing. It reports itself Cut off, with the number of members that refused it. |
| P8 | Two members share no protocol version | Each refuses the other, and status on both gives the reason |
| P9 | A member's peer port is closed to calls from outside | It joins and stays a member through the links it makes itself. Status on it, and on the members that cannot call it, says so. |
| P10 | Someone on the local network repeats a member's mDNS advertisement from another address | Each link that takes it makes one call there, no faster than its wait, and the call counts as no answer. No Joined link is disturbed. The tag names no key. |

### Web

| # | Case | Expected |
| --- | --- | --- |
| W1 | A machine authority issues a name outside the suffix | Every matrix client refuses it |
| W2 | A machine authority issues another machine's name | Every matrix client refuses it |
| W3 | A removed machine keeps serving | Members stop resolving its name at once and refuse its chain where the platform allows. A device without Koi refuses it after fetching the revocation list, or at expiry. The test records each time. |
| W4 | Nobody approves anything until the web deadline | A warning at the lead time. HTTPS fails closed at the deadline. Machine trust continues. |
| W5 | A trust check fails on a route | The route fails. It never falls back to plain HTTP or to skipped validation. |
| W6 | A binding is used twice, late, or for another name | Refused each time |
| W7 | A removed guest issuer still holds its authority | Members do not resolve through it, and its authority is on the revocation list. The test records that a device without Koi accepts it until that device fetches the list or the authority expires. |

### Loss

| # | Case | Expected |
| --- | --- | --- |
| L1 | The operator's computer is destroyed | A new computer and the words restore approval, and no machine joins again |
| L2 | The operator's computer is stolen and the thief is active | R5 and R14, with a review of changes since the theft. If the web authority's key was on that disk, the web root is replaced: members update by themselves and the appliance needs the new root by hand. |
| L3 | The machine holding every duty is lost | The operator is told, and one approval moves the duties. The appliance renews against the new holder unchanged. |
| L4 | The only keeper is lost and nobody acts | Peers stop accepting each other when the window ends, and status gives the reason |
| L5 | The operator's computer and the duty holder are both lost, with the words and a new machine | L1, then L3 |
| L6 | The same, recovering on an existing member | L5. The operator key later moves to a desktop, again with the words. |
| L7 | Both are lost, and the words too | A new mesh is founded. Each machine leaves and asks with one local command. No old secret is needed. |
| L8 | The words are typed where no matching mesh answers, or where a mesh only names their key | Nothing is signed, and nothing derived from the words leaves the machine |
| L9 | The sheet is checked | The right words are confirmed, a wrong word is rejected, and nothing is signed |
| L10 | The words may have been seen, and the operator replaces them | R17. The report names every member that lacks the checkpoint, and the old sheet is refused with the reason. |
| L11 | The thief signs many rosters to push the past out of what members keep | A roster from before the theft is still kept, and recovery restores from it |

## Effort budgets

Gate 10 counts these in the independent attempts. A step that misses its budget
is redesigned. The budget is not relaxed inside a phase.

| Task | Budget |
| --- | --- |
| Found | One command, the sheet, one type-back |
| Add N machines | One approval to open the window, one string per machine delivered by the installer, one approval to admit. Nothing is typed per machine unless the phrase is the evidence. |
| Serve an application | One command on the serving machine and nothing on any client |
| Add an appliance, on day two | One approval, one import and three pasted values |
| Remove a machine | One approval after a preview |
| Replace a duty holder | One approval |
| Recover the operator's computer | Install, the words, one confirmation. After a theft, also its date. |
| Replace the words | One command, the old words, the new sheet, one type-back |
| Leave | One local command |
| Routine upkeep | None with a keeper, while any approval reaches the mesh within two years. In manual mode or with no keeper, one approval of any kind every six months. |

## Named limits

These are proposed defaults. Each becomes a named constant beside its owner,
with its reason.

| Limit | Default | Reason |
| --- | --- | --- |
| Stamp window | 24 hours | The longest a machine that can reach no other keeps trusting a removed one |
| Keeper stamp interval | 6 hours | A quarter of the window, so one missed stamp is harmless |
| Clock tolerance | 5 minutes | Ordinary drift on a machine with no time service |
| Join window | 24 hours, at most 7 days | Long enough for a rollout, and it closes by itself |
| Code session | 10 minutes or one batch | One sitting |
| Machine certificate | 7 days, renewed below 3 | The values [ADR-027](../adr/027-short-lived-leaves-default.md) set |
| Machine web authority | 90 days, signed again by a keeper after 45. In manual mode or with no keeper, 365 days, signed again by an approval after 182. | ADR-048 choice 5. With a keeper, how long a device without Koi accepts a removed machine. |
| Renewal authority | Two years, signed again by any approval after one year | The web deadline with a keeper, and the longest a device without Koi accepts a stolen keeper that was removed |
| Web deadline warning | 60 days ahead | Room to act after a long absence |
| Recovery words | 24 | 256 bits |
| Phrase | 4 words | Enough only with the slow derivation, as J2 checks |
| Roster frame | 256 KiB | Room for 250 members, as Gate 1 checks |
| Proof | 255 rosters and 16 MiB | Each use of a recovery-level key adds one roster to what a new machine reads. Gate 1 records how many uses each mesh size leaves room for. |
| Remembered removals | 16,384 | Four full removal lists. A stolen operator key cannot grow a member's memory past it, and a recovery roster always fits. |
| Kept rosters | The last one adopted on each day for 365 days, and the newest 64 | Recovery sees the mesh as it was before a theft, and a burst of rosters cannot push that out |
| Link wait | From 1 second, doubling to 30 seconds, with a random part | The only timer and the only penalty a link has. The longest wait is how long two machines can take to find each other again after a long break. |
| Presence | Every 15 seconds, and a link that hears nothing for 45 seconds ends | The longest a machine that vanished still counts as verified |
| Answer deadline | 5 seconds | The longest one member can delay a roster or a stamp at another, each time it connects |
| Door | 32 connections that are not yet links. 8 of them are kept for addresses a link knows, one address holds at most 4, and each lasts at most 10 seconds. | A handshake and a knock both fit, strangers cannot keep members apart, and a flood cannot keep a place |
| Handshake | 3 seconds for a call's connect, and 3 for its TLS handshake | A call that takes longer counts as no answer. Both together stay below the door's 10 seconds, which a compile-time check holds, so a slow handshake cannot keep a door place for its whole time. |
| Operations in flight on a link | 4 | Operations are short administrative requests, and the calling end holds the rest back |
| Link reading rate | 256 messages a second | More than a full proof or a burst of operations needs, and little enough that a flood from one member costs almost nothing |
| Rosters verified and not followed | The last 16 are remembered | A rival roster is asked for once, however many links offer it |
| mDNS tag | Changes each UTC day, and the day before and after also match | An observer can follow a laptop across networks for one day at most, and clocks near midnight still match |
| Short fuzzing run | 5 minutes for each target whose reader, format or limits changed | A regression is caught in the change that makes it |
| Long fuzzing run | Until a target runs for an hour with no new coverage, before a release claim | Small bounded readers stop showing new paths long before a fixed day of runs would end |

## Stop conditions

- 0.3 fails. The design depends on accepting a peer by key.
- A matrix browser ignores name limits. Phase 7 waits for the owner.
- The independent review finds a flaw in the order, removal or recovery rules.
  Work returns to Phase 1, and no later gate counts until Gate 1 passes again.
- An effort budget cannot be met. The step changes, or the owner changes the
  budget.
- Clocks on real machines defeat the freshness window in installed trials. The
  window and the tolerance go back to the owner.
- A defect in what connects machines seems to need a table, a counter or a
  limit beside the three parts of ADR-048 section 14, or a state or an event
  the link table lacks. The design goes back to the owner before code works
  around it.

## Traceability

Each requirement the design was asked to meet, where ADR-048 decides it, and
the gate that proves it.

| Requirement | ADR-048 | Gate |
| --- | --- | --- |
| Create a mesh and invite machines | Sections 4 and 7 | 3, 4 |
| Twenty or more machines without visiting them | Section 4 | 4 |
| Direct connection between machines, with no dependence on SSH | Section 4 | 4 |
| What connects machines has few parts, and its guarantees come from its structure | Section 14 | 2 |
| Work with nothing, an authenticator app, a security key or both | Section 9 | 3 |
| Koi suggests a standby and the operator picks it | Section 6 | 5 |
| The standby is lost: the operator is told, picks another, and everything continues | Sections 6 and 8 | 5 |
| The operator's computer is lost: a new machine, the secret, and its roles return | Section 8 | 6 |
| Both lost: a new machine with the secret takes over the existing mesh | Section 8 | 6 |
| Both lost: an existing member with the secret takes over | Section 8 | 6 |
| Both lost: a new mesh, with the old one undone by its secret | Section 8, not built | None |
| Both lost and the secret forgotten: wipe each machine and invite it again | Section 8 | 6 |
| A person on A opens an application on B over valid HTTPS | Section 5 | 7 |
| HTTPS keeps renewing with no person, and a network can ask for a person behind every change | Sections 5, 6 and 7 | 3, 7 |
| A machine that cannot be called is told so, with the fix | Sections 4 and 14 | 2, 4 |
| Nothing of the earlier Certmesh remains | Section 11 | 9 |
| An appliance that cannot run Koi trusts the mesh and is trusted by it | Sections 5 and 6 | 8 |
| The mesh is founded on a desktop and an always-on machine issues over ACME | Section 6 | 8 |

## Outside this plan

The items ADR-048 defers have no phase here: the member-only tunnel, authority
derived from a security key, stamps that need several keepers and post-quantum
web certificates. The alternative of choice 14, a signed notice of removal, has
no phase either, and neither do links made on demand, the alternative of
choice 13. The
appliance (Phase 8, row 0.9 and the third demonstration) waits for day two.
macOS, phones and other appliances have no row in the matrix and no claim.

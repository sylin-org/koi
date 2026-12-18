# Kit: the six demonstrations on installed machines (Gate 10)

Gate 10 line 3 of the [signed-roster plan](../../docs/plans/certmesh-signed-roster.md#phase-10-review-and-trials)
passes when the six demonstrations of
["What done looks like"](../../docs/plans/certmesh-signed-roster.md#what-done-looks-like)
pass on the support matrix, from pinned artifacts on fresh machines, the
third on day two. This kit gives each one as exact steps. **Nothing in it
has been run.** Record every result in the evidence ledger
(`docs/plans/certmesh-roster-evidence.md`, "Phase 10: review and trials"),
one line per demonstration and matrix row. Tick Gate 10 line 3 only when
every row below has passed.

A lab script that already exercises a demonstration on Linux in containers
is named below as its **rehearsal**. A rehearsal is not the demonstration:
it runs from a checkout, in containers on one host, and the
[rules of evidence](../../docs/plans/certmesh-signed-roster.md#rules-of-evidence)
keep automated fixtures and installed trials apart.

## Rules for every run

- **Hosts.** The owner's two Linux machines that the plan's
  [support matrix](../../docs/plans/certmesh-signed-roster.md#support-matrix)
  names, and the fleet's Windows host for the Windows rows, each confirmed
  as `fleet/task.md` requires. Each installed trial is a fleet assignment
  run on its own host. **No run on the owner's daily desktop.** Where a
  demonstration needs more machines than that, use further fresh machines
  or virtual machines of the same operating system and say which.
- **Fresh machines.** A machine with no Koi on it before the run: no
  service, no `koi` account, no state, config or trust-store entry left by
  an earlier Koi. Check it and record the check (Linux: `id koi`,
  `ls /var/lib/koi /etc/koi`; Windows: `sc query koi`, the state folder).
  A virtual machine restored to a clean snapshot counts.
- **Pinned artifacts.** Every machine runs the same release:
  1. The owner tags the commit under trial (`git tag -s vX.Y.Z-certmesh-trial.N`).
  2. Build the release from that tag on each operating system:
     `cargo build --release --locked -p koi`, or take the artifacts the
     release workflow (`.github/workflows/release.yml`) builds from the tag.
  3. Record each artifact's SHA-256 (`sha256sum koi` on Linux,
     `Get-FileHash koi.exe -Algorithm SHA256` on Windows) in the ledger
     before the run, and check it on each machine before installing.
  4. `koi --version` on each machine must name the tag's commit.
  A run on any other build does not count, and a change to the product
  after the tag invalidates the evidence it touches.
- **Clocks.** Each machine keeps time from its normal time service. Record
  each machine's offset at the start (`timedatectl`, `w32tm /query /status`).
  Clocks that defeat the freshness window are a stop condition for the owner.
- **Secrets.** The recovery words are written on paper only. Never paste
  them into a file, a chat, a ticket or the ledger. Invites and bindings are
  shown once; do not save them.
- **Interventions.** Anything done that the guide does not say (an extra
  command, a file edited, a service restarted, a firewall rule added by
  hand, a question answered by a developer) is an intervention. Record each
  with the step it unblocked. A failure is recorded with its stage.

## The matrix

The first rows are Windows 11 x64 and Linux glibc x64, each as a member, as
the operator computer and as a duty holder. Clients are Edge or Chrome and
Firefox on both, and curl with the system TLS library on both. The
appliance is one OPNsense gateway, on day two.

Run every demonstration twice, so that each operating system holds each
role once:

| Run | Operator computer | Duty holder (keeper) | Other members |
| --- | --- | --- | --- |
| **W** | Windows | Linux | at least one Linux and one Windows |
| **L** | Linux | Windows | at least one Windows and one Linux |

For demonstration 2, every client below opens the application in both
directions (Windows client to a Linux server, Linux client to a Windows
server):

| Client | Windows | Linux |
| --- | --- | --- |
| Edge or Chrome | yes | Chrome or Chromium |
| Firefox | yes | yes |
| curl with the system TLS library | `curl.exe` (Schannel) | curl with the distribution's OpenSSL |

**Before Run W or any Windows row starts**, the Windows prerequisites must
have passed, since the demonstrations depend on them:
`scripts/lab/certmesh-windows-account.ps1` (the service account, row 0.10),
`.github/workflows/gate-4-windows.yml` (install and firewall rule),
`tools/certmesh-lab/gate7-windows.ps1`, and the Windows halves of rows 0.1,
0.2 and 0.7. On this tree Windows has **no name rule and no distrust**
(ledger, Phase 7, "Not built"), so demonstration 2 with a Windows client is
expected to fail until they are built. Record that as a failure, not as an
intervention.

## What to record, for every demonstration and run

| Field | Example of what goes there |
| --- | --- |
| Date, run (W or L), demonstration number | |
| Each machine: role, operating system and version, hardware or VM | |
| Artifact: tag, commit, SHA-256 per operating system, `koi --version` | |
| Clients and versions (demonstration 2) | |
| Network: one LAN, its kind (wired, Wi-Fi), anything between the machines | |
| Each step: the command or action, the machine, start and end time, the output that matters | |
| Interventions, each with its step | |
| Failures, each with its stage and what it needed | |
| Effort: what the operator typed, against the budget | See [effort budgets](../../docs/plans/certmesh-signed-roster.md#effort-budgets) |
| Result: passed, failed, or not reached, with the reason | |

The `koi --json certmesh status` output at the end of each demonstration,
from every machine, goes with the record (it names no secret).

## Demonstration 1: found a mesh, add machines without visiting them, and remove one

Gates 3, 4 and 5. Machines: the operator computer O, two new machines M1
and M2, and the duty holder K (a member that will keep the roster).
**Rehearsal**: `sh scripts/lab/certmesh-found.sh`,
`sh scripts/lab/certmesh-join.sh` and `sh scripts/lab/certmesh-daemons.sh gate5`.

1. On O, K, M1 and M2: check the artifact's checksum.
2. On O: install for the whole machine.
   Linux `sudo koi install --machine`; Windows, in an Administrator terminal,
   `koi install --machine`.
3. On O: `koi certmesh found --name o`. Write the sheet on paper. Type back
   the three words asked for. Record: one command, the sheet, one type-back.
4. On O: `koi certmesh status`. Record what it says protects the mesh and
   what can take it over.
5. On O: `koi certmesh window open --hours 24` and type `yes`.
6. On O: `koi certmesh invite k`, `koi certmesh invite m1`,
   `koi certmesh invite m2`. Each prints one join string. Carry each to its
   machine without saving it in a file (for example, typed or pasted through
   a remote console).
7. On K, M1 and M2, each a fresh machine: install with its string on
   standard input. Linux `sudo koi install --join -`; Windows, as
   Administrator, `koi install --join -`. Paste the string and press Enter.
   Install M2 with `--no-firewall` in one of the two runs.
8. On O: `koi certmesh admit`. Read the preview: each request with its
   evidence, the source address and whether its peer port answers. Type
   `yes`. Record the time from `yes` until `koi certmesh status` on each new
   machine says it is a member.
9. On O: `koi certmesh duty assign k` and `yes`. On every machine,
   `koi certmesh attention` is empty (M2 with `--no-firewall` says how many
   members cannot call it, and the step that fixes it).
10. On O: `koi certmesh remove m1 --preview`, then
    `koi certmesh remove m1` and `yes`. Record the delivery report ("reached
    X of Y").
11. On K and M2: within one second of the approval, `koi certmesh status`
    lists no link to M1. On M1: status says it is Cut off and how many
    members refuse it.

**Pass**: every step completes with no intervention; nobody visits M1 or M2
after step 7, moves a file or compares a fingerprint; every new machine is a
member after one approval; M1 is refused by every connected member within
one second; O's effort is within the budgets for Found, Add N machines and
Remove a machine.

## Demonstration 2: a person on A opens `https://b.<suffix>/app` in an ordinary browser, with no step on A

Gate 7. A and B are members from demonstration 1 (use a fresh mesh if
demonstration 1 failed). A is the client machine, B the server. Run every
client in the matrix, in both directions.
**Rehearsal**: `sh scripts/lab/certmesh-web.sh` (Chromium, Firefox ESR and
curl on Linux, in containers).

1. On B: start any HTTP application on `127.0.0.1:8080` that answers
   `/app` (for example `python3 -m http.server 8080` in a folder holding
   `app/index.html`).
2. On B: `koi proxy add app --listen 443 --backend 127.0.0.1:8080`. This is
   the one command on the serving machine.
3. On A, as an ordinary (non-administrator) account, with **no command run
   on A since it joined**: open `https://b.<suffix>/app` (default suffix
   `home.internal`) in each browser. Record: page shown, no warning, and the
   certificate's issuer chain as the browser shows it.
4. On A: `curl -sS https://b.<suffix>/app` with the system store (no `-k`,
   no `--cacert`).
5. On A: a name outside the suffix still resolves as before
   (`nslookup example.com` or `resolvectl query example.com`).
6. Optional, Gate 7 line 2: on B, serve the same name from an existing
   server through `koi certmesh web files DIR --reload CMD` or through local
   ACME, and repeat steps 3 and 4.

**Pass**: every matrix client opens the page with normal validation and no
warning, in both directions, and nothing was done on A. One command on B.
A Windows client fails on this tree (no name rule); record it.

## Demonstration 3 (day two): a gateway appliance obtains and renews its own certificate and resolves mesh names

Gate 8 and row 0.9. Use the owner's kit
[`gate8-opnsense.md`](gate8-opnsense.md), which maps every step to the
OPNsense screens. **Rehearsal**: `sh scripts/lab/certmesh-guests.sh` (a
Linux container stands in for the gateway).

Day two: this demonstration runs after the others pass, as the plan orders.
**Pass**: every Gate 8 line passes on the gateway, as the kit lists; the
operator's effort is one approval, one import and three pasted values per
appliance (the one-time guest-issuer and LAN-names duties recorded apart).

## Demonstration 4: the operator's computer is lost, and a new computer with the recovery words restores approval

Gate 6, L1. Start from the mesh of demonstration 1, with K and M2 members.
N is a fresh machine of the same operating system as O.
**Rehearsal**: `sh scripts/lab/certmesh-recover.sh`.

1. Record the pin from `koi certmesh status` on K.
2. Lose O: power it off and do not power it on again for this
   demonstration (a wiped disk is the same case).
3. On N: install for the whole machine (`koi install --machine`, elevated).
4. On N: `koi certmesh recover --name n`. Type the 24 words from the paper,
   and press Enter at the history (a loss: nothing to undo).
   It should find the members on the LAN through mDNS. If it says no member
   is known, give `--at ADDRESS:5642` of K and record that as an
   intervention (mDNS discovery during recovery is not yet proven).
   Read its count of members that answered, and type `yes`.
5. On K and M2: `koi certmesh status` shows the new epoch, and the same pin
   as step 1. Nothing is run on K or M2.
6. On N: `koi certmesh window open` and `yes`. The approval is adopted by
   K and M2.

**Pass**: approval works from N; no other machine was touched; the pin is
unchanged; every reachable member adopts the new roster. Effort: install,
the words, one confirmation.

## Demonstration 5: a machine holding duties is lost, one approval replaces it, and nothing else stops

Gate 5, L3. Start from a mesh where K holds the keeper duty and is the only
keeper (`koi certmesh duty move o k` if the founder still keeps), with
members A and B serving each other as in demonstration 2. In the run where
it applies, K also holds the guest-issuer duty (day two). Found this mesh
with `--window-hours 1` to see the window's end in an hour.
**Rehearsal**: `sh scripts/lab/certmesh-daemons.sh gate5` (two keepers,
stopping one) and the in-process test
`node::tests::gate5_l4_l3_…` (the only keeper; not on daemons).

1. Lose K: power it off.
2. On every member: `koi certmesh attention` names the quiet keeper.
   HTTPS between A and B keeps working (repeat demonstration 2's step 3).
3. On O: `koi certmesh duty suggest`, then
   `koi certmesh duty move k a` and `yes`. Record the time.
4. Wait past the window's end from step 1 (one hour with
   `--window-hours 1`). On every member: still a member, fresh, links
   Joined; HTTPS between members still works.
5. Variant (L4): repeat with no approval in step 3. When the window ends,
   members stop accepting each other and every status gives the reason;
   then `duty move k a` and `yes` restores them. Record the time to restore.

**Pass**: one approval replaces the lost duty holder, and nothing else
stops: links, HTTPS and approvals keep working through the window's end.

## Demonstration 6: both are lost, and the mesh is recovered with the words or founded again without them

Gate 6, L5, L6 and L7. Three variants; run each.
**Rehearsal**: no single lab covers it. Parts: `certmesh-recover.sh`
(recovery on a fresh computer), `certmesh-daemons.sh gate6` (leave, and a
member recovering).

**6a, with the words and a new machine (L5).**

1. Power off O and K together.
2. On a fresh machine N: install for the whole machine, then
   `koi certmesh recover --name n` with the words, as demonstration 4.
3. On N: `koi certmesh duty assign a` (or `duty move k a`) and `yes`.
4. Members adopt both rosters; HTTPS between members works.

**6b, with the words on an existing member (L6).**

1. Power off O and K.
2. On member A: `koi certmesh recover` with the words, Enter at the
   history, and `yes`.
3. On A: assign the keeper duty to another member.
4. Later, move the operator key to a desktop: on the desktop, installed and
   a member, `koi certmesh operator add --name desktop` with the words; then on the
   desktop, `koi certmesh operator retire a` with the words.

**6c, the words are lost too (L7).**

1. Power off O and K, and treat the paper as lost.
2. On each remaining machine: `koi certmesh leave` and type `LEAVE`.
3. On one of them: `koi certmesh found` (demonstration 1 from step 3), then
   a join window, one invite per machine, `koi certmesh join` on each
   (already installed for the whole machine), and one `admit`.
4. No old secret is used.

**Pass**: 6a and 6b restore approval and every duty with the words and no
step on the other members beyond the recovery itself; 6c founds a new mesh
with one local command per machine to leave and no old secret.

## After the runs

- One ledger line per demonstration and run, with the record above.
- The effort observed against each budget. A budget missed is the plan's
  stop condition: report it to the owner; do not redesign during the run.
- Gate 10 line 3 is ticked by the owner when every row has passed, the
  third on day two.

# Certmesh

Certmesh lets the computers in a home or small office trust each other
because you, the operator, signed their list. A **mesh** is that signed list
(the **roster**) of machine keys. Once a machine is listed, the others accept
it, find it on the network, and can open its web applications over HTTPS in
an ordinary browser.

This guide walks through each journey in order: installing, founding,
adding machines, serving an application, removing a machine, recovering
after a loss, leaving, and appliances that cannot run Koi. The
[reference](#reference) at the end lists every command, route and option.

**Provisional.** The `/v1/certmesh` routes, the `certmesh.peers_changed`
event and the options below may change or go away in any release
(STACK-0001 D7). The OpenAPI document marks each operation with
`x-koi-provisional: true`. Build nothing that has to keep working on them.

## What is proven, and where

Each journey says what proved it and links its line in the
[evidence ledger](../plans/certmesh-roster-evidence.md). The labels mean:

- **Proven on two real Linux machines**: installed on two physical
  computers on one LAN.
- **Proven on Linux, in containers**: Koi installed as a service in Debian
  containers with systemd, used the way this guide says.
- **Proven on Linux daemons, as root**: real Koi processes in a Linux
  container, started by a test rather than installed.
- **Proven in process**: inside one test program, often with a clock the
  test moves forward. Nothing was installed.
- **Not yet proven on Windows**: a kit or workflow exists for the owner to
  run, and nobody has run it. A journey proven on Windows says so; every
  other journey here is in this state on Windows, and macOS has no claim
  at all.

The earlier Certmesh (online CA, enrollment, backup and restore) is gone,
and nothing of it carries over. See [upgrading](upgrading.md).

## Before you start: Koi for the whole machine

Certmesh runs only in Koi installed **for the whole machine**, under Koi's
own account: the system user `koi` on Linux, and on Windows the service
account `NT SERVICE\koi`, with the Local System step `koi-system` for the
trust store and the name rule (a mesh an earlier install sealed for Local
System keeps that account). A Koi run by hand, or installed for one user, starts no
Certmesh: it makes no machine key, opens no port and advertises nothing,
and its status says that Certmesh needs Koi installed for the whole
machine. mDNS, DNS, UDP and the rest work as before.

`koi install` asks whether Koi is for this user (the default) or for the
whole machine, and says what the whole machine adds: Certmesh, DNS on port
53, and the **firewall step**, which opens Koi's peer port (TCP 5642), the
guest port (TCP 5646) and DNS (port 53) for private networks and closes them
again at uninstall. Nothing listens on the guest port unless the machine
holds the guest-issuer duty, and Koi's DNS refuses clients outside private
networks.

```sh
sudo koi install --machine
```

On Windows, run `koi install --machine` in an Administrator terminal.
`--no-firewall` leaves the firewall alone; the machine then says when other
members cannot call it, with the step that fixes it.

- On Linux the service runs as `koi`, its state folder belongs to `koi`
  alone, and only root changes the mesh: **proven on Linux, in containers**
  ([Gate 3](../plans/certmesh-roster-evidence.md#gate-3), the account line;
  [the account rulings](../plans/certmesh-roster-evidence.md#the-owners-account-rulings)).
- The firewall step under UFW, `--no-firewall`, and no rule left after
  uninstall: **proven on Linux, in containers**
  ([Gate 4](../plans/certmesh-roster-evidence.md#gate-4), the firewall
  line). firewalld was not run.
- A Koi run as an ordinary account starts no Certmesh: **proven on a
  Windows daemon and on Linux daemons**
  ([Gate 3](../plans/certmesh-roster-evidence.md#gate-3), the last prove
  line).
- The Windows user install, the machine install's firewall rule and the
  Windows service account: **not yet proven on Windows** (the kit
  `scripts/lab/certmesh-windows-account.ps1` and the workflow
  `.github/workflows/gate-4-windows.yml`).

## Founding a mesh

Pick the computer you will approve changes from: the **operator computer**.
On it, as an administrator:

```sh
sudo koi certmesh found --name laptop
```

Koi prints the **recovery sheet** once: the mesh's pin and 24 recovery
words. Write them on paper and keep it somewhere safe. Koi then asks you to
type back three of the words, and only then signs the first roster. The
words never reach the Koi service, a file or the network.

- `--manual` founds the mesh in manual mode: every change needs a person
  behind it, and nothing is admitted on name and address alone.
- `--suffix` sets the DNS suffix of the mesh's names (default
  `home.internal`).
- `koi certmesh check-sheet` asks for a sheet's pin and words and says
  whether they belong to this mesh. It signs nothing.
- `koi certmesh status` says in plain words what protects the mesh and what
  can take it over.
- `koi certmesh code enable` makes every approval need a code from an
  authenticator app. A code opens a session for one batch of changes, at
  most ten minutes, and is accepted once.

Founding with the type-back, the sheet check, no words left in any file,
log or capture, the code and status's plain words: **proven on Linux, in
containers** ([Gate 3](../plans/certmesh-roster-evidence.md#gate-3)). A
security key's co-signature (`--security-key`) was tried only with a
software stand-in, never with hardware. Not yet proven on Windows.

## Adding a machine

You add machines without visiting them, through a **join window**.

On a small network you trust, the shortest way is one string for every
machine:

```sh
sudo koi certmesh invite all     # opens the window, prints one join string
sudo koi install --join -        # on each new machine, with that string
sudo koi certmesh admit          # shows every machine waiting; one yes admits them
```

Any machine on the network can ask while that window is open, so `admit`'s
list of names and addresses is the only check: read it before you type
`yes`. The roster records those machines as admitted on the weakest
evidence, and a mesh in manual mode refuses `invite all`.

With stronger evidence for each machine:

1. On the operator computer, open the window:

   ```sh
   sudo koi certmesh window open --hours 24
   ```

2. Give each machine one **join string**. `koi certmesh invite NAME`
   makes a string with a one-machine invite inside, shown once (a machine
   named `all` cannot have one: that word means every machine).
   `koi certmesh join-string` makes one with no invite; admitting a machine
   then needs its fingerprint or the phrase on its screen. Only the joining
   machine shows them: type a fingerprint at `koi certmesh admit
   --fingerprint`, which asks for it. An agent cannot give one.
3. On each new machine, install for the whole machine with its string on
   standard input, so the invite never shows in the process list:

   ```sh
   sudo koi install --join -
   ```

   On a machine that already has Koi for the whole machine, run
   `sudo koi certmesh join` and paste the string.
4. Back on the operator computer, admit everyone waiting in one approval:

   ```sh
   sudo koi certmesh admit
   ```

   It shows each request with its evidence (an invite, a fingerprint, a
   phrase, or a name and address, the weakest), flags duplicate and
   unexpected names, asks for `yes`, signs one roster and delivers it.
5. Close the window with `koi certmesh window close`, or let it close by
   itself (24 hours by default, at most 7 days).

Members then find each other through Koi's mDNS, even after their addresses
change, and keep one link to every listed machine.

- Two machines joining a founded mesh with one string each and one
  approval: **proven on Linux, in containers**
  ([Gate 4](../plans/certmesh-roster-evidence.md#gate-4), line 1).
- 25 machines admitted by one approval: **proven in process**, all members
  about 7 seconds after the approval (Gate 4, line 2).
- A capture of a complete join holds no private key and no invite: **proven
  on Linux, in containers** (Gate 4, line 3).
- After every peer address changes, members on a real LAN rejoin through
  mDNS, 30 times of 30, in under two seconds: **proven on two real Linux
  machines** ([Gate 2](../plans/certmesh-roster-evidence.md#gate-2-1), the
  mDNS line).
- Joining on Windows: **proven on Windows 11, installed**: a join string
  and one admit on a Linux founder (Gate 7 on Windows, in the evidence
  ledger).

A machine whose peer port is closed still joins by calling the others. Its
status says how many members cannot call it and how to open the port:
**proven on Linux daemons** ([Gate 2](../plans/certmesh-roster-evidence.md#gate-2-1),
P9), with a loopback stand-in rather than a real firewall.

## Serving an application

Every member gets a name under the mesh suffix, such as `b.home.internal`,
and a certificate for it that every other member trusts. A person on A can
open `https://b.home.internal/app` in an ordinary browser, with no step on
A.

On B, the machine that serves the application, choose one:

- put the application behind Koi's proxy, for example
  `koi proxy add app --listen 443 --backend 127.0.0.1:8080`, and Koi serves
  B's certificate;
- for a server Koi does not run, such as nginx, have Koi write the
  certificate, chain and key as files into a folder Koi's account can
  write, and run a reload after each new certificate:
  `sudo koi certmesh web files DIR --reload "systemctl reload nginx"`.
  The key file is private to Koi's account: the server reads it as root
  or Local System, or the reload command, which runs as Koi's account,
  gives it access;
- point an ACME client (lego, for example) at Koi's local ACME endpoint,
  `http://127.0.0.1:5643/acme/directory`. It issues only this machine's
  name and the names one label beneath it, with dns-01 answered through
  Koi's DNS API, which needs the daemon token.

`koi certmesh web status` shows the chain, when it ends, and the mesh's
**web deadline**, the earliest date HTTPS would stop without renewal. A
warning appears 60 days ahead. With a keeper (below), certificates renew
with no person.

- A browser on A opening B's application through Koi's proxy, from files
  with nginx, and through local ACME with lego, each across a renewal:
  **proven on Linux, in containers**, with Chromium, Firefox ESR and curl
  ([Gate 7](../plans/certmesh-roster-evidence.md#gate-7), lines 1 and 2).
- Certificates keep renewing with the operator's computer off for longer
  than a certificate's life, and for 400 days with keepers: **proven in
  process** only (Gate 7, lines 3 and 4). It was not run on daemons,
  because a daemon reads the real clock.
- Names outside the suffix resolve as before: **proven on Linux, in
  containers** (Gate 7, line 12).
- On Windows the service installs the web root and sets one name rule
  (a Name Resolution Policy Table rule sending names under the suffix to
  Koi's DNS on 127.0.0.1), and takes both away when the machine leaves.
  **Proven on Windows 11, with a private daemon run as Local System**:
  a mesh name resolved through Windows' own resolver, other names
  resolved as before, and a restart kept both
  (`tools/certmesh-lab/name-rule-windows.ps1`). When a machine is
  removed, the service puts its authority in Windows' Untrusted
  Certificates store, which Chrome and Edge honor (the same kit, with a
  second private daemon removed). **Proven installed, with Windows as the
  client**: Chrome, Edge and PowerShell opened an application on a Linux
  member with no step on Windows, and refused a removed member's chain.
  `curl.exe` checks revocation by default and mesh certificates carry no
  revocation address, so it refuses them. Give it `--ssl-revoke-best-effort`,
  or put the line `ssl-revoke-best-effort` in curl's config file (`.curlrc`
  or `_curlrc` in your home folder) once. Browsers and PowerShell need
  nothing, and the certificates stay as they are (the owner's ruling,
  2026-12-18). **Proven
  installed, with Windows serving**: Firefox and curl on a Linux member
  opened its application through Koi's proxy, and from Koi's files served
  by a stand-in server across two new certificates (Gate 7, lines 1 and
  2).

## Removing a machine

```sh
sudo koi certmesh remove b --preview
sudo koi certmesh remove b
```

The preview names the members that take the removal at once (those
connected to this computer) and when the rest stop accepting the removed
machine: the end of the window they hold. After `yes`, Koi signs and
reports, for example "reached 18 of 20; the others lapse by 2026-12-18
14:10 UTC".

- Every connected member refuses the removed machine within a second:
  **proven on Linux daemons, as root**
  ([Gate 5](../plans/certmesh-roster-evidence.md#gate-5), line 1), and in
  12.7 ms on **two real Linux machines**
  ([Gate 2](../plans/certmesh-roster-evidence.md#gate-2-1)). A member that
  could not be reached refuses it at its window's end: **proven in
  process**.
- A removed key is never accepted again, even from a roster an operator key
  signs; only the recovery words restore it: **proven on Linux daemons, as
  root** (Gate 5, line 2).
- The removed machine's name stops resolving within a second on every
  member, and Chromium on a member refuses its old certificate chain:
  **proven on Linux, in containers** (Gate 7, line 8). curl with the system
  store and Firefox still accept the old chain until it expires, because
  Linux's system store and Firefox have no distrust. A device without Koi
  accepts it until it expires, unless it fetches the revocation list.
- What keepers signed ends with a removal too. The approval that removes a
  machine or a guest revokes every keeper's renewal authority and signs a
  new one only over each keeper's new renewal key, so an authority a keeper
  signed before then chains only to a revoked one. Every listed member gets
  a new machine authority at that approval, and its certificates change. A
  keeper that was not reachable renews nothing until the next approval;
  `koi certmesh status` and the preview before the yes name it. Removing a
  guest moves the guest issuer to a new guest key the same way. Chromium,
  Firefox, curl and OpenSSL refuse such an authority, and the remaining
  guests' certificates keep working: **proven on Linux, in a container**.
  Chrome, Edge and Schannel (curl.exe) behave the same: **proven on
  Windows**.

## Keepers and other duties

A **keeper** is an always-on member that stamps the roster as current,
holds the waiting list while a join window is open, and renews members' web
certificates. Koi suggests keepers from observed uptime, and you choose.

```sh
koi certmesh duty suggest
sudo koi certmesh duty assign nas
sudo koi certmesh duty move nas server
```

- With two keepers, losing one changes nothing: **proven on Linux daemons,
  as root** (Gate 5, line 4).
- With the only keeper lost, members stop accepting each other when the
  window ends, every status says why, and one approval naming another
  keeper restores them: **proven in process** only (Gate 5, line 5).
- `koi certmesh attention` lists everything that wants a decision; empty
  means healthy (Gate 5, line 6, in process and on Linux daemons).

A member can let another member ask it for an operation:
`sudo koi certmesh grant add NAME status` on the destination, and
`koi certmesh ask NAME status` on the member. The one grantable operation
is `status`. **Proven on Linux daemons, as root** (Gate 5, line 3).

## Recovering after a loss

The recovery words take the mesh back from any computer, a fresh one
included, with no other machine touched. Type them when the command asks;
never pass them as arguments.

**The operator's computer is lost.** On a new computer, install Koi for the
whole machine, then:

```sh
sudo koi certmesh recover --name laptop2
```

It finds the members (the addresses it knows, mDNS, and `--at
ADDRESS:PORT`), trusts only a chain that holds a roster your words signed,
and warns when fewer than half of the members answered. Then it shows what
happened to the mesh, newest first, and asks which is the last change you
made yourself:

```text
What happened to this mesh, newest first:
    4  2026-12-18 03:12  laptop        removed nas, cam
    3  2026-12-18 03:11  laptop        added intruder
    2  2026-12-17 18:40  laptop        added cam
    1  2026-12-15 09:02  laptop        founded
Which is the last change you made yourself? [4: the newest, undo nothing]
```

After a loss, press Enter: nothing is undone. After a theft, type the
number of your last change: every change after it is undone. The machines
removed since come back, and members added since are dropped. It lists
them by name with anything else that changed, and one `yes` signs the
roster that starts the next epoch. You type the words once. The new
computer becomes the operator computer, and the lost one's key is retired
unless you pass `--keep-operators`.

- **Proven on Linux, in containers**, installed: the operator's container
  removed, a fresh one recovered with the words, the other member adopted
  the new roster with no step on it, and the pin was unchanged
  ([Gate 6](../plans/certmesh-roster-evidence.md#gate-6), line 1).
- Finding the members through mDNS during recovery was not tested: the
  tests pass `--at`.

**A stolen operator key removed machines.** Pick your last change, as
above. Undoing a thief's removals and admissions is **proven in process**:
the history, the pick and the one recovery that restores both machines and
drops the thief's
(`one_recovery_restores_every_machine_a_thief_removed_while_the_thief_keeps_signing`).
For scripts, `recover --since DATE` with `--restore NAME` and `--drop NAME`
does the same without the question. Give a time clearly before the first
change to undo: each member dates a roster by its own clock, so a time
within seconds of the change can fall after it on a machine whose clock
runs behind. A member that saw a machine removed
keeps refusing it until one more recovery restores it by name. **Proven on
Linux daemons, as root**, with `--since` (Gate 6, lines 2 to 6).

Recovery brings a machine back only when a roster that a key signed, kept
by some member, removed it after the change you picked. A member that only
says it refuses a machine is shown, and nothing is restored on its word:
remove that machine and admit it again if it should stay. **Proven in
process** (`a_members_claim_restores_nothing_and_a_dropped_machine_stays_dropped`).

**Other changes made with the words**, each **proven on Linux daemons, as
root** (Gate 6, lines 10 and 11):

- `koi certmesh replace-words` prints a new sheet. The pin stays, and
  members refuse the old words from then on.
- `koi certmesh operator add | retire` changes the operator computers. An
  operator key alone cannot.
- `koi certmesh standby enable | retire`, in automatic mode only: a member
  keeps a second recovery-level key under a passphrase, and
  `recover --standby` uses it. It was not run on an installed service.

`koi certmesh replace-web-root`, on an operator computer, replaces the web
root with the words, and every member installs the new one by itself:
**proven on Linux, in containers** (Gate 7, line 11). Like recovery, it finds
the newest roster the members hold and asks for a yes before it signs.

**Everything is lost and the words are forgotten.** Leave the mesh on each
machine (below) and found a new one.

## Leaving

```sh
sudo koi certmesh leave
```

Type `LEAVE`, or pass `--yes`. It works with every other machine off. It
deletes this machine's key, pin, checkpoint, roster, kept rosters and
remembered removals, and replaces its web key with a new one. On Linux it
also removes the web root, the browsers' policies (Firefox's policy file
goes too when Koi's entry was all it held), the name rule and the pin
record. The machine can then join another mesh.
**Proven on Linux, in containers**, installed
([Gate 6](../plans/certmesh-roster-evidence.md#gate-6), line 9). On
Windows it removes the name rule, the web root and the distrusted
authorities: **proven on Windows 11, installed** (Gate 7 on Windows, in
the evidence ledger).

`koi uninstall` on Linux also removes the web root, the browsers' policies
and the name rule, and closes the firewall rule: **proven on Linux, in
containers** ([Gate 7](../plans/certmesh-roster-evidence.md#gate-7), line
12; Gate 4). Uninstall keeps Koi's settings that have nothing to do with
Certmesh ([Gate 9](../plans/certmesh-roster-evidence.md#gate-9), the
upgrade line).

## Guests and appliances

An appliance that cannot run Koi, such as a gateway, a printer or a camera,
can be a **guest**: a name and an address in the roster, with a certificate
from the mesh. This journey is proven only on a Linux container standing in
for the gateway, not on a real gateway
([Gate 8](../plans/certmesh-roster-evidence.md#gate-8)). The owner's kit
for an OPNsense gateway, with every step mapped to its screens, is
`tools/certmesh-trials/gate8-opnsense.md`.

On the operator computer, one command and one `yes`:

```sh
sudo koi certmesh guest add gw 192.0.2.1
```

The first guest also needs two duties: the **guest issuer**, which serves
ACME to appliances on the guest port, and **LAN names**, which answers mesh
names for devices without Koi. When no member holds them, that same
approval gives both to a keeper: another always-on machine you chose, or
this computer when it is the only keeper. Move them later with
`guest issuer NAME` and `guest lan-names NAME`. The installer's firewall
step has already opened the guest port and DNS for private networks.

After the approval it prints, once, what the appliance needs: the mesh's
root to import; the ACME directory, a key id and an HMAC key (a binding that
admits one account for this guest's name, once, within an hour); the name
to ask for; and the domain and servers its resolver forwards to.
`koi certmesh guest binding gw` makes a new binding later. Like
`guest sign` and `guest bundle`, it asks you to type `yes`, and for the
authenticator code when this computer requires one, as an approval does.

On the appliance, by hand: import the root, paste the three values into its
ACME client, choose http-01 or dns-01, renew well inside the 30-day
certificate life, forward the suffix to the servers printed, and fetch the
revocation list from `https://acme.<suffix>:5646/revocations.crl`.

- One machine, founded with nothing else set up, and one `guest add`: an
  appliance stand-in obtains its certificate with only the printed values,
  through a firewall that denied everything incoming before Koi was
  installed. See [the ledger](../plans/certmesh-roster-evidence.md), Phase
  10, day zero.

An appliance that cannot do ACME can use a signing request that the
operator computer signs (`guest sign`) or, the weakest route, a key and
certificate Koi makes (`guest bundle`), which every listing labels as such.
Both routes: **proven on the stand-in** (Gate 8, line 7).

## Reference

### Commands

Every `koi certmesh` command talks to the Koi service over its local
authority socket; no token is read or sent. Reads work for any account.
Changes need local administration: root on Linux, an elevated administrator
on Windows. Every change shows a preview and asks for `yes`.

| Command | Does |
| --- | --- |
| `found [--name N] [--mesh M] [--suffix S] [--window-hours H] [--manual] [--security-key KEY.pub]` | Founds a mesh on this computer: the sheet once, then the type-back |
| `check-sheet` | Checks a sheet's pin and words against this mesh. Signs nothing |
| `status` | The state and why, and what protects the mesh and what can take it over |
| `change --admit NAME=KEY-ID --remove NAME --keeper NAME --verify NAME=KEY-ID --assign-keeper NAME --release-keeper NAME` | Any roster change, through one approval |
| `approve PREPARED` | Approves a change prepared earlier, for example by an agent |
| `code enable` / `code end` | Requires an authenticator code for approvals, or ends the open session |
| `window open [--hours H] [--cap N] [--name-address]` / `window close` | Opens or closes the join window |
| `invite NAME [--at ADDR:PORT]` / `join-string [--at ADDR:PORT]` | A join string with or without a one-machine invite |
| `join [STRING] [--name N]` | Asks to join with a join string, read from standard input when not given |
| `admit [--fingerprint] [--phrase NAME=WORDS] [--expect NAME=ADDR] [--prepare-only]` | Admits the waiting requests as one batch; `--fingerprint` asks for the fingerprints the joining machines show |
| `remove NAME... [--preview]` | Removes members and reports who holds the removal |
| `duty suggest` / `assign` / `release` / `move` | Keeper duties |
| `grant add NAME OP...` / `grant remove` / `grant list`, `ask NAME OP` | Grants on this machine, and asking a member |
| `attention` | What wants a decision here. Empty means healthy |
| `recover [--name N] [--since WHEN] [--restore N]... [--drop N]... [--keep-operators] [--at ADDR:PORT]... [--standby]` | Takes the mesh back with the words or the standby; without `--since`, `--restore` or `--drop` it asks for the last change you made and undoes the rest |
| `replace-words`, `operator add` / `retire`, `standby enable` / `retire` | Changes made with the words |
| `leave [--yes]` | Leaves the mesh |
| `web status` / `files DIR [--reload CMD]` / `no-files` / `revocations` | The web branch on this computer |
| `replace-web-root` | Replaces the web root with the words |
| `guest list` / `add NAME ADDR [--route R]` / `remove` / `issuer` / `lan-names` / `binding` / `sign` / `bundle` | Guests and their duties |

`koi install --machine`, `--user`, `--join STRING|-` and `--no-firewall`
are described in [installation](install-and-service.md).

### Routes

Every route needs the daemon token (`x-koi-token`), the reads included. A
token can read and prepare. It cannot found, approve, join, give a pin or
offer a roster: those are only on the local authority socket.

| Route | Does |
| --- | --- |
| `GET /v1/certmesh/status` | State and reason, key, pin, roster, number, epoch, freshness, each link, the join window and waiting list |
| `GET /v1/certmesh/peers` | The machines whose link is Joined, with their roster names |
| `POST /v1/certmesh/prepare` | Previews a change and returns its `prepared` hash. Signs nothing |
| `GET /v1/certmesh/attention` | The attention list |
| `GET /v1/certmesh/duties` | The keepers, and members suggested for the duty |
| `GET /v1/certmesh/grants` | The grants this machine made |
| `GET /v1/certmesh/recovery` | What recovery would rest on here |
| `GET /v1/certmesh/web` | The web branch on this machine |
| `GET /v1/certmesh/web/revocations` | The revocation list, DER |
| `GET /v1/certmesh/guests` | The guests, the guest issuer and the LAN-names holders |

The MCP tools `certmesh_status` and `certmesh_prepare` read and prepare; no
tool approves.

### Events

`GET /v1/events` sends `certmesh.peers_changed` with `{"peers": [...]}`
each time the set of Joined peers changes. An application that follows it
sees a removed machine leave as soon as this machine adopts the removal.

### Options

| Option | Environment | Config key | Default |
| --- | --- | --- | --- |
| `--no-certmesh` | `KOI_NO_CERTMESH` | none | off: Certmesh runs, idle until given a mesh |
| `--peer-port` | `KOI_PEER_PORT` | `peer_port` | 5642 |
| `--peer-bind` | `KOI_PEER_BIND` | none | `0.0.0.0` (IPv4 only) |
| `--acme-port` | `KOI_ACME_PORT` | `acme_port` | 5643, loopback only |
| `--guest-port` | `KOI_GUEST_PORT` | `guest_port` | 5646, every address, on the guest issuer only |

Every port and who may reach it is in [ports](../reference/ports.md). What
each key can and cannot do is in
[Certmesh security](../reference/certmesh-security.md). The formats are in
[certmesh-format](../reference/certmesh-format.md) and the link rules in
[certmesh-links](../reference/certmesh-links.md).

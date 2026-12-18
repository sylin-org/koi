# Certmesh (provisional)

**Provisional.** Everything on this page is provisional under STACK-0001 D7:
the `/v1/certmesh` routes, the `certmesh.peers_changed` event and the
options below may change or go away in any release. The OpenAPI document
marks each operation and the `certmesh` tag with `x-koi-provisional: true`.
Build nothing that has to keep working on them.

Certmesh is being rebuilt as an operator-signed roster
([ADR-048](../adr/048-certmesh-signed-roster.md)). This build founds a
mesh, changes its roster through one approval path, and keeps links to
the machines the roster lists. It cannot yet let a machine join on its
own, issue certificates or serve ACME; those come in later phases. The document formats are in
[certmesh-format](../reference/certmesh-format.md) and the link rules in
[certmesh-links](../reference/certmesh-links.md).

## Where Certmesh runs

Certmesh runs only in Koi installed for the whole machine (`koi install`
as an administrator), which runs under Koi's own account: the system user
`koi` on Linux, and on Windows the service account (`NT SERVICE\koi`, or
Local System until the owner's check of that account passes). A Koi run by
hand, or installed for one user (`koi install --user`), starts no
Certmesh: it makes no machine key, opens no peer port and advertises
nothing. Its status, `/v1/certmesh/status` and the Certmesh screen say
that Certmesh needs Koi installed for the whole machine. Nothing else
changes: mDNS, DNS, UDP and the rest work as before. There is no option
that runs Certmesh as a user.

## What a machine does

A machine that has not been given a mesh is **not a member**: it opens no
peer port and sends nothing. Once given the pin of a mesh (the hash of the
mesh's first roster), it:

- opens its peer port (TCP, 5642 by default) and keeps one link to each
  machine its roster lists, over TLS with the machine keys;
- accepts a newer roster from any link, on the roster's signatures alone,
  and passes it to every other link at once;
- announces its peer port over Koi's mDNS under a tag only holders of the
  pin can match (service type `_koi-certmesh._tcp`), so members find each
  other's addresses on the local network, even after the addresses change;
- refuses every machine its roster does not list.

The status says which state the machine is in and why, for example
"alone: none of the other 2 members can be reached", or that members
cannot call this machine and its peer port should be opened.

## Founding and approving

`koi certmesh` talks to the Koi service over a local socket in Certmesh's
state folder. Only Koi's own account and administrators (root on Linux)
can reach it; no token is read or sent, and nothing that holds a token can
found a mesh or approve a change. Run these as an administrator (`sudo` on
Linux).

| Command | Does |
| --- | --- |
| `koi certmesh found [--name N] [--manual] [--security-key KEY.pub]` | Founds a mesh on this computer: makes the operator key in the service, prints the recovery sheet once (the pin and 24 words), then asks for three of the words. Only then is the first roster signed. The words never reach the service |
| `koi certmesh check-sheet` | Asks for a sheet's pin and words and says whether they belong to this mesh. Signs nothing |
| `koi certmesh status` | The state, and in plain words what protects the mesh and what can take it over |
| `koi certmesh change --admit NAME=KEY-ID [--keeper NAME] --remove NAME --mode manual ...` | Shows the change, asks for `yes`, asks for a code or the security key when the mesh requires one, signs, delivers and reports which members hold the new roster |
| `koi certmesh approve <prepared>` | The same, for a change prepared earlier, for example by an agent |
| `koi certmesh code enable` / `code end` | Requires a code from an authenticator app for approvals (shows the enrollment once), or ends the session a code opened |

A code opens a session for one batch of changes, at most ten minutes. A
code is accepted once; the code before or after the current one is
accepted too, and a code from further away is named as clock skew.

A security key co-signs through `ssh-keygen -Y sign` with an
`sk-ecdsa-sha2-nistp256@openssh.com` key. **Untested on hardware**: only a
software stand-in has been tried, and status says so.

Who may approve can change only with the recovery words. A change the
operator key signs that touches it is refused by every member.

## Removing, duties and grants

| Command | Does |
| --- | --- |
| `koi certmesh remove NAME... [--preview]` | Shows who takes the removal at once (the members connected to this computer, within a second) and when the rest stop accepting the removed machine: the end of the window they hold. After `yes`, signs and reports, for example "reached 18 of 20; the others lapse by 2026-12-18 14:10 UTC", read from what each connected member last said it holds |
| `koi certmesh duty suggest` | The keepers, and the other members ranked by how long their links have stayed connected here. Signs nothing |
| `koi certmesh duty assign NAME` / `release NAME` / `move FROM TO` | Gives, takes or moves the keeper duty in one approval. Koi never changes a duty without one |
| `koi certmesh grant add NAME OPERATION...` / `grant remove NAME [OPERATION...]` / `grant list` | On the destination: lets a member ask this machine for an operation, recorded here against the member's key. Nothing is sent to the member and no token is made. The one operation is `status` |
| `koi certmesh ask NAME OPERATION` | Asks a member over this machine's own link. The member answers only if it granted this machine's key the operation |
| `koi certmesh attention` | What wants a decision here: waiting requests, one keeper or none, a keeper gone quiet, a stale roster, a removed key a roster lists, the weakest evidence, a link that does not hold, a member that cannot be called, another protocol version. Empty means healthy. Status carries the same list |

A removed machine is refused at once by every member that holds the
removal, and never accepted again, even if a roster an operator key signs
lists it: only the recovery words restore a removed key. With two keepers,
losing one changes nothing. With the only keeper lost, members stop
accepting each other when the window ends, and `duty move` restores them
with one approval.

## Loss and recovery

The recovery words take the mesh back from any computer, a fresh one
included, with no other machine touched. They are typed into the command,
never passed as arguments, and never reach the service or the network.

- `koi certmesh recover [--name N] [--since DATE] [--restore NAME]...
  [--drop NAME]... [--keep-operators] [--at HOST:PORT]...` finds the members
  (the addresses this machine knows, mDNS and `--at`), trusts only a chain
  that holds a roster the words signed, and warns when fewer than half of
  the listed members answered. `--since` (a day, or a minute as
  `YYYY-MM-DDTHH:MM`, UTC) shows what changed since then, from the rosters
  members keep, and offers the machines removed since. It signs the roster
  that starts the next epoch, makes this computer the operator computer
  (other operator keys are retired unless `--keep-operators`), delivers it,
  and reports which members hold it and which still refuse a machine it
  lists. A member that saw a machine removed keeps refusing it until one
  more recovery restores it by name.
- `koi certmesh replace-words` prints a new sheet; the pin stays. Members
  keep the change as their checkpoint and refuse the old words from then
  on; the report names each member that lacks it. A join string made after
  the change carries the checkpoint.
- `koi certmesh operator add | retire` change the operator computers with
  the words. An operator key alone cannot.
- `koi certmesh standby enable | retire`: in automatic mode only, a member
  keeps a second recovery-level key, encrypted with a passphrase, and
  `koi certmesh recover --standby` recovers with it. It cannot replace the
  words.
- `koi certmesh leave` (type `LEAVE`, or `--yes`) works with every other
  machine off: it deletes this machine's key, pin, checkpoint, roster, kept
  rosters and remembered removals, and, as root on Linux, the pin record.

Each member keeps its newest 64 rosters and the last of each day for a year,
and shows them only to the holder of a recovery-level key its roster names.

## Routes

All need the daemon token (`x-koi-token`), the reads included.

| Route | Does |
| --- | --- |
| `GET /v1/certmesh/status` | State and reason, key, pin, roster hash, number and epoch, freshness, and each link with its state, address and whether calls answer both ways |
| `GET /v1/certmesh/peers` | The machines whose link is Joined, with their roster names |
| `POST /v1/certmesh/pin` | `{"pin": "<hex>", "hints": ["host:port", ...]}`: gives this machine its mesh, and addresses to call. A different pin later is refused |
| `POST /v1/certmesh/offer` | `{"proof": ["<base64 frame>", ...], "stamps": [...]}`: offers a hand-built proof, the first roster first, as a member would. Answers `adopted`, `ignored` or an error |
| `POST /v1/certmesh/prepare` | `{"admit": [...], "remove": [...], "verify": [...], "duties": [...], "mode": "manual"}`: previews a change and returns its `prepared` hash. A removal's preview carries `removal`, and a change that leaves fewer than two keepers carries `warnings`. Signs nothing; an operator approves it with `koi certmesh approve` |
| `GET /v1/certmesh/attention` | The attention list. Empty means healthy |
| `GET /v1/certmesh/duties` | The keepers, and the members suggested for the duty from observed uptime |
| `GET /v1/certmesh/grants` | The grants this machine made, and the operations it can grant. Granting is only on the local socket |
| `GET /v1/certmesh/recovery` | What recovery would rest on here: the checkpoint, the members that lack it, the recovery-level keys by key id, how many rosters this machine keeps and whether it keeps a standby key. Recovery is only on the local socket |

`/pin` and `/offer` stand in for joining, which replaces them. The MCP
tools `certmesh_status` and `certmesh_prepare` read and prepare; no tool
approves.

## Events

`GET /v1/events` sends `certmesh.peers_changed` with `{"peers": [...]}`
each time the set of Joined peers changes. An application that follows it
sees a removed machine leave as soon as this machine adopts the roster
that removes it.

## Options

| Option | Environment | Default |
| --- | --- | --- |
| `--no-certmesh` | `KOI_NO_CERTMESH` | off: Certmesh runs, idle until given a pin |
| `--peer-port` | `KOI_PEER_PORT` (config `peer_port`) | 5642 |
| `--peer-bind` | `KOI_PEER_BIND` | `0.0.0.0` (IPv4 only) |

The installer does not open the peer port in a firewall. A member whose
peer port is closed still joins by calling the others, and its status says
how many members cannot call it. Port 5642 belongs to the
machine-wide Koi alone.

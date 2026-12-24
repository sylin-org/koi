# ADR-048: Certmesh as an operator-signed roster

Status: Accepted on 2026-12-17. Proposed on 2026-12-16 and revised on
2026-12-17, as [Revisions](#revisions) records. A trial build of Phases 0 to 5
exists on a branch of the rebuild line and moves to mainline. No gate of the
plan has passed.
Decision owner: Koi maintainer.
Execution: [Certmesh signed-roster plan](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/plans/certmesh-signed-roster.md).

This record governs Certmesh from its acceptance, and its work starts at once.
No existing mesh has to keep working, so the earlier implementations are
deleted, not migrated. [ADR-046](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/046-container-lan-adoption.md) and
[Epic 004](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/fleet/epics/004-container-lan-adoption.md) keep their
authority over the container workflow. Where the epic builds on the earlier
Certmesh, this record's plan takes its place.

## Context

Certmesh has to deliver three things to a home lab or a small business:

1. **Membership.** Which machines belong to a private space the operator
   governs, in a form one machine can prove to another.
2. **Ordinary HTTPS between members.** With machines A and B in one mesh, a
   person on A opens `https://b.home.internal/app` and the browser validates it
   with no warning and no step on A.
3. **Devices that cannot run Koi.** An appliance such as a gateway can trust
   the mesh and be trusted by it.

The operator's effort is part of the requirement. Reaching a machine in person
is easy with three machines and impractical with twenty. The operator may own
an authenticator app, a hardware security key, both or neither.

Two implementations exist. Both were read at the commits named below, and
neither was run for this record.

| | Mainline, `dev` at `692483f` | Rebuild, `codex/koi-rebuild` at `3e06465` |
| --- | --- | --- |
| What every machine trusts | A classical certificate authority (CA) installed in operating system trust stores, with no limit on the names it can sign | A post-quantum root pinned by each daemon |
| Where its key lives | On a running CA host that signs seven-day certificates | In the issuer's service state, unencrypted |
| When that host is down | Renewals stop, and services lose HTTPS as certificates expire | Roster refresh stops, and peers lose eligibility within 24 hours |
| Surviving its loss | A standby holding a copy of the CA key, or an encrypted backup | A sealed backup, a recovery key and a restore the operator must fence by hand |
| Adding a machine | An invite whose secret travels in the join request over plain HTTP | Manual file transfers in both directions and a fingerprint comparison |
| HTTPS between members | Manual DNS, proxy, root export and root install | Outside its scope |

Sources for mainline: the [Certmesh guide](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/guides/certmesh.md), the
[recovery runbook](https://github.com/sylin-org/koi/blob/2a402c04ba29c70113f0e903fea4343745075d4d/docs/guides/certmesh-ha-recovery.md), the
[trusted HTTPS tutorial](https://github.com/sylin-org/koi/blob/2a402c04ba29c70113f0e903fea4343745075d4d/docs/tutorials/trusted-https.md),
[ADR-017](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/017-certmesh-trust-lifecycle.md),
[ca.rs](https://github.com/sylin-org/koi/blob/2a402c04ba29c70113f0e903fea4343745075d4d/crates/koi-certmesh/src/ca.rs) and the
[join command](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/crates/koi/src/commands/certmesh.rs). Sources for the
rebuild: `docs/certmesh-security.md` and `docs/peers.md` on that branch.

The two designs share one cause of fragility: **the key every machine trusts
lives on a server that must stay online.** Custody and availability then pull
against each other. Locking the key away stops the service, and keeping the
service running keeps the key exposed. Surviving the loss of that server means
copying or restoring the key, and a copy cannot be recalled.

The owner's direction for this design is to ignore both implementations, to
break and rebuild wherever that removes a fragile or bloated part, and to aim
for "the minimum number of maximally meaningful moving parts"
([Mission Deslop](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/plans/mission-deslop.md)), within Certmesh's intent, its
deliverables and an easy operator experience.

## Decision

A mesh is a signed list of machine keys. Only keys the operator holds can sign
it. Machines hold duties and never authority. Each machine keeps one link to
every other listed key, and the links keep the list current. Web certificates
and appliances hang off the list.

### 1. Authority is what the operator holds

| Key | Where it lives | What it can sign |
| --- | --- | --- |
| Recovery key | On no machine. It is derived from 24 recovery words shown once at founding. | Anything, including who may approve and its own replacement |
| Operator key | On the operator's computer, held by the Koi service and wrapped by the operating system's key store | Day-to-day changes: admit, remove, name, assign duties, add a guest, renew |
| Machine key | On each machine. It is generated there and never moves. | That machine's handshakes and requests, and stamps if it is a keeper |

- Only the recovery key changes who may approve. Adding, replacing or retiring
  an operator computer needs the words. An operator key cannot alter the
  recovery key, so a stolen operator computer cannot take the mesh from its
  owner.
- No machine key can change the roster. A compromised server admits nothing.
- The recovery key signs the first roster, and any later recovery key signs
  the roster that first names it. A new computer that has only the words can
  therefore find the mesh and check it, whichever sheet the words came from.
- Replacing the recovery key retires the old one, as section 3 defines.

The recovery key can record two optional additions in the roster:

- **Co-signature.** Every operator approval must also carry a signature from a
  hardware security key, which every member verifies. It is classical and only
  ever additive: the post-quantum signature is always required.
- **Standby holder.** A second recovery-level key on a chosen always-on
  machine, encrypted under a passphrase and optionally gated by a code or a
  security key. It is off by default. It saves fetching the words, and it makes
  that machine a second place from which the mesh can be taken. It cannot
  change the recovery-level keys. Only the recovery key adds, replaces or
  retires one. A standby starts an epoch only after one the recovery key
  started, so it cannot use up the epochs the words need, and a standby can
  never lock the words out.

### 2. Membership: five parts

| Part | What it is |
| --- | --- |
| Machine key | One post-quantum signing key per machine. It is the machine's identity in mutual TLS. |
| Operator key | The operator's approval, as in section 1 |
| Roster | The signed list: who may approve, the members, their duties, the guests, the web root and the limits in section 3. Each roster carries the hash of the one before it. |
| Stamp | "This roster was current at time T", signed by a keeper: an always-on member the roster names |
| Request | A new machine's self-signed statement of its keys and the name it asks for, with evidence of which machine it is |

- The pin is the hash of the first roster. Replacing an operator key or the
  recovery key does not change it. A machine belongs to one mesh.
- Every change is a new roster, so the chain of rosters is the audit record of
  who approved what.
- Members pass the newest roster and stamps to each other, as section 14
  defines. A member accepts a roster on its signatures alone, whoever delivered
  it, and shows a roster only to the holder of a key that roster names.
- Changes to trust cross the network only as signed documents. Nothing on the
  network accepts a command.

A machine accepts a peer when three things hold:

1. A mutual TLS 1.3 handshake, with hybrid post-quantum key agreement and an
   ML-DSA-65 signature, proves the peer holds a machine key.
2. That key is in the roster the machine holds, and the machine does not
   remember it as removed.
3. The roster is fresh, as section 3 defines.

Names, addresses and discovery records are hints. Machine trust has no
certificate authority, no member certificate and no rotation protocol. An
application that uses Koi asks which peers are verified, and the answer comes
from the same roster: the listed keys whose links are Joined, as section 14
defines.

### 3. Order, conflict and removal

- **Two counters.** Every roster advances a number. It is above, and at most
  a named step above, the number of its epoch's first roster, or for a roster
  that starts an epoch, of the epoch before it. So no roster can leave the
  ones after it without a number. Only a recovery-level key
  advances the epoch, and every roster it signs starts a new one.
- **One order.** A member keeps the valid roster with the highest epoch, then
  the highest number, then the lower hash. It never moves to a lower one.
- **Validity.** The first roster matches the pin and is signed by the recovery
  key it names. A roster that starts an epoch is signed by a recovery-level key
  of the epoch before it. A standby signs one only when the recovery key
  started the epoch before it. Only the recovery key itself signs one that changes
  the recovery-level keys, and a new recovery key signs the roster that first
  names it as well. Every other roster is signed by an operator key that its
  epoch's first roster names, with the co-signature when that roster requires
  one.
- **A retired recovery-level key stays retired.** When a roster that starts an
  epoch drops a recovery-level key that the epoch before it named, that roster
  becomes the checkpoint of every member that adopts it or a roster descended
  from it. From then on the member follows only rosters that descend from its
  checkpoint, whatever their epoch and number. The dropped key can still sign a
  rival roster, and no member holding the checkpoint follows it.
- **Removal lasts until a recovery-level key undoes it.** A member remembers
  every key it has seen removed and refuses it, even when a later roster lists
  it. No operator key can change that. A roster that starts an epoch can
  restore keys: it lists them as members and names them as restored, and a
  member that adopts it accepts them again. A machine that is removed and not
  restored returns with a new key and a new approval.
- **What a member remembers is bounded.** A roster that starts an epoch states
  afresh who is removed. A member that adopts it keeps its memory of a removed
  key only when that roster lists the key or carries its removal, and forgets
  the rest. A member remembers at most a named number of removals. It refuses
  a roster that would take it past that number, and reports it. A roster that
  starts an epoch always fits.
- **Freshness.** A roster is fresh for the stamp window, 24 hours by default,
  after it was signed or after a keeper's latest stamp for it. A roster that
  names no keeper is not held to a window, and status says so.

The epoch lets the owner win a race: a roster signed with the words outranks
anything a stolen operator key signs, however fast the thief signs. Restoring
undoes what the thief did: the machines a stolen key removed come back with the
keys they have and no step on them. A recovery restores only the keys it names.
A fresh computer that is shown an old roster therefore brings no removed
machine back, at any member that saw the removal, merely by listing it. Two
operator computers approving at the same moment resolve to one winner, and the
other is told to propose its change again.

The checkpoint is what gives replacing the recovery key its effect. The order
alone could not: the old words could start the same epoch again with a higher
number, and members would follow. The checkpoint protects only a machine that
has it. A machine that has not yet received the change can still be led by the
old words. The delivery report therefore names every member that lacks the
checkpoint, and a join string made afterwards carries it.

The bound keeps recovery possible. A member can save only so much, and without
the bound a stolen operator key could sign removals of keys that never existed
until no member could save a roster, the recovery roster included. The bound
has a price: a member forgets the removal of a key that a recovery roster
neither lists nor carries. Recovery therefore carries forward every removal it
knows.

### 4. Introducing a machine

- Whatever installs Koi gives the machine one string, as a local administrator:
  the pin, alone or with an invite. Once the mesh has a checkpoint, the string
  carries it as well.
- The installer also opens Koi's peer port in the operating system's firewall,
  for private networks only, and closes it at uninstall. An installer option
  leaves the firewall alone, for networks that are managed by hand. Either
  way, a machine that others cannot call learns it from its links and says so,
  with the step that fixes it.
- The machine generates its keys and calls a keeper on Koi's peer port. The
  conversation is a knock, as section 14 defines. Nothing accepts an
  instruction to join.
- Its request is public and self-signed, and the answer is a roster it checks
  against the pin, and against the checkpoint when its string carries one.
  Neither needs a trusted channel. An invite keys a message authentication code
  over the request, so the invite itself never crosses the network.
- Keepers take requests only while a join window the operator opened is
  running. Requests arrive at the door of section 14, which keeps room for
  members.
- Only an operator's signature admits. One approval admits the whole waiting
  list, and the preview flags duplicate and unexpected names.

A batch costs two approvals whatever its size: one opens the window and one
admits. Four kinds of evidence say which machine is asking. The operator types
or pastes evidence and is never asked to compare two values by eye. The roster
records which kind admitted each member.

| Evidence | Extra effort per machine | What stays exposed |
| --- | --- | --- |
| A per-machine invite inside the join string | None | Anyone who reads the delivery channel while the invite is live |
| Request fingerprints returned by the tool that ran the installer | None; the list is pasted once | That tool's integrity |
| A short phrase shown on the machine | Typing the phrase | Someone who can see that screen |
| The expected name and address inside the join window | None | An active attacker on that LAN during the window |

The last kind is opt-in and is shown as the weakest, and a mesh in manual mode
(section 7) does not offer it. The phrase is four words derived from the
request by a deliberately slow function. Six digits would not be enough: the
request is public, so an attacker could search for a second request that
yields the same digits.

### 5. Web: five parts

This branch is classical because browsers and ordinary runtimes require it. It
depends on the roster and never the reverse: breaking every classical key
admits no machine.

| Part | What it is |
| --- | --- |
| Mesh name | Each member's roster name under a suffix the mesh owns, such as `b.home.internal`. A machine may also name services beneath its own name. Every member's Koi answers these names locally, and only for members it has verified. |
| Web root | What machines install in their trust store. It can vouch only for names under the mesh suffix. The roster carries it, and each machine installs it once, at join. |
| Machine web authority | A sub-authority limited to that machine's names, signed by the web root at approval. The machine issues its own short-lived certificates from it: for Koi's listener, as files with a reload hook, or through a local ACME endpoint. |
| Revocation list | The removed web authorities, signed at each approval and served by any member, for devices that do not run Koi |
| Guest | A roster entry with a name and an address and no machine key, for an appliance. Koi cannot verify a guest by key, and a guest can hold no grant. |

For the example in the context, the person opens `https://b.home.internal/app`,
A's Koi answers with B's verified address, and B presents a certificate whose
chain ends at the root A installed when it joined. The only step is registering
the application on B.

- **The installed root has no usable key.** Name limits are enforced reliably
  on an intermediate authority and unevenly on a root. The installed root
  therefore signs exactly one certificate, the suffix-limited authority, and
  its key is destroyed at founding.
- **The limited authority's key follows the operator.** It is derived from the
  recovery words, so losing the operator's computer does not force every device
  to install a new root. A working copy stays with the operator key, or on a
  security key that can hold a signing key.
- **Renewal needs no person.** Each keeper holds a renewal authority of its
  own, limited to the mesh suffix and signed at the approval that gives it the
  duty. Koi on a keeper signs a machine web authority only for a member the
  current roster lists, only for that member's names, and only over the key
  the roster lists for it.
- **Lifetimes.** A machine's certificates last days and the machine renews them
  itself. A machine web authority lasts 90 days, and a keeper signs it again
  after 45. A renewal authority lasts two years, and any approval made after
  one year signs it again. The earliest expiry is the mesh's web deadline, and
  every member reports it.
- **Without a keeper.** A mesh in manual mode, and a mesh with no keeper, has
  no renewal authority. A machine web authority then lasts one year, and any
  approval made after six months signs it again for every member.
- **Removal.** On a member, the removed machine's name stops resolving at once,
  and where the operating system allows it the removed authority is marked as
  distrusted. A member's distrust only grows under one web root: an
  authority leaves it by expiring, never because the member forgot it. A
  device without Koi learns from the revocation list if it
  fetches one, and otherwise at expiry. A restored machine is issued a new
  authority, and the revoked one stays revoked. A keeper signs authorities
  the roster never carries, so a removal revokes their issuer. The roster
  that removes a member or a guest revokes every keeper's renewal authority
  and signs a new one only over the keeper's new renewal key, which the
  keeper gives when the removal is prepared. It also signs every listed
  member's machine authority again. Whatever a keeper signed before the
  removal chains only to a revoked authority, and no current certificate
  carries its key. A keeper that gave no new key renews nothing until an
  approval signs one, and status and the preview name it. A replaced web
  root carries no renewal key over either. In general, no authority of any
  kind is signed over a key that a revoked authority named, whoever signs:
  the approval, a keeper or a recovery. A narrowed guest authority is
  revoked, so the guest issuer moves to a new guest key the same way.
- **Guests.** A guest's certificate arrives by one of three routes, best first.
  ACME with an external account binding, using a challenge the appliance
  answers by itself. A signing request that the operator's computer signs. A
  bundle that Koi generates, in which the key crosses once and which is
  labelled as the weakest route.
- **The binding is the one secret that moves.** The member that issues for
  guests creates it and releases it once, to a request signed by an operator
  key, over the mesh's own connection. It can obtain certificates for that
  guest's names and nothing else.

### 6. Duties are replaceable

| Duty | What its holder does | Holders |
| --- | --- | --- |
| Keeper | Stamps the current roster, holds the waiting list during a join window, serves the revocation list and renews members' web authorities | At least two where the mesh has them |
| Guest issuer | Serves ACME on the LAN for the guests assigned to it, from an authority limited to their names | One |
| LAN names | Answers mesh names for devices that do not run Koi | One or more |

Koi proposes always-on machines for these duties from observed uptime, and the
operator confirms. Guests reach duties through role names under the mesh
suffix, and the roster records each guest's ACME account, so moving a duty
needs no visit to the appliance. A duty conveys no authority: its holder cannot
admit a machine, name another member, or name anything the roster has not
assigned to it. A keeper's renewal authority is the one place where only Koi
enforces that. The certificate allows any name under the suffix, so a stolen
keeper is removed as promptly as a stolen operator's computer.

### 7. What the operator does

A person is needed for four things: founding the mesh, introducing machines,
confirming a risky change and rescuing the mesh after a loss. Everything else
is silent. Effort grows with the number of decisions, not the number of
machines.

| Task | The operator | Koi |
| --- | --- | --- |
| Found | Runs one command and writes down the sheet | Creates the keys and the first roster. The sheet holds the mesh name, the pin and the recovery words. Founding completes when the operator types back a sample of the words. |
| Add | Delivers one string per machine with the installer, then approves the waiting list | Opens the join window, collects requests, checks evidence and signs one roster |
| Assign duties | Confirms a suggestion | Proposes always-on machines |
| Serve | Registers an application on its own machine | Issues the certificate and answers the name on every member |
| Add an appliance | Approves the guest, imports the web root on it and pastes an ACME address and binding | Records the guest and issues to it |
| Remove | Reads a preview and approves | Signs, delivers and reports which members have the new roster and when the rest lapse |
| Replace a duty holder | Picks another machine when told | Moves the duty in one approval |
| Recover | Installs Koi on a new computer and types the words | Section 8 |
| Replace the words | Runs one command on the operator's computer, types the old words and writes down the new sheet | Signs the change with both keys, delivers it and reports which members have it |

One attention list holds everything that wants a decision: waiting requests, a
duty holder that has gone quiet, a mesh with one keeper or none, the web
deadline, clocks that disagree, a recovery sheet that was never checked, a
member admitted on the weakest evidence, a listed machine that some member
still refuses, a member that no other machine can call, a member whose links
do not hold, a member on a protocol version the others do not speak, a member
that lacks the checkpoint, a member that has reached its limit of remembered
removals, and a roster offered under a retired recovery-level key. An empty
list means healthy.

**Manual mode.** A mesh is automatic unless the operator sets manual mode, at
founding or with any later approval, and the roster carries the setting. In
manual mode no keeper renews web authorities (section 5), and neither admission
on name and address (section 4) nor the standby holder is offered. It is for
networks where every change should have a person behind it.

### 8. Loss and recovery

Losing the operator's computer breaks nothing at once, because that computer
only signs changes.

| Without the operator's computer | What happens |
| --- | --- |
| Machines trusting each other | Continues indefinitely while a keeper stamps |
| HTTPS between members, and certificates for guests | Continue, and keep renewing, until the web deadline |
| Admitting, removing, naming, moving duties, renewing the keepers' renewal authorities, and in manual mode renewing web authorities | Stop until an operator key signs again |

| Loss | The operator | Result |
| --- | --- | --- |
| Operator's computer destroyed | Installs Koi on a new computer and types the words | Koi finds the mesh, checks it against the words and signs one roster. The new computer becomes a member with an operator key, the old computer's keys are retired and the web authorities are renewed. No machine joins again and the pin does not change. |
| Operator's computer stolen | The same, promptly, giving the date of the theft, then reviews what changed since | The new roster starts an epoch and outranks anything the thief signed. It lists again the machines removed since that date that the operator confirms, and restores their keys, so none of them joins again. If the web authority's key was on the stolen disk, the web root is replaced: members install the new one by themselves, and appliances need it by hand. |
| A duty holder lost | Picks a replacement | Section 6. If it was the only keeper, peers stop accepting each other when the stamp window ends, until a replacement is approved. |
| A duty holder stolen | Removes it and picks a replacement | Members refuse its key at once. Its web authority, and a keeper's renewal authority, join the revocation list. |
| Operator's computer and a duty holder both lost | As for the operator's computer alone | The same procedure, from a new machine or from an existing member. On a server it is a stopgap: move the operator key to a desktop afterwards, again with the words. |
| The words may have been seen | Replaces them from the operator's computer and writes down the new sheet | The old words are retired at every member that receives the change, and the report names any that has not. The pin does not change. A machine the old words reach first must leave and join again. |
| The words are lost as well | Founds a new mesh, then runs one local command on each machine | Each machine leaves the old mesh and asks the new one. It costs what the first rollout cost. The pin is new, and appliances import the new root and bind again. The old mesh keeps running until its web deadline, which sets the time available. |

- A fresh computer trusts only a chain of rosters that contains one its own
  words signed. A mesh that merely names their key is not enough.
- Before a fresh computer signs a recovery, it collects the newest roster from
  every member it can reach, and it warns when fewer than half of the listed
  members answered.
- Members keep rosters they adopted, with the time they adopted each. Recovery
  reads them to show what changed since a date the operator gives, and to list
  a restored machine as it was.
- Recovery restores only a key it was shown removed, and only when the operator
  confirms the machine by name.
- A recovery roster carries every removal recovery knows: those of every
  roster it was shown, kept or newest, that no later epoch start restored,
  and each machine it drops, less the keys it restores. A newer roster that
  forgets a removal, or lists the key again, does not undo it. Within the
  bound, the drops and keys still listed come first, then the latest
  removed.
- Leaving a mesh needs local administration and nothing else. A lost secret can
  never strand a machine.
- A step that undoes the old mesh on every machine with the old secret is not
  built. If the secret is still the operator's, recovery is strictly better. If
  it is not, someone else could run the same step.

### 9. What each resource buys

| The operator has | An approval is confirmed by | It stops | It does not stop |
| --- | --- | --- | --- |
| Nothing | An interactive prompt, for a local administrator | Other machines and the network | Any person or program acting as that administrator on the operator's computer |
| Authenticator app | A code that opens a bounded session, such as one batch within ten minutes | Scripts and agents running as the operator | Someone who controls the computer, because the computer performs the check |
| Security key | A touch that co-signs the exact roster | A stolen or remotely controlled operator computer | Malware that changes what the touch signs |

With both, the checks combine. A lost security key or authenticator is replaced
with the recovery words. Status states in plain words which of these protects
the mesh and which things can take it over.

A code cannot be the recovery credential. It is checked against a secret the
checker also holds, so the machine doing the check would be the real
credential. The recovery words are the key itself, and every member can verify
what they sign. Keeping the words in a password manager is the operator's
choice, and is as safe as that container.

### 10. What stays true

1. Private keys are generated where they are used and never leave. The guest
   bundle is the one labelled exception.
2. Only a signature from a key the operator holds changes membership.
3. The pin is sticky, and so is the retirement of a recovery-level key. Nothing
   falls back to an open mesh, a classical signature, an older roster or a
   retired key.
4. Discovery, names and addresses are hints. A live handshake with a listed key
   is proof.
5. Membership grants nothing. Each destination decides what a member may do, in
   a local record that names the member's key, so no bearer ticket travels.
6. Joining, approving and recovering use separate credentials: an invite, the
   operator key and the recovery words. No local credential is sent to another
   machine.
7. MCP and other agent-facing interfaces can read and prepare a change, and
   offer no way to approve one. No model input chooses a destination, a command
   or a port.
8. A failed trust check never downgrades to plain HTTP or to skipped
   validation.
9. An outage pauses trust and deletes nothing. Only a signed removal or an
   explicit local act ends a membership.
10. Every claim states what it rests on. "Not enforced" and "healthy" are
    different answers.

### 11. What this removes

- **From the rebuild:** the CA and certificates for peer trust, the issuer and
  its fixed address, the sealed backup and the restore ceremony, lock and
  unlock, request and admission files, signed addresses, the admin bearer token
  for mesh changes, and grant tickets.
- **From mainline:** the online CA and its online key, renewal traffic to it,
  services expiring when it is down, standby promotion, backup and restore of
  CA state, the network ACME server for members, and the manual root and DNS
  steps for HTTPS.
- **From the trial build of this design:** address hints as a protocol of
  their own, separate budgets for members, strangers and joiners, the tables
  of slots and sessions, the records of what was delivered to whom, and three
  separate ways for a stranger to speak.
- **From all three:** anything kept for compatibility. No mesh exists to carry
  over, so nothing reads, converts or detects their state.

### 12. Deferred

- **A tunnel for member-only services.** Each machine would terminate the
  browser locally and carry the bytes over the mesh's own TLS. Removal becomes
  immediate and cryptographic and the wire is post-quantum, but Koi sits in the
  data path at both ends and devices without Koi cannot connect.
- **Authority derived from a security key**, so that a new computer needs only
  the key and a touch. It depends on a security-key feature not yet checked
  across platforms.
- **Stamps that need several keepers to agree**, which would stop a removed
  keeper from vouching for an old roster.
- **Post-quantum web certificates**, until browsers validate them.

### 13. Choices confirmed at acceptance

The owner confirmed these on 2026-12-17. Choice 5 changed, choices 6 and 10
gained manual mode, and choice 13 gained addresses found through mDNS.

1. Only an operator's signature admits. An invite proves which machine is
   asking and does not admit it.
2. A group that cannot reach the rest keeps running on its roster while it has
   a keeper. A removal reaches it on reconnection.
3. The recovery words are full authority, on paper by default.
4. Two approvals at the same moment resolve to one winner, and the loser
   proposes again. The alternative is to honor only what both rosters agree on
   until a merge is signed, which needs rosters with two predecessors.
5. Keepers renew web authorities with no person present, so HTTPS needs no
   approval while any approval reaches the mesh within two years. A stolen
   keeper can then sign for any name under the suffix until it is removed.
   Manual mode keeps renewal with the operator: one-year authorities, renewed
   by any approval after six months.
6. Admission on the expected name and address is offered, off by default, and
   not in manual mode.
7. The tunnel is deferred.
8. Only the recovery key changes who may approve.
9. Only a recovery-level key brings a removed key back, and an operator key
   never can. The alternative is removal that nothing undoes. Every machine a
   stolen operator key removed would then need a new key and a new approval.
10. The standby holder is offered, off by default and not in manual mode, with
    a passphrase as its minimum gate. It cannot change the recovery-level keys,
    and it cannot start two epochs in a row, so the words can always retire it
    and it can never retire the words or use up their room. The
    alternative is a
    standby that can replace lost words. A stolen one could then retire the
    owner's words for good at every member it reached first.
11. A mesh with no keeper runs without a freshness window and says so.
12. Replacing the recovery key retires the old one at each member that receives
    the change. A machine that has not received it can still be led by the old
    words. The alternative is words that are never retired, where words that
    may have been seen mean founding the mesh again.
13. Every member keeps a link to every other member, and members also find
    each other's addresses through mDNS. A roster change reaches every
    connected member directly, and the cost is one idle connection for each
    other member. A mesh whose machines all change address at once finds
    itself again with no step by anyone. The alternative, links made only when
    an application asks for a peer, would delay a removal until a member's
    next conversation.
14. A machine that members refuse is not told why, and no signed notice of
    removal exists. The alternative is a notice that a removed machine can
    verify. It would tell that machine at once, and it is one more document,
    shown to a key the roster no longer names.

### 14. Machines, links and the door

Sections 2 to 4 say what members exchange. This section says how. It has three
parts and no others: what a machine holds, a link to each listed key, and a
door for everything else. Approving, in section 7, changes what the operator's
computer holds, and the conversations below carry the result.

**What a machine holds.** The pin, its checkpoint, its roster with the rosters
that prove it, the stamps, the removals it remembers and the rosters it keeps
for recovery. One function judges all of it, by the rules of section 3. All of
it is saved in one journal, and a change is saved before anything acts on it.

**A machine's state is computed.** It follows from what the machine holds, its
clock and its links, each time something asks. Nothing stores it, so no
transition can be missed and a restart has nothing to repair.

| State | True when | What the machine does |
| --- | --- | --- |
| Outside | It holds no pin | Nothing on the peer port |
| Asking | It holds a pin and no roster | Calls the addresses it was given, with its request, until it is shown a roster that lists it |
| Cut off | Its roster is not fresh, or does not list it. Or none of its links is Joined and at least one listed machine refuses it. | Keeps calling, and tells its user what it saw, such as "reached 3 members, and all 3 refuse this machine" |
| Member | Otherwise | Keeps a link to every other listed key, and answers which peers are verified |

Cut off is one state, whatever the cause. A removed machine is not told that it
was removed, and no signed notice of removal exists. The state ends when its
cause does: a fresh stamp, a roster that lists the machine, or one link that
joins. No step on the machine is needed. A machine that was removed stays Cut
off until it leaves, as section 8 allows, and asks again. A machine that can
reach no other member is still a Member until its window ends, and says that it
is alone. A machine that is asking has no links. It calls the addresses its
join string and discovery give it, on a wait of the kind a link has. Operator,
keeper and the other duties are not states. A duty is a line in the roster and
the key that matches it.

**Every conversation opens the same way.** Each side proves its machine key in
the handshake of section 2. Each then states the protocol versions it speaks
and whether it accepts the other, by the three checks of section 2.

- If both accept, the conversation is a **link**.
- If either does not, it is a **knock**: one bounded exchange in which each
  side shows the evidence it holds, as far as the other may see it, and then
  decides again. If both now accept, the knock becomes a link. Otherwise it
  ends.

A knock is how a new machine's request arrives, how a machine with a stale
roster comes up to date, and how a roster reaches a machine that does not yet
accept its sender, a recovery roster included. Evidence proves itself, so it
does not matter who calls or who answers. A machine still shows its roster, and
says anything about it, only to a machine that roster lists or to the holder of
a recovery-level key it names. A machine that is asking repeats its request
with every call, so a keeper that restarts loses nothing. Two machines with no
protocol version in common refuse each other and say why.

**A link.** A machine keeps one link for each other key its roster lists, and
for no other key. Adopting a roster creates and deletes links in the same step.
A link has a state, one address, one wait and at most one connection.

| Event | No address | Calling | Joined | Refused |
| --- | --- | --- | --- | --- |
| Told an address | Take it; Calling | Take it if the last call got no answer | Ignore | Take it if the last call got no answer |
| Time to call | Nothing | Call | Nothing | Call |
| A conversation, in either direction, becomes a link | Joined | Joined | Joined on the new connection; close the old at once | Joined |
| A call gets no answer | Nothing | Wait longer | Nothing | Wait longer |
| A knock, in either direction, ends with one side refusing | Refused | Refused | Close the connection; Refused | Wait longer, if this machine called |
| This machine stops accepting the key | Nothing | Nothing | Close the connection; Refused | Nothing |
| The connection ends | Nothing | Nothing | Calling | Nothing |
| The peer breaks a rule or does not answer in time | Nothing | Nothing | Close the connection; Refused; wait longer | Nothing |
| The roster stops listing the key | Deleted | Deleted | Deleted | Deleted |

The wait is the time before a machine's next call on a link. It is the only
timer a link has and the only penalty. It grows, up to a named limit, each time
the machine's own call fails or is refused, each time a link ends before it has
stayed Joined for one wait, and each time the machine closes the link for a
broken rule. It returns to the shortest once the link has stayed Joined for as
long as the wait had reached. A machine that closed a link for a broken rule
does not accept that key again until the wait has passed.

When a connection ends, or both ends learn an address at once, both would call
at the same moment. The end with the lower key calls at once and the other
waits the shortest wait first, so two calls seldom cross. If they do, each end
keeps the newer connection. If the two ends chose differently, both connections
end and the next call settles it.

The address at which a link is Joined is that key's proven address. A member
passes on only addresses it has proved, and only when asked. A machine asks its
Joined links, in turn, for the address of a key it has none for or cannot
reach. A told address is a guess, whoever tells it, and so is every saved
address after a restart. A guess comes from a join string, the local network,
the settings or another member, and only a link that joins proves it. A call
that reaches a different key counts as no answer.

On the local network, each member advertises its peer port over mDNS under a
tag that only holders of the pin can match. The tag is derived from the pin,
the machine key and the day, so it names no key and changes daily. A machine
that hears a tag it matches tells that key's link the address. An address
whose key is not known yet, such as one in the settings, is called with the
link rules until it shows a key, and is then told to that key's link.

**What a Joined link carries.** Three things, on its one connection.

- **Presence.** Each side repeats what it holds at a set interval, and whether
  its own last call to the other side got an answer. A link that hears nothing
  for a named time ends. The Joined links are the answer to which peers are
  verified, and a machine whose links say their calls fail knows that it
  cannot be called.
- **Catching up.** What a side holds comes down to a few numbers: its roster's
  epoch, number and hash, and the time of each keeper's newest stamp. Each side
  says them when the link joins and whenever they change. The side that is
  behind asks, and the other answers with what it holds at that moment. A
  machine asks for one roster and one set of stamps at a time, each from the
  link that has been Joined longest among those ahead. It remembers the last
  few rosters that verified and that it would not follow, so it asks for none
  of them twice.
- **Operations.** What a member was granted on another machine travels on the
  same connection. Both ends know how many operations may be in flight, and the
  calling end holds the rest back.

A link reads at a bounded rate, and only what its state expects. An ask that
the two sides' numbers do not justify, an answer nobody asked for, an answer
that is not what was promised, an operation past the bound and a message of any
other kind each break a rule.

**The door.** Every connection arrives at one door and stays there until it
becomes a link. The door has one capacity for everything in it: handshakes,
openings and knocks. Each may last a bounded time and send a bounded amount,
and when the door is full the oldest gives way. A share of the capacity is kept
for addresses the links know, and one address can hold only a few places, so
strangers cannot keep members apart. The door reads a request only on a keeper
while a join window runs. It reads offered rosters one at a time and stops at
the first that does not verify.

**What holds by construction.**

- A link exists exactly for each listed key. The roster bounds the links, and
  adopting a removal deletes the removed key's link and closes its connection
  in one step.
- A link owns its one connection and nothing else refers to it, so nothing is
  left behind when it ends.
- Only the holder of a listed key, or the machine's own judgment, can make a
  link Refused. Anyone else can only make it wait.
- Rosters and stamps prove themselves and the newest wins. Repeating,
  reordering or withholding them changes when a machine learns something and
  never what it concludes.
- Four states and nine events make a table small enough to test in every cell.

**Everything that needs an owner has one.**

| What | Its one owner |
| --- | --- |
| Where a machine is | The link's address, proven or a guess |
| An address whose key is not known yet | A guess, called until it shows a key |
| Whether two machines are connected, and in what condition | The link's state |
| Who is behind whom | What each side of a Joined link says it holds |
| What a stranger may cost | The door's capacity |
| What a member may cost | Its link: one connection, a bounded rate, one ask at a time, and the wait |
| What a removed machine is told | Nothing. It computes Cut off from what it observes. |
| Where state is saved | The one journal |
| Whether a machine can be called from outside | What its Joined links say of their own calls. The machine says so, and the attention list names it. |
| Which account runs Koi | The plan's choice D1: Koi's own account, unless that account cannot keep the web root installed. A Koi that runs as a user runs no Certmesh. |
| Which protocol versions two machines share | The opening of every conversation |

## Consequences

**Gained**

- No key that every machine trusts sits on a server. Losing any machine needs
  no restore, and one procedure covers every loss of the operator's computer.
- Machine trust is post-quantum throughout and has no expiry to maintain.
- The root in the trust store can only ever vouch for names inside the mesh
  suffix.
- HTTPS between members needs no step on the client machine, and with a
  keeper it needs no approval to keep renewing.
- A compromised server is bounded to its own names and duties.
- What connects machines is three parts and one table of rules. A machine's
  state is computed, so a crash or a restart has nothing to repair.
- A machine with a stale roster comes up to date at its own next call. It does
  not wait for a member to reach it.

**Paid**

- The web side has a deadline: two years after the last approval with a
  keeper, and one year in manual mode or with no keeper. When it passes, HTTPS
  between members stops and machine trust does not. The attention list warns
  well ahead of it.
- Keepers hold a signing key that works with no person present. Its
  certificate allows any name under the suffix.
- The recovery words are the whole mesh. Whoever holds them controls it. If
  they are lost, nothing can replace them. A standby holder keeps the mesh
  running and cannot bring in new words.
- Recovery types the words into a computer, which is trusted completely at that
  moment.
- Each use of a recovery-level key adds a roster to the proof a new machine
  reads, so a mesh's life holds a bounded number of them. The limit is named,
  and status shows how many remain.
- Checking a peer's key against the roster inside TLS replaces standard
  certificate validation. That check is security-critical and needs test
  vectors and independent review.
- A device that neither runs Koi nor fetches the revocation list keeps
  accepting a removed machine's web authority until it expires: up to 90 days
  with a keeper, and a year in manual mode. The earlier mainline bound for the
  same case was seven days ([ADR-027](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/027-short-lived-leaves-default.md)).
- An appliance does not follow the roster. If the web root is ever replaced, it
  must be imported there by hand.
- Some browsers and runtimes keep their own trust store and need their own
  step, as they do today.
- Freshness depends on each machine's clock.
- Nothing is migrated, because no existing mesh has to keep working. The
  earlier implementations are deleted, and nothing reads their state.
  [ADR-017](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/017-certmesh-trust-lifecycle.md) took the same position before 1.0.
- Every member holds an idle connection to every other member and repeats a
  short message on each. In a mesh of 250 that is 249 connections on each
  machine.
- Each member tells its local network over mDNS that a Koi member is there.
  Its tag names no key and changes daily, so an observer can follow a laptop
  across networks for one day at most.
- A removed machine learns only that members refuse it.
- While strangers keep a machine's door full, a call from an address no member
  knows may not get in, so joining can stall for as long as the flood lasts.
  Links between members are not affected.

**Residual risks**

- A removed keeper can keep vouching for an old roster to a member that can
  reach no honest member.
- A device without Koi that never fetches the revocation list accepts a
  removed machine's authorities until they expire, those a keeper signed
  included: 90 days at most with a keeper, a year without. So do clients
  whose platform keeps no distrust, such as curl with Linux's system store.
- A removed guest issuer still holds an authority valid for its guests' names
  until expiry. Members stop resolving through it, and an attacker would also
  have to intercept traffic to the guest's address.
- An attacker who isolates a fresh computer during recovery can show it an old
  roster. Members still refuse each machine that roster lists and they saw
  removed, the delivery report names the conflict, and a second approval
  corrects it. An attacker who also holds a stolen operator key can show a
  forged past in which a removed machine was still a member. The operator
  confirms each restored machine by name, and that review is the only check.
- A member forgets the removal of a machine when a recovery roster neither
  lists that machine nor carries its removal. That takes a recovery prepared
  from a roster older than the machine's admission. The machine is accepted
  there again only if a later roster lists the same key, which needs an
  operator's approval or the words.
- A stolen operator key with no co-signature can admit and remove machines
  until the owner recovers with the words. Recovery restores the machines it
  removed. A member that receives the recovery roster late may have been told
  meanwhile to refuse a machine the recovery did not restore. It reports that
  machine, and one more roster signed with the words restores it.
- After the recovery key is replaced, the old words still lead any machine that
  has not received the change, and their holder can make a rival replacement.
  Each member keeps the first replacement it adopts. A machine led away must
  leave and join again.
- A stolen web authority key can name any machine inside the suffix until the
  web root is replaced. The attacker must also intercept traffic to a verified
  address.
- A stolen keeper can sign a web authority for any name under the suffix.
  Members refuse its renewal authority once the operator removes the keeper. A
  device without Koi that does not fetch the revocation list accepts it until
  it expires, up to two years. The attacker must also intercept traffic to a
  verified address.
- A member that misbehaves on its links is slowed by the wait and by nothing
  else until the operator removes it. By claiming news and withholding it, it
  delays a roster or a stamp at another member by one answer deadline each
  time it connects.
- A member can give another member a false address for a third, and anyone on
  the local network can repeat a member's advertisement from another address.
  The cost is one call to an address of their choosing for each listed key,
  no faster than that link's wait. A Joined link is never disturbed.
- Members that flood another machine with connections can fill the share of
  the door kept for members, and delay new links to that machine until the
  operator removes them. Links already Joined are not affected.

## Alternatives considered

- **Harden the online CA.** Encrypting its key and keeping a standby copy
  leaves availability tied to one host and adds a copy that cannot be recalled.
- **An always-on post-quantum issuer with a sealed backup.** Recovery then
  rests on duties the software cannot check: fencing the old issuer and proving
  which roster is newest.
- **An offline root that certifies an online issuer.** Custody improves, but
  an issuer key, an issuer address and a promotion step remain, and the roster
  makes all three unnecessary.
- **A standby that holds a copy of the authority's key.** Rejected in favor of
  a separate key that the roster can retire.
- **A code as the recovery credential.** Section 9 gives the reason.
- **The authenticator's secret as the recovery key.** It works only with apps
  that export it, and it would put the mesh's master key into authenticator
  backups and cloud sync.
- **Admission by invite alone.** Anyone holding an issued string could then
  admit a machine with no person looking.
- **A separate HTTP or UDP channel for joining.** HTTP puts a parser in front
  of authentication, and datagrams carry the large post-quantum handshake
  badly. The peer port already exists.
- **Election or consensus among servers.** It puts authority on servers and
  adds more machinery than a home lab can supervise.
- **A tunnel instead of certificates.** It cannot serve devices without Koi.

## Precedents

- [The Update Framework](https://theupdateframework.github.io/specification/latest/)
  keeps root keys offline, lets an online key sign a frequent timestamp, and
  forbids replacing metadata with a lower version. The recovery key, the stamp
  and the roster order follow that shape. A new root there is signed by the old
  root keys and by the new ones, and a client keeps the newest root it has
  verified. The second signature on a new recovery key and the checkpoint
  follow that as well.
- [Tailscale's Tailnet Lock](https://tailscale.com/kb/1226/tailnet-lock) admits
  a node only when a key stored on a trusted node signs it. The operator key
  plays that part here.

## Relationship to existing records

- [ADR-046](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/046-container-lan-adoption.md) is unchanged. Its rule that every
  trust claim identifies the client tested, and its refusal of evidence from
  disabled validation or Koi-only DNS queries, govern the plan's gates.
- Epic 004's tasks that build on the earlier Certmesh follow this record's plan
  instead: exact-name HTTPS and its integration (L07 to L09) and the Certmesh
  operations of U05.
- [ADR-015](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/015-certmesh-enrollment-hardening.md) and
  [ADR-017](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/017-certmesh-trust-lifecycle.md): this record replaces their
  mechanisms, and their code is deleted. It keeps their rules that the joiner
  generates its own key, that an invite is single-use and bound to a name, that
  the authority is pinned before anything is sent, and that mesh state is
  signed and never rolls back.
- [ADR-027](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/027-short-lived-leaves-default.md): certificates stay short-lived.
  The bound for generic verifiers moves to the web authority's lifetime, as the
  consequences state.
- [ADR-023](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/023-membership-intrinsic-trust.md): removal that is real everywhere
  becomes one signed roster.
- [ADR-026](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/026-principal-identity-client-membership.md): a client-only
  identity becomes a roster role whose web authority issues client certificates
  only.
- [ADR-003](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/003-envelope-encryption.md): the CA key envelope has nothing left
  to protect. Its passphrase slot is the natural gate for a standby holder.
- [ADR-019](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/019-truststore-spinout.md) and
  [ADR-041](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/041-cooperative-dns-listener.md): installing the root and answering
  names locally build on them.
- [STACK-0001](STACK-0001-sylin-stack-canon.md) is revised the same day to
  match this record, with no compatibility owed to any consumer. No consumer is
  named. Its frozen labels are retired and never reused, and new signatures and
  derivations take new labels.
- [ADR-049](049-koi-runs-only-as-a-service.md): Koi runs only as its own
  program. Only Koi installed for the whole machine runs Certmesh; a Koi that
  runs as a user does not, since any program the user runs could read its keys.
  Certmesh has no embedded API. With ADR-049, this record supersedes
  [ADR-020](https://github.com/sylin-org/koi/blob/e4f4aa728f7f567dc42b1f1c860f1145dd673943/docs/adr/020-mode-transparent-trust-primitives.md), whose `Envelope`,
  `Posture` and same-port dual-mode handshake are deleted.

## To verify before building

The plan's first gate settles each of these with a test and names a fallback.

- How each client on the support matrix enforces name limits on an intermediate
  authority.
- Whether each operating system lets Koi mark one authority as distrusted.
- That browsers still reject post-quantum certificates, so the web branch must
  be classical.
- The key check inside TLS, with test vectors and a second implementation.
- A security key signing through the SSH agent on each platform, with proof of
  touch.
- Key derivation from the recovery words in the chosen cryptographic library.
- What each operating system offers to protect the operator key at rest.
- Whether a service account of Koi's own can install and replace the web root
  with no person present, on each operating system.
- Resolving one suffix through Koi without replacing the system resolver.
- On a real gateway appliance: importing the root, whether it applies to the
  appliance's own outbound connections, which services honor a fetched
  revocation list, and what its ACME client assumes about lifetimes.

## Revisions

**2026-12-17.** A review of the trial build of Phases 0 to 5 found two flaws in
section 3 as first proposed. Both were in the rules and not in the build.

- Removal was permanent for a key. A stolen operator key could remove every
  machine, and members that adopted its roster went on refusing those machines
  after a recovery roster listed them again. A roster that starts an epoch can
  now restore the keys it names.
- A replaced recovery key was never retired. Its holder could start the same
  epoch again with a higher number, and members followed. Each member now keeps
  a checkpoint, and a new recovery key signs the roster that first names it.

The checkpoint makes a retirement final, so the same revision settles who may
make one: the recovery key alone. A standby holder could replace lost words
before, and now cannot. Choice 10 states the alternative.

Reworking the trial build showed a third gap the same day. Nothing bounded the
removals a member remembers, while the state it can save is bounded. A stolen
operator key could sign removals of unknown keys until no member could save a
roster, and a recovery roster would then be lost at the next restart. Section 3
now bounds that memory, and a roster that starts an epoch states afresh who is
removed. The proof a new machine reads was bounded already, so a mesh's life
holds a bounded number of uses of a recovery-level key. The costs now say so.

Sections 1, 2, 3, 4, 5, 7, 8, 10 and 13, two costs, the residual risks and the
first precedent changed. Choices 9 and 10 are reworded and choice 12 is new.
The plan's Phases 1, 2, 4, 5, 6 and 7, its hostile cases, effort budgets and
named limits changed to match.

**2026-12-17, the peer side.** The same review found most of its remaining
defects in one place: the part of the trial build that connects machines. This
record said what members exchange and did not say how. The build filled that
gap with thirteen shared tables and more than twenty limits, and each defect
was fixed with one more rule. The owner's direction was to stop, and to find a
design whose guarantees come from its structure, with fewer parts that each
mean more.

Section 14 is new and is the result. A machine's state is computed and stored
nowhere. A machine keeps one link for each listed key, with four states and one
table of rules. Everything else arrives at one door, and a knock replaces the
three ways a stranger could speak. Ten things that nothing owned each have one
owner.

The opening of the decision and sections 2, 4, 6, 7 and 11 changed to match.
Choices 13 and 14 are new and choice 2 is reworded. Two gains, three costs and
three residual risks are new. Sections 1, 3, 5, 8 and 9 did not change: what a
roster means, how rosters are ordered and how a mesh is recovered are as they
were.

The plan's Phase 2 and Gate 2 are rebuilt around section 14. Its Phases 4, 5
and 6, Gates 4 and 5, cases R3, R12, J3 and J4, named limits, stop conditions,
traceability table and blocking choices changed to match. Cases P1 to P9 and
choice D1 are new. Under the plan's rules of evidence, a result gathered on the
trial build's earlier peer side does not count for a line that changed.

**2026-12-17, acceptance.** The owner accepted this record the same day and
ruled as follows.

- Work starts now, and only on mainline, which settles the plan's choice D0.
  No mesh exists that has to keep working, so the earlier implementations are
  deleted and nothing is kept for compatibility (section 11).
- Keepers renew web authorities with no person present, which this record had
  deferred (choice 5, sections 5 and 6).
- A mesh can be set to manual mode, for networks that want a person behind
  every change. It keeps renewal with the operator and offers neither
  admission on name and address nor the standby holder (section 7, choices 6
  and 10).
- The installer opens Koi's peer port, and an option leaves the firewall
  alone. Each link says whether its own calls get through, so a machine that
  cannot be called says so itself (sections 4 and 14).
- Koi runs under an account of its own, and under the system account if its
  own account cannot keep the web root installed (the plan's choice D1).
  Certmesh starts only under that account, never in a Koi that runs as a
  user.
- Until the owner has a security key to test, the co-signature is offered as
  untested on hardware, and an authenticator app is the second confirmation
  offered (section 9 and the plan's row 0.4).

The owner changed none of the other choices of section 13. Choice 13 is still
open. The status, sections 4, 5, 6, 7, 8, 11, 12, 13 and 14, one gain, four
costs, one residual risk, the relationship to existing records and the list to
verify changed. The plan changed to match.

**2026-12-17, addresses on the local network.** Asked about choice 13, the
owner took links to every member together with mDNS. A machine that comes up
already calls every listed key, and that call proves its key, so a broadcast
announcement would add nothing. mDNS fills one gap: a mesh whose machines all
changed address at once could not find itself again. Members now advertise
their peer port under a daily tag, and what a machine hears is a guess like
any other. The trial build's addresses with no key yet are named as well.
Choice 13, section 14's addresses and its table of owners, one cost and one
residual risk changed. The plan's Phase 2, Gate 2, case P10 and its named
limits changed to match, and its fuzzing bar changed at the owner's request.

**2026-12-17, the stack canon.** The owner ruled that no compatibility is owed
to any consumer, that STACK-0001 follows this record, and that Koi has no
embedded mode ([ADR-049](049-koi-runs-only-as-a-service.md)). The relationship
to STACK-0001 changed, and ADR-020 is superseded.

**2026-12-17, only for the whole machine.** The owner ruled that a Koi that
runs as a user, started by hand or installed for the user, runs no Certmesh:
any program the user runs could read its keys and its authenticator secret.
Certmesh starts only in Koi installed for the whole machine, decided by the
account the process runs as. The owner table, the relationship to ADR-049 and
the account item to verify changed.

**2026-12-18, guests (built in Phase 8, for the owner to confirm).** Building
guests settled four things this record left open. None changes what a roster
means.

- **Where a guest fetches the revocation list.** The certificates carry no
  distribution point, and a member's HTTP API needs the daemon token, so a
  device without Koi had nowhere to fetch the list from. The guest issuer
  serves it with no token at its role name, next to ACME:
  `https://acme.<suffix>:<guest port>/revocations.crl`. It is the list the
  roster carries, signed by the suffix authority, and a guest already trusts
  and resolves that address. Nothing fetches it by itself. A guest that does
  not fetch it accepts a removed authority until that authority expires, as
  section 5 says. Section 5's "served by any member" holds for members,
  over their API. For guests the list is served at the role address.
- **The guest issuer's authority has a key of its own.** It is not the
  member's machine web authority. It is signed at approval, renewed by
  keepers like a machine authority, and limited to the role name and the
  ACME guests' names. Removing a guest narrows it and revokes the old one.
  So does moving the duty or removing its holder.
- **The roster records the guest's ACME account key, not a fingerprint.**
  The next holder must check the guest's signed requests, and a fingerprint
  cannot do that. An account a binding admitted is held by the issuer until
  the next approval records it. If the issuer is lost before that, the
  account is lost too, and the guest needs a new binding.
- **One account per guest.** A new binding replaces the guest's account at
  the next approval.

The plan's Phase 8 records the evidence. The challenge (row 0.9) is in one
place in the code, and both http-01 and dns-01 are offered until the gateway
answers. Each is checked at the guest's roster address.

**2026-12-18, the owner's rulings on three effort budgets.** Phase 10 found
three steps over their budgets. The owner ruled on each, and the build
follows.

- **`invite all`, on a small network.** Section 4's weakest evidence, the
  expected name and address, asked the operator to type each name. `invite
  all` opens a name-and-address window and gives every machine one join
  string with no invite. `admit` with no evidence given takes every request
  the preview shows as expected where it came from, so the operator's look
  at that list of names and addresses is the evidence. One yes admits them.
  The exposure is the one the table already names, an active attacker on
  that LAN during the window. Duplicate names are still held back, the
  roster records the weakest kind, and a mesh in manual mode refuses it.
  "Admission by invite alone" stays rejected: nothing is admitted without
  the operator's approval of the list.
- **Recovery after a theft picks a change, not a date.** Recovery shows
  every roster the members kept, newest first, with when it was signed, by
  which computer, and what changed. The operator picks the last change
  they made. Everything after it is undone: machines removed since come
  back, and members added since are dropped, a thief's included. Each is
  listed by name before the one yes, which keeps the plan's rule that the
  operator confirms restored machines by name. Enter picks the newest and
  undoes nothing, as after a loss. The words are typed once.
- **The first appliance works on day zero.** When no member holds the
  guest-issuer and LAN-names duties, the approval that adds the first guest
  gives both to a keeper: another always-on machine the operator chose, or
  the operator's computer when it is the only keeper. That approval is the
  operator's confirmation that section 6 asks for. The installer opens the
  guest port and DNS for private networks with the peer port, and `guest
  add` prints everything the appliance needs.

**2026-12-18, a stolen standby and the top of the number.** A review of the
mainline build found that a stolen standby could lock the words out after
all. A proof holds at most 255 frames, and every epoch start adds one. Nothing
stopped a standby from signing 254 epoch starts in a row, each on the last.
A member that adopted the last could then be led by no roster of the words',
because the proof to it would not fit. Section 1's promise did not hold.

The approved fix had two rules. A standby starts an epoch only on one the
recovery key started, or on the first roster. An epoch start's number is its
anchor's number plus one. Building it showed that the second rule broke
recovery's own guarantee that a second attempt always goes higher: a retry
whose gathered view lacks the first attempt's roster would sign the same
number. The owner's orchestrator ruled for a bound instead, and the owner may
overrule it. Every linked roster, an epoch start or one within an epoch, is
numbered above its anchor and at most 2^32 above it. A stolen operator key
could otherwise sign a roster numbered at the top of the counter, and an epoch
start anchored on that roster's epoch could not go higher. With the bound, 255
epochs of at most 2 x 2^32 each stay far below 2^64. Recovery attempts work
as before.

Sections 1 and 3 and choice 10 changed. The format's 3.5 states both rules,
with the faults `standby-anchor` and `number-range`, and section 10 names the
step. The vectors gained seven cases: a standby twice in a row is refused and
the recovery key after a standby is accepted, and at 2^32 past the anchor an
epoch start and a roster within an epoch are accepted while one more is
refused, as is an epoch start numbered at its anchor's number. The plain
model generates both faults.

**2026-12-18, what keepers signed.** The same review found that a keeper's
signatures outlived a removal. A keeper signs a member's machine authority,
and the guest issuer's, under its renewal authority, and the roster never
carries what it signed. The revocation list named only what rosters carried,
so a removed machine kept a keeper-signed authority for up to 90 days wherever
Koi had not happened to see it. Keepers could also sign any key a member
named.

The owner's orchestrator approved revoking the issuer instead of the
authorities one by one, with no new store. A roster that removes a member or
a guest revokes every keeper's renewal authority. The same roster signs every
listed member's machine authority again, so no member waits for a keeper. A
keeper signs only the key the roster lists for a machine, or a restored
machine's new key while its entry waits. Section 5's removal and renewal
rules and one residual risk changed.

The first version signed each keeper's renewal authority again over the same
key under a new name, on the assumption that clients link a certificate to
its issuer by name. The gate run disproved it twice. Schannel and the rest of
Windows' CryptoAPI link by key identifier, so an old child chained to the new
certificate and was accepted. Chromium distrusts by key, so on a member that
distrusted the old renewal authority, everything a keeper signed after the
removal was refused as well. So an authority a roster revokes is now never
signed again over its key. When a removal is prepared, the approval asks
every keeper for its next renewal key, which the keeper makes once, keeps as
privately as the current one and switches to when a roster signs it. A keeper
that does not answer renews nothing until the next approval signs its key.
Status, the attention list and the removal's preview name it and give the
web deadline; the machine authorities the removal signs last 90 days. The
orchestrator rejected a version that dropped every keeper's authority and
waited for the next approval, because a quiet mesh would lose its web after
90 days. Replacing the web root no longer carries keepers' renewal keys
over, for the same reason.

The guest issuer's guest key had the same flaw. A narrowed guest authority
was revoked and its successor signed over the same key, so where Koi
distrusts revoked authorities, Chromium would have refused every remaining
guest. The orchestrator ruled it one rule, checked where authorities are
signed rather than in each block: every function that signs an authority
refuses a key that a revoked authority named, with a plain message. A block
that forgets fails closed at prepare instead of shipping a same-key twin. The
guest key rotates exactly as the renewal key does.

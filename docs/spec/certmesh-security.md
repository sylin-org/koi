# Certmesh security model

What a mesh trusts, what each credential can and cannot do, and the limits
that are named rather than closed. The design is
[ADR-048](../adr/048-certmesh-signed-roster.md), and onboarding workflows are
in [docs/HOMELAB.md](../HOMELAB.md). For Koi's current `0.1.0-dev.0` runtime
security boundaries and implemented controls, see
[SECURITY.md](../../SECURITY.md).

## What is trusted

A machine accepts a peer when three things hold:

1. A mutual TLS 1.3 handshake proves that the peer holds a machine key
   (ML-DSA-65).
2. That key is listed in the roster this machine holds, and this machine
   does not remember it as removed.
3. The roster is fresh: a keeper stamped it within the stamp window (24
   hours by default), give or take the clock tolerance (5 minutes).

A roster is accepted on its signatures alone, from whoever delivers it. Its
chain must lead back to the **pin**, the hash of the mesh's first roster,
which a machine learns once (from the founding, a join string or a
recovery) and never changes. A machine belongs to one mesh.

Nothing else is trusted. Names, addresses and mDNS records are hints: they
tell a machine where to call, and the handshake decides. Nothing on the
network accepts a command; changes cross the network only as signed
rosters. A failed check never falls back to plain HTTP, an older roster, a
classical signature or a retired key.

## Credentials

| Credential | Where it lives | It can | It cannot |
| --- | --- | --- | --- |
| **Recovery words** (the recovery key) | On paper. Derived from 24 words shown once at founding; on no machine | Sign anything: change who may approve, add or retire operator computers, replace the words, restore removed machines, recover the mesh on a fresh computer, replace the web root. The words also derive the key of the web root's suffix-limited authority | Sign a roster a member follows where no roster those words signed is held (L8). After the words are replaced, sign anything a member that holds the change follows |
| **Standby** (optional, off by default) | One always-on member, as a second recovery-level key encrypted with a passphrase (PBKDF2-HMAC-SHA256, 600,000 rounds, AES-256-GCM), kept by the service | Recover the mesh with the passphrase alone | Replace the words or change any recovery-level key. It is refused in manual mode, and a standby recovery derives no web key |
| **Operator key** | The operator computer, held by the Koi service and sealed by the operating system: DPAPI on Windows, `systemd-creds` with the host key on Linux, opened for the service by systemd | Sign day-to-day changes: admit, remove, duties, the join window, the mode, guests. With the web authority's working copy, sign web authorities and guests' certificates | Change who may approve (every member refuses it, R9), bring back a removed key (R8), or alter the words. A stolen operator key is retired by recovering with the words |
| **Co-signature** (optional) | A hardware security key (`sk-ecdsa-sha2-nistp256@openssh.com`) | Make every member refuse a roster the operator key signed alone | Stop malware that changes what the touch signs. Tried only with a software stand-in |
| **Authenticator code** (optional) | An authenticator app; its secret is stored alongside the operator key | Make the service refuse an approval without a fresh code, and a used code | Stop someone who controls the operator computer, which performs the check |
| **Machine key** | Each machine. Made there, never moved | Prove the machine in every handshake, sign its own join request, and, on a keeper, stamp the roster | Change the roster. A compromised member is that member, with its names and the grants others gave it, until it is removed |
| **Keeper duty** | Members the roster names | Stamp the roster, hold the waiting list, renew members' web authorities and the guest authority | Admit, remove or name anything. Its renewal authority is limited to the suffix, not to members' names: only Koi keeps a keeper to listed members' names, so a stolen keeper must be removed promptly |
| **Invite** | Inside one join string, shown once | Let one machine ask to join while the window is open | Admit anything: an approval still decides |
| **Guest binding** | Shown once on the operator computer | Admit one ACME account for one guest's name, once, within an hour | Obtain another name (W6) |
| **Daemon token** (`x-koi-token`) | Koi's private breadcrumb, given to the local operator | Read every `/v1/certmesh` route, prepare a change (signing nothing), and answer local ACME's dns-01 for this machine's own names | Found, approve, join, give a pin, offer a roster, grant, recover or leave. No route a token opens changes a mesh |
| **Local authority socket** | `/run/koi/certmesh.sock` on Linux; a socket in Certmesh's state folder on Windows | For root on Linux (checked by the peer's uid), or Local System, Koi's account and elevated administrators on Windows: every change. For any other account on Linux: reads only | Be reached over the network |

## Operator approval in hardened mode

**Implemented, off by default.** A durable signing node can enroll independently
of the onboarding policy, roster mode and [listener authentication](../../SECURITY.md#listener-and-caller-authentication-matrix).
No accounts or external service are involved. Status, discovery, DNS, ordinary
route and offer registration, member calls and keeper stamps continue unchanged.

A setup request creates a fresh 20-byte secret in memory. Confirmation requires
a code within five minutes on the same roster. A new setup replaces the pending
one. A restart discards it. Confirmation consumes that step. Confirmation,
disable and approved changes use [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)
with SHA-1, six digits, 30 seconds and one step of skew either way. Koi accepts
only steps newer than the journal counter. Five bad guesses block checks for
the rest of the process's current UTC minute. Restart resets that limiter.

The signing node recomputes the proposal under lock. Its SHA-256 digest covers
a domain tag, the current signed roster hash and the typed review including
the exact batch, member identities and names. Clients return both opaque
hashes with the fresh code. Koi rejects a stale proposal without consuming
the code. The hashes detect changes between review and signing. The code
itself is time-based and cannot authenticate the review to a compromised client.

Fleet invitations leave accepted knocks for explicit batch admission. Automatic
hostname changes wait for review. Delegation consumes approval before transfer,
including when the recipient is already a keeper. A failed transfer can still
leave the promotion and spent step committed. Enrollment stays on the source
machine. Enroll separately on the recipient. A hardened holder refuses remote
reclaim. Delegate back explicitly instead. A successful recovery using the
recovery sheet resets local approval and pending setup. Enroll again afterward.

## Where Certmesh runs

Certmesh runs only in Koi installed for the whole machine, under Koi's own
account. Any program a user runs could read the keys of a Koi that runs as
that user, so such a Koi starts no Certmesh (ADR-049). On Linux the account
`koi` cannot open the sealed operator key: only root can, through systemd.
On Windows the service still runs as Local System until the owner's check
of `NT SERVICE\koi` passes, and its status says that a flaw in Koi would
then reach the whole machine.

## Named limits

These are known, measured or chosen, and each is stated where it applies.

- **A removed machine is accepted by a member nobody reaches until that
  member's window ends** (24 hours by default). Every connected member
  refuses it within a second.
- **One more roster restores a machine that a member saw removed** (R15). A
  machine given only the pin follows the old words until it holds the
  checkpoint (R17); a join string made after the words changed closes it.
  Each member keeps the replacement it adopted first (R18).
- **Web certificates outlive a removal on devices without Koi.** A machine
  web authority lasts 90 days (365 in manual mode or with no keeper), and a
  keeper's renewal authority two years. A device that does not fetch the
  revocation list accepts a removed machine's chain until it expires.
  Chromium on a Koi member refuses it at once; Linux's system store, curl
  and Firefox have no distrust. A machine authority a keeper signed for a
  member removed later is not on the revocation list.
- **Distrust on Windows** puts a removed machine's authority in the
  machine's Untrusted Certificates store. Chrome, Edge and Schannel
  refused a removed member's own chain (Gate 7 line 8, installed); in row
  0.2's trial Schannel accepted a hand-made chain through a distrusted
  authority, for a reason not known. The name rule (row 0.7) is one NRPT
  rule for the suffix, which the service sets and removes.
- **Mesh certificates name no revocation source**, so clients that require
  a revocation check refuse them (`curl.exe` on Windows by default).
- **The phrase.** Deriving a 4-word phrase costs 0.0763 s of one CPU core
  per guess, so a look-alike request needs about 42,510 core-years (J2).
  GPU and ASIC attackers were not measured.
- **mDNS.** A member's advertisement carries a tag keyed by the pin that
  changes each UTC day: an observer without the pin can follow a laptop
  across networks for one day at most.
- **The appliance.** An ACME account bound but not yet recorded by an
  approval is lost with a lost guest issuer. Koi opens no firewall port for
  the guest port.
- **Without systemd** (OpenRC, for example) a restarted service cannot open
  the operator key.
- **The security key** was never tried on hardware (row 0.4).

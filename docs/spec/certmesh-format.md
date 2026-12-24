# Certmesh document format, version 1

This page specifies the three signed documents of
[ADR-048](../adr/048-certmesh-signed-roster.md): the **roster**, the
**stamp** and the **request**. It also gives the rules a verifier applies to
them. It is written so that a second implementation can be built from this
page alone. The published vectors are in
[`certmesh-vectors.json`](certmesh-vectors.json).

Every document has exactly one valid byte string. A verifier checks a
signature over the bytes it received, then parses those same bytes. It never
re-encodes a value in order to check it.

## 1. Primitives

| Name | Encoding |
| --- | --- |
| `u8`, `u16`, `u32`, `u64` | Unsigned integer, big-endian, fixed width |
| `flag` | `u8` equal to 0 (false) or 1 (true). Any other value is refused. |
| `hash` | 32 bytes |
| `key` | An ML-DSA-65 public key (FIPS 204): exactly 1,952 bytes |
| `point` | An uncompressed P-256 point: 65 bytes, the first equal to `0x04` |
| `label` | `u8` length n, then n bytes. 1 ≤ n ≤ 63. Bytes are `a`–`z`, `0`–`9` and `-`. The first and last byte are not `-`. |
| `dnsname` | `u8` length n, then n bytes. 1 ≤ n ≤ 253. One or more labels (rule above, without their length byte) joined by `.`. No leading, trailing or doubled `.`. |
| `der(max)` | `u16` length n, then n bytes. 1 ≤ n ≤ max. The bytes are opaque to a version 1 verifier. |
| `option<T>` | A `flag`, then `T` when the flag is 1 |
| `address` | `u8` family, then 4 bytes for family 4 or 16 bytes for family 6. Any other family is refused. A family 6 address that is an IPv4-mapped address (`::ffff:a.b.c.d`) is refused, since family 4 spells it. An unspecified or multicast address is refused, and so is `255.255.255.255`. Each refusal is `address`. |

Every list is a count followed by its items. Unless stated otherwise the
items must be in strictly ascending order of the key named for that list,
compared as unsigned bytes. Equal keys are refused, so a list is a set with
one spelling.

Nothing may follow the last field of any structure that is said to end. Bytes
left over are refused (`trailing-bytes`). A length that runs past the end of
its input is refused (`truncated`).

### Hashes and labels

All hashes are SHA-256 of a label followed by data. Labels are ASCII and end
in one zero byte (`\0`), shown here as `\0`.

| Use | Label | Data |
| --- | --- | --- |
| Key id of an ML-DSA-65 key | `koi-certmesh/key-id/v1\0` | the 1,952 key bytes |
| Co-signer id | `koi-certmesh/cosigner-id/v1\0` | the 65-byte point, then the application string bytes |
| Roster hash | `koi-certmesh/roster-hash/v1\0` | the roster body |
| Request hash | `koi-certmesh/request-hash/v1\0` | the request body |
| mDNS tag: HMAC-SHA-256 keyed by the pin, not a plain hash (section 13) | `koi-certmesh/mdns-tag/v1\0` | the key id, then the UTC day as `u32` |

The **pin** of a mesh is the roster hash of its first roster.

## 2. The frame

Every document travels in one frame:

```
u8   document type   1 roster, 2 stamp, 3 request
u8   version         1
u32  body length
     body            (body length bytes)
u8   attestation count, 1 to 3
     attestations
```

A frame is at most **262,144 bytes** (256 KiB) in total. A larger input is
refused before anything in it is read (`oversized`). An unknown document type
or version is refused.

Each attestation:

```
u8   kind            1 signature, 2 co-signature, 3 invite tag,
                     4 new recovery key's signature
hash id              signer key id, co-signer id or invite id
u16  length
     bytes
```

| Kind | Length | What it covers |
| --- | --- | --- |
| 1, signature | exactly 3,309 | ML-DSA-65 (FIPS 204, pure mode, empty context) over `signing label ‖ body` |
| 2, co-signature | 1 to 512 | Section 7 |
| 3, invite tag | exactly 32 | Section 6 |
| 4, new recovery key's signature | exactly 3,309 | ML-DSA-65 over `koi-certmesh/roster-new-recovery/v1\0 ‖ body`, by the recovery key a roster names for the first time (3.5). Rosters only |

Attestations are in strictly ascending order of `(kind, id)`.

The signing label depends on the document type:

| Type | Signing label |
| --- | --- |
| Roster | `koi-certmesh/roster/v1\0` |
| Stamp | `koi-certmesh/stamp/v1\0` |
| Request | `koi-certmesh/request/v1\0` |

A kind-4 attestation uses its own label, `koi-certmesh/roster-new-recovery/v1\0`,
so the signature a new recovery key gives cannot stand in for the one its
predecessor gives, or the reverse.

The body is signed exactly as it appears in the frame. The frame header and
the attestations are not signed. Changing the type byte changes the label, so
a signature does not move between document types.

## 3. The roster body

### 3.1 Head

```
u64  epoch
u64  number
u64  signed_at_ms      milliseconds since 1970-01-01T00:00:00Z
flag linked
if linked:
  hash pin             the mesh's pin
  hash previous        the roster this one replaces
  hash anchor          see 3.6
```

- A roster with `linked` = 0 is a **first roster**. Its epoch and number must
  both be 0 (`genesis-position`).
- A roster with `linked` = 1 must have a number of at least 1 (`number`).

### 3.2 Authority section

This section is what only a recovery-level key may change.

```
u8   recovery count, 1 or 2
     recovery keys: u8 role, key
u8   operator count, 0 to 8
     operator keys: key, label name
option cosigner:
  u8 kind              1 = sk-ecdsa-sha2-nistp256@openssh.com
  point
  u8 length n, then n bytes: the FIDO application
u32  stamp window, seconds
dnsname suffix
option web:
  der(8192) root
  der(8192) authority
```

- Recovery roles: 1 recovery (derived from the words), 2 standby. The list is
  ordered by role, the first entry has role 1, and each role appears at most
  once (`recovery-keys`). Any other role is refused (`recovery-role`).
- Operator keys are ordered by key id (`operator-order`). Names are unique
  among operators (`operator-name`).
- The co-signer application is 1 to 64 printable ASCII bytes (0x21–0x7e) and
  starts with `ssh:` (`cosigner-application`). Any other kind is refused
  (`cosigner-kind`).
- The stamp window is between 3,600 and 604,800 seconds inclusive
  (`stamp-window`).
- No key id may appear twice among the recovery and operator keys
  (`key-reuse`).

### 3.3 Operational section

```
u16  member count, at most 1,024
     members:
       hash key id
       label name
       u8   duties        bit 0 keeper, bit 1 guest issuer, bit 2 LAN names
       u8   evidence      1 recovery, 2 invite, 3 fingerprint, 4 phrase, 5 name-and-address
       u8   role          1 member, 2 client-only
       option der(8192)   machine web authority certificate
       option der(8192)   renewal authority certificate (a keeper's)
       option der(8192)   guest authority certificate (the guest issuer's)
u16  guest count, at most 256
     guests:
       label name
       address
       u8   route         1 ACME, 2 signing request, 3 bundle
       option point       ACME account key
u16  removed count, at most 4,096
     removed key ids: hash
u16  restored count, at most 1,024
     restored key ids: hash
u8   mode             0 automatic, 1 manual
option join window:
  u64  deadline_ms
  u16  cap              1 to 1,024
  flag name-and-address admission offered
option der(65535) revocation list
```

The body ends here.

- Members are ordered by key id (`member-order`); guests by name, as bytes
  (`guest-order`); removed key ids ascending (`removed-order`); restored key
  ids ascending (`restored-order`).
- Each restored key id is the key id of a member this roster lists
  (`restored-unlisted`). Only a roster that starts an epoch may restore
  (3.5).
- The mode is 0 (automatic) or 1 (manual); any other value is refused as it
  is read (`mode`). A mesh is automatic unless an approval sets manual mode,
  at founding or later, and every roster carries the setting (ADR-048
  section 7). Version 1 records the setting only: what manual mode withholds
  is applied by the machines that read it, and no rule of this page ties the
  mode to another field.
- Duty bits other than the three named are refused (`duties`). At most one
  member holds the guest-issuer duty (`guest-issuer`).
- Unknown evidence, role or route values are refused (`evidence`, `role`,
  `guest-route`).
- Names are unique across members and guests together (`name-reuse`), and
  none is `acme`, the guest issuer's role name under the suffix
  (`name-reserved`).
- Only a member holding the guest-issuer duty carries a guest authority
  (`guest-authority`). A guest's account key is a `point`
  (`point-encoding`); whether it lies on the curve is checked by the issuer
  that uses it, not by this format.
- A key id appears at most once across member key ids, removed key ids and
  the key ids of the recovery and operator keys (`key-reuse`). A key cannot be
  both listed and removed, and no key serves two purposes. Restored key ids
  are member key ids and are not counted again.

### 3.4 Validity of a first roster

Given a pin and a frame:

1. Split the frame (section 2). The type must be roster.
2. Read the head. `linked` must be 0 (`not-genesis`).
3. The roster hash of the body must equal the pin (`pin`). Only then is the
   rest of the body read.
4. There is exactly one attestation, of kind 1 (`signature-count`,
   `attestation-set`).
5. Parse the body. The attestation id must be the key id of the role-1
   recovery key (`signer`).
6. Verify the signature with that key (`signature`).
7. The `removed` and `restored` lists are empty (`genesis-removed`). A mesh
   starts with nothing removed.

### 3.5 Validity of a linked roster

Given a previously verified roster A (its **anchor**) and a frame:

1. Split the frame. The type must be roster.
2. Read only the head. It must be linked (`genesis-elsewhere`).
3. `head.pin` must equal the pin of A's mesh: A's own hash if A is a first
   roster, otherwise A's `head.pin` (`other-mesh`).
4. `head.anchor` must equal A's roster hash (`anchor`).
5. Exactly one attestation of kind 1 (`signature-count`). Then:
   - **Starting an epoch**: `head.epoch` > A's epoch. It must be exactly
     A's epoch plus one (`epoch`), so that no signature can use up the
     epochs the owner needs to win a race. `head.number` must be above A's
     number and at most 2^32 above it (`number-range`). The attestations are the kind-1
     signature and at most one kind-4 attestation (`attestation-set`; this
     count is checked now, and the rules below that need the parsed body
     come after the signature). The
     kind-1 id must name a recovery-level key (either role) in A's
     authority section (`signer`). If that key is a standby (role 2), A's
     epoch must have been started by the role-1 key: A is the first roster,
     or A's own kind-1 signer was the role-1 key of its anchor
     (`standby-anchor`). A standby therefore never starts two epochs in a
     row. Verify the signature with that key
     (`signature`). Then parse the whole body, and compare its recovery
     list N with A's recovery list P, as (role, key) pairs:
     - N equals P: there is no kind-4 attestation (`attestation-set`).
     - N differs from P: the kind-1 signer must be P's role-1 key. A
       standby cannot change the recovery-level keys
       (`recovery-change-signer`).
     - N's role-1 key differs from P's role-1 key: the new key signs too.
       There must be a kind-4 attestation (`new-recovery-missing`), its id
       must be the key id of N's role-1 key (`attestation-set`), and its
       signature must verify with that key over the kind-4 label and the
       body (`signature`). Otherwise there is no kind-4 attestation
       (`attestation-set`).
     This roster **drops a recovery-level key** when some key in P, by key
     and whatever its role, is not in N.
   - **Within the epoch**: `head.epoch` = A's epoch and `head.number` > A's
     number. `head.number` must be at most 2^32 above A's number
     (`number-range`). Its id must name an operator key in A's authority section
     (`signer`). Verify the signature (`signature`). A kind-4 attestation
     is refused (`attestation-set`). If A names a co-signer,
     there must be exactly one kind-2 attestation whose id is that
     co-signer's id, and it must verify (section 7); with it the set has two
     attestations. A set with no kind-2 attestation is `cosignature-missing`; a kind-2 whose
     id is not the co-signer's, or a second one, is `attestation-set`. If A
     names none, the set is the one signature (`attestation-set`). Then the
     authority section of this body, as bytes, must equal the authority
     section of A's body, as bytes (`authority-changed`).
   - Anything else is refused (`position`).
6. Parse the whole body, if step 5 has not. A roster that does not start an
   epoch has an empty `restored` list (`restore-outside-epoch-start`).

The signature is checked before any part of the body other than the head is
read. The kind-1 signature of an epoch start is checked with a key of A, so
the recovery list it is compared with is already covered by a signature.
Who started A's epoch is known from the proof already checked: a verifier
carries, with each epoch start it accepts, the role of the key that signed
it.

The bound on `head.number` keeps every valid roster's number far from the
top of its 8 bytes: a proof holds at most 255 epoch starts, each at most 2^32
above the one before, and each roster within an epoch is at most 2^32 above
its epoch's first. So a later roster can always be numbered. The standby rule
keeps a stolen standby from chaining epoch starts until a proof has no room
left (section 10) for the recovery key's own. A verifier never re-encodes the parsed value to compare or to check a
signature.

### 3.6 The epoch chain and proofs

Every recovery-level signature starts an epoch. For a roster that starts an
epoch, `anchor` is the first roster of the epoch before it: the epoch
whose recovery-level key signs it. For any other linked roster, `anchor` is the first roster of its
own epoch. `previous` is recorded for audit and is not checked.

A **proof** is a list of frames:

1. the first roster,
2. each later epoch-starting roster, each anchored on the one before it,
3. the roster itself, unless it is the last of those.

A verifier with only the pin checks a proof in order: the first frame by 3.4,
each later frame by 3.5 against the newest epoch-starting roster so far. A
frame that starts an epoch becomes the newest. A frame that does not start an
epoch is accepted only as the last frame (`proof-order`). A proof has 1 to 255
frames (`proof-length`) and at most 16 MiB in total (`proof-size`). The
proof's roster is its last frame. These are the only proof limits: every
door that takes a proof, and every saved state, uses them. A reader that has
the whole proof checks both limits before it reads any frame. A reader that
receives frames one at a time refuses the 256th frame, or the byte past
16 MiB, when it arrives. Either way a reader checks
each frame as it arrives and stops at the first that fails.

The **epoch starts** of a proof are its first frame and each frame that
starts an epoch. Each use of a recovery-level key adds one, so the proof
limit bounds how many times a mesh's recovery-level keys can be used in its
life: 254 at most, fewer when rosters are large (section 10).

### 3.7 Member state

A member holds four things: the pin, a proof (3.6), a **checkpoint** and a
set of **remembered removals**. The checkpoint is a roster hash. It is the
pin until a roster that drops a recovery-level key is adopted (3.5).

### 3.8 Offering a proof

A member judges an offered proof in this order. Each step that refuses
leaves the member's state unchanged.

1. Verify the proof from the pin (3.6). A failure is that step's fault.
2. **Order.** A roster's rank is `(epoch, number, h)`, compared left to
   right, where a lower roster hash `h` ranks higher. If the proof's roster
   does not rank strictly higher than the held one, the offer is
   **ignored**, even when valid, whatever chain it is on.
3. **Checkpoint.** If no epoch start of the proof has the member's
   checkpoint as its roster hash, the offer is refused
   (`retired-recovery`): it does not descend from the checkpoint. A member
   that is merely behind offers an older roster, which step 2 ignores, so
   only a roster that would otherwise be adopted is reported this way.
4. **New state.** Start from the held checkpoint and remembered removals.
   Take the proof's epoch starts that are not epoch starts of the held
   proof, compared by roster hash, in chain order. For each, E:
   - keep a remembered removal only if E lists that key id as a member or
     carries it in its `removed` list;
   - take out the key ids E restores;
   - add the key ids in E's `removed` list;
   - if E drops a recovery-level key (3.5), the checkpoint becomes E's
     roster hash.

   Then, if the proof's roster is not itself one of those epoch starts, add
   the key ids in its `removed` list. If the set now holds more than
   **16,384** key ids, the offer is refused (`removal-limit`).
5. **Adopt.** The member holds the offered proof, the new checkpoint and the
   new set. It saves them before it acts on them.

A roster that starts an epoch always fits: after it, the set holds at most
its 1,024 members and 4,096 carried removals, and a full roster after it
adds at most 4,096 more.

A key id is **listed** when the held roster has a member with that id and
the id is not remembered as removed. For an adopted roster a member reports
the ids it newly remembers as removed, the ids it no longer remembers, and
the member entries it refuses because their ids are remembered. A key merely
absent from a roster that does not start an epoch is not removed. Removals in
a roster that a member ignores or refuses are not learned.

A member that knows a checkpoint before it holds any roster (a join string
carries one) starts from the first roster with that checkpoint and an empty
set, and judges the whole proof it is shown by the same steps.

A member that restarts takes back exactly the proof, checkpoint and set it
saved. The saved proof verifies from the pin, and the saved checkpoint is one
of its epoch starts, unless the saved proof is the first roster alone: a
joiner that has adopted nothing since its join string named a checkpoint
saves that checkpoint as it is. A restart does not rebuild the set by
offering the proof again.

## 4. The stamp body

```
hash pin
hash roster            roster hash it vouches for
u64  epoch
u64  number
u64  stamped_at_ms
key  keeper
```

The body ends here. Given a member's held roster R and its remembered
removals:

1. Split the frame. The type must be stamp. There is exactly one attestation,
   of kind 1 (`attestation-set`).
2. Read the keeper key at body offset 88 (bytes 88 to 2,039). Its key id must
   equal the attestation id (`signer`). A body too short for this is
   `truncated`.
3. R must have a member with that id holding the keeper duty
   (`not-a-keeper`), and the id must not be a remembered removal
   (`removed-keeper`).
4. Verify the signature with the keeper key (`signature`). Then parse.
5. `pin` must be the member's pin (`other-mesh`). `roster`, `epoch` and
   `number` must be R's hash, epoch and number (`other-roster`).

## 5. Freshness

Given the held roster R, a set of verified stamps for it, and a time `now`
in milliseconds. The clock tolerance is 300,000 ms.

1. If `R.signed_at_ms > now + tolerance`, the answer is **clock** (the local
   clock is behind the evidence).
2. If R has no member with the keeper duty, the answer is **unbounded**.
3. Let `latest = R.signed_at_ms`. For each stamp whose keeper is a keeper of
   R that is not a remembered removal and whose roster is R: if
   `stamped_at_ms > now + tolerance`, note a future stamp and skip it;
   otherwise `latest = max(latest, stamped_at_ms)`.
4. Let `until = latest + window × 1000`. If `now ≤ until`, the answer is
   **fresh** until `until`. Otherwise, if a future stamp was noted, **clock**;
   else **stale** since `until`.

A machine accepts a peer only when the answer is fresh or unbounded, the
peer's key is listed (3.8), and the handshake proves the key (section 8).

## 6. The request body

```
hash  pin              the mesh it asks to join
key   machine key
label name             the name it asks for
u64   created_at_ms
u8    role             1 member, 2 client-only
option point           the machine web authority's public key
```

The body ends here. Given the pin a newcomer was given:

1. Split the frame. The type must be request. The attestations are exactly one
   of kind 1, optionally followed by one of kind 3 (`attestation-set`).
2. Read the machine key at body offset 32 (bytes 32 to 1,983). Its key id must
   equal the kind-1 id (`signer`).
3. Verify the signature with that key (`signature`). Then parse.
4. `pin` must equal the given pin (`other-mesh`).

The request's **fingerprint** is its request hash in lower-case hex. Its
**phrase** is four words: PBKDF2-HMAC-SHA-256 with the request hash as the
password, the salt `koi-certmesh/phrase/v1` (no terminator) and 600,000
iterations, producing 8 bytes; the first 44 bits, read most significant bit
first, are four 11-bit indices into the BIP-39 English list.

**Invite tag.** An invite is a 32-byte secret delivered in the join string.
With HKDF-SHA-256 (RFC 5869), salt `koi-certmesh/invite/v1` and the secret as
input keying material, the info `id` gives the 32-byte invite id and the info
`mac` gives the 32-byte MAC key. The tag is HMAC-SHA-256 under the MAC key
over `koi-certmesh/invite-tag/v1\0 ‖ body`. The kind-3 attestation carries
the invite id and the tag. Only the holder of the invite, the operator's
computer, can check a tag. A verifier without the secret ignores the tag.

## 7. The co-signature

A security key signs through the SSH agent as
`sk-ecdsa-sha2-nistp256@openssh.com`. Let `m` be `signing label ‖ body`. The
signed data is the OpenSSH SSHSIG blob for `m`:

```
"SSHSIG" ‖ string("koi-certmesh-roster-v1") ‖ string("") ‖ string("sha512") ‖ string(SHA-512(m))
```

where `string(x)` is a `u32` length followed by x. The attestation bytes are
the agent's signature blob:

```
string("sk-ecdsa-sha2-nistp256@openssh.com")
string( string(mpint r) ‖ string(mpint s) )
u8     flags
u32    counter
```

Each `mpint` is positive in its minimal two's-complement form (no needless
leading zero, a leading zero only before a byte with its top bit set) and at
most 32 bytes after any leading zero. Nothing may follow the counter or `s`.
The flags must include `0x01`, user presence (`cosignature-no-touch`). The
ECDSA P-256 signature `(r, s)` must verify under the co-signer's point over

```
SHA-256(application) ‖ flags ‖ u32 counter ‖ SHA-256(SSHSIG blob)
```

with SHA-256 as the ECDSA digest (`cosignature`). Encoding faults are
`cosignature-encoding`; a different key type is `cosignature-type`.

## 8. Machine keys in TLS

A peer proves a machine key in a mutual TLS 1.3 handshake with the
`X25519MLKEM768` group and the `mldsa65` signature scheme only. Each side
presents one self-signed X.509 certificate, which only carries the key. Its
SubjectPublicKeyInfo must be exactly this 22-byte prefix followed by the
1,952-byte key:

```
30 82 07 b2 30 0b 06 09 60 86 48 01 65 03 04 03 12 03 82 07 a1 00
```

Nothing else in the certificate is read: not its names, dates, extensions or
signature. Chain validation is replaced by the question in section 5. The
handshake signature is verified with that key. Session resumption, tickets
and early data are off, so every connection is a full handshake.

## 9. The recovery words

The 24 words are the BIP-39 English encoding of a 32-byte secret: the secret,
then the first byte of its SHA-256, read as 264 bits in 24 groups of 11 bits,
each an index into the list. The list is `english.txt` from `bitcoin/bips`
commit `ce1862ac6bcffa1dd20aad858380e51e66e949ea`, SHA-256
`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`.

Keys derive from the secret with HKDF-SHA-256, salt `koi-certmesh/words/v1`,
the secret as input keying material, and one info string per key (no
terminators):

| Key | Info | Output |
| --- | --- | --- |
| Recovery key | `koi-certmesh/recovery-key/v1` | 32-byte seed ξ for FIPS 204 ML-DSA-65 key generation |
| Web authority key | `koi-certmesh/web-authority-key/v1` followed by one counter byte, starting at 0 | 32 bytes read as a big-endian integer d. The first counter value with 1 ≤ d < n, the P-256 group order, gives the private scalar d. |
| Web authority key, generation g ≥ 1 | `koi-certmesh/web-authority-key/v1/generation` followed by one byte g, then one counter byte, starting at 0 | As above. Each replacement of the web root moves to the next generation (Phase 7), so a working copy that was on a stolen disk is not the new authority's key. Generation 0 is the row above. |

## 10. Limits

| Limit | Value | Reason |
| --- | --- | --- |
| Frame | 262,144 bytes | 250 members with a web authority certificate each fit (Gate 1) |
| Recovery keys | 2 | The recovery key and an optional standby |
| Operator keys | 8 | Operator computers a household or small business keeps |
| Members | 1,024 | The frame binds first |
| Guests | 256 | The frame binds first |
| Removed keys | 4,096 | 128 KiB; see the ledger's ADR findings |
| Restored keys | 1,024 | A restored key is a listed member |
| Remembered removals | 16,384 | Four full removal lists. A stolen operator key cannot grow a member's memory past it, and a roster that starts an epoch always fits (3.8). Within one epoch, operator rosters add up across offers, so honest operator rosters with many distinct removals can also reach it; a roster that starts an epoch and restates fewer removals brings a member back under it |
| Attestations | 3 | A signature with a co-signature, an invite tag or a new recovery key's signature |
| Web certificates | 8,192 bytes each | A P-256 certificate is a few hundred bytes |
| Revocation list | 65,535 bytes | The `u16` length |
| Co-signature blob | 512 bytes | An SSH sk-ecdsa signature is under 100 |
| Stamp window | 3,600 to 604,800 s | One missed stamp interval at least; a week at most |
| Join window cap | 1,024 waiting requests | |
| Proof | 255 frames, 16 MiB | The one proof limit (3.6). Every use of a recovery-level key adds a frame |
| Number step | 2^32 past the anchor's number | No valid roster's number nears the top of a `u64`, so a later roster can always be numbered (3.5) |
| Clock tolerance | 300,000 ms | Ordinary drift without a time service |

## 11. Fault codes

The vectors name the fault each invalid case must produce. Conformance is
validity: an implementation agrees with a vector when it accepts exactly the
valid cases. The fault code is for diagnosis. A reader checks each field as
it reads it, in the order of the layout, and runs the rules listed after a
structure once that structure is read, in the order listed. The head, the
authority section and the operational section are each a structure, and
`trailing-bytes` is checked as part of reading, before the operational
section's rules. Where two checks
would both fail, that order decides which is reported. An implementation that
orders its checks otherwise still conforms if it agrees on validity.

Codes used by every structure:

| Code | Meaning |
| --- | --- |
| `oversized` | The input is larger than the frame limit |
| `truncated` | The input ends inside a field, a body length runs past the frame, or a body is too short for a fixed offset this page reads |
| `trailing-bytes` | Bytes remain after the body or after the last attestation |
| `document-type` | Unknown type byte, or a valid type that is not the one expected here |
| `version` | Version byte other than 1 |
| `attestation-count` | Attestation count 0 or above 3 |
| `attestation-kind` | Attestation kind other than 1 to 4 |
| `attestation-length` | Attestation length outside its kind's range |
| `attestation-order` | Attestations not in strictly ascending `(kind, id)` |
| `attestation-set` | The attestations present are not exactly the set the context requires; this includes a kind-2, kind-3 or kind-4 attestation where none is allowed, a kind-2 whose id is not the co-signer's and a kind-4 whose id is not the new recovery key's |
| `signature-count` | Not exactly one kind-1 attestation, where one is required |
| `non-canonical-flag` | A flag byte other than 0 or 1 |
| `list-length` | A list longer than its limit in section 10 (the recovery list has its own code, `recovery-keys`) |
| `key-length` | A key derived or supplied outside a document that is not 1,952 bytes. Key fields in documents are fixed width, so a short one is `truncated` |
| `point-encoding` | A P-256 point whose first byte is not `0x04`. On-curve checks happen when the point is used, not when it is read |
| `der-length` | A DER field of length 0 or above its limit. Version 1 does not parse certificate or revocation-list DER |
| `label` | A name that is not one DNS label: 1 to 63 of `a-z`, `0-9`, `-`, not starting or ending with `-` |
| `dns-name` | A name of 1 to 253 bytes that is not dot-separated labels. A bad label inside it is reported as `dns-name` |
| `join-cap` | A join window cap of 0 or above 1,024 |
| `mode` | A mode byte other than 0 or 1 |

Codes for the order and the member's state (3.5, 3.8): `recovery-change-signer`,
`new-recovery-missing`, `restore-outside-epoch-start`, `genesis-removed`,
`retired-recovery`, `removal-limit`, `standby-anchor` (a standby starts an
epoch that a standby started) and `number-range` (a linked roster numbered
at or below its anchor's number, when starting an epoch, or more than 2^32
above it).

Codes outside documents: `word-count`, `unknown-word` and `words-checksum`
for typed words (section 9); `not-a-machine-key` and `certificate` for a TLS
certificate (section 8).

## 12. Member state and inputs

- A valid `proofs` vector records what its roster holds: `roster_hash`,
  `epoch`, `number` and `mode`.
- A member starts holding nothing but its pin. Every proof it is offered
  is verified from the pin (section 3.6). `proofs` and `sequences` use the
  top-level `pin`, except a `proofs` case that names its own `pin`.
- A `sequences` vector starts a member from its first roster, with the
  checkpoint equal to the pin (or the vector's `checkpoint`, when it is not
  null, as a join string would give) and no remembered removals: it holds
  the proof made of the first roster alone, whose one epoch start is the
  first roster, and the first roster is the frame whose hash is the pin.
  It then
  offers each proof in turn by 3.8 and gives one `steps` entry per offer:
  `result` (`adopted`, `ignored` or `invalid`), `fault` for an invalid
  offer, and for an adopted one the key ids newly remembered (`removed`),
  no longer remembered (`forgotten`), both in ascending byte order, and
  listed but refused (`refused`), in the roster's member order. An offer
  refused at step 3 or 4 of 3.8 is reported as `invalid` with its fault,
  like an offer that fails verification; in every case the state is
  unchanged.
  Every step, whatever its result, then states what the member holds:
  `roster` (the hash), `checkpoint`, `listed` (the key ids the roster lists
  and the member does not remember as removed, in the roster's order) and
  `remembered` (how many removals it remembers).
- `counts` states how many vectors of each kind the file holds. A verifier
  refuses a file whose arrays have other lengths, so a dropped case cannot
  pass unnoticed.
- For `freshness` vectors the remembered removals are the held roster's
  `removed` list. A `stamps` vector names them in its `removed`.
- Freshness takes stamps already verified by section 4 against the held
  roster and the member's removed set; step 3 of section 5 restates that
  filter for an implementation that keeps stamps across roster changes.
- Typed words are read with ASCII case folding and split on the bytes
  space, tab, line feed, form feed and carriage return (0x20, 0x09, 0x0a,
  0x0c, 0x0d). A run of separators, and separators at either end, make no
  empty word. Any other byte, a vertical tab or a byte above 0x7f included,
  is part of a word; typed text is taken as its UTF-8 bytes.
  The count is checked first: exactly 24 words (`word-count`), then each
  must be on the list (`unknown-word`), then the checksum must match
  (`words-checksum`). Two words joined by a vertical tab are therefore one
  word, and 24 typed words read as 23. The `words` vectors give typed text
  and the outcome.
- The web authority counter is one byte and never wraps. Each try fails
  with probability below 2^-32, so 256 failures in a row do not happen in
  practice; an implementation may treat that case as unreachable.
- An invite tag whose id is not the holder's invite id does not vouch. It is
  not a fault.
- Many frames carry one valid body: ML-DSA signatures here are hedged, and
  attestations are not signed. "One valid byte string" in this page means the
  body. Roster hashes, stamps and request hashes cover the body only.
- An `mdns_tags` vector gives a pin, a key id, a day number and the tag
  section 13 derives from them.

## 13. The mDNS tag

A member advertises its peer port on the local network under a tag only
holders of the pin can match (ADR-048 section 14). For a pin `p`, a key id
`k` and the UTC day `d` (milliseconds since 1970 divided by 86,400,000,
rounded down, as `u32`), the tag is the first 16 bytes of HMAC-SHA-256 keyed
by the 32 bytes of `p` over `koi-certmesh/mdns-tag/v1\0 ‖ k ‖ d`, written
as 32 lower-case hex digits. The tag names no key and changes each UTC day.

The record is a DNS-SD service of type `_koi-certmesh._tcp` whose instance
name is the tag and whose port is the peer port. It carries no TXT. A
listener computes the tags of every key its roster lists, other than its
own, for the day before, the day and the day after its own day, and takes a
record whose instance name, up to its first space or dot, is one of them as
an address for that key. Any other record is ignored. Only a machine whose
roster lists it advertises. The `mdns_tags` vectors give derived tags.

## 14. Secrets the service seals

The current optional format protects the entire journal with one OS-wrapped
32-byte key. Envelope schema 3 stores `nonce` (12 bytes as a JSON array)
and `ciphertext` (standard base64 of AES-256-GCM ciphertext with tag).
The associated data is `koi/private/v3/aes-256-gcm/certmesh.journal.json`
encoded as UTF-8. The outer checksum still covers the canonical payload.
See the [guide](../GUIDE.md#journal-sealing) for migration and backup limits.

The following per-secret labels describe the longer-term ADR design.
Under that design three secrets live sealed by the operating system, each in a file named
by its seal label in the folder `sealed` of Koi's data folder
(`/var/lib/koi/sealed` on Linux). A sealed secret does not open under
another label.

On Linux the secret is sealed with the host key by the root command that
made it (`systemd-creds encrypt --name=koi_<label>`), and the service reads
it only as systemd loads it at start
(`LoadCredentialEncrypted=koi:/var/lib/koi/sealed`, so
`$CREDENTIALS_DIRECTORY/koi_<label>`). On Windows the service seals it
with DPAPI for its own account, the label as the entropy.

| Seal label | Holds |
| --- | --- |
| `koi-certmesh-operator-key-v1` | The operator key, ML-DSA-65 PKCS#8 |
| `koi-certmesh-approval-code-v1` | The authenticator code's 20-byte secret |
| `koi-certmesh-web-authority-key-v1` | The working copy of the suffix-limited web authority's key (section 9), kept only on an operator computer and only when it is the key the held roster carries |

The approval code is RFC 6238 TOTP: HMAC-SHA-1, 30-second steps, 6 digits,
time zero at the Unix epoch. A code is accepted for the current step and the
step on either side, and only for a step later than the last one accepted
(`last_accepted_step` in `certmesh.journal.json`). Out-of-window and replayed
codes receive the same refusal. Tests use the RFC 6238 SHA-1 vectors truncated
to six digits.

## 15. The guest binding request

An operator computer asks the member holding the guest-issuer duty for a
guest's binding with a request it signs, sent over its own link as the call
`web-guest-binding` (ADR-048 section 5). The request is JSON with the
guest's `name`, `at_ms` (milliseconds since 1970), the signer's key id in
hex (`signer`) and the `signature` in base64: ML-DSA-65 over

```text
koi-certmesh/guest-binding/v1\0 ‖ issuer key id (32) ‖ at_ms (u64) ‖ name (UTF-8)
```

The issuer answers only when an operator or recovery-level key its roster
names signed it, `at_ms` is within 5 minutes of its own clock, the roster
lists the name as an ACME guest, and it holds the duty; a request is
answered once. Its binding admits one ACME account for that guest's name,
once, within an hour (`web::guests::BINDING`), and is refused afterwards
with the same words whatever the reason. The `guests` fuzz target reads
the request.

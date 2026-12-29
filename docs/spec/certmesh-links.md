# Certmesh links: the rules of one link

This page records the ADR design. The running daemon uses the [version 3 JSON peer protocol](certmesh-format.md). Silence, protocol errors and local freshness cutoffs return links to Calling. Only an explicit peer refusal counts toward RefusedByPeers.

This page gives the exact rules of a link from
[ADR-048](../adr/048-certmesh-signed-roster.md) section 14. A machine keeps
one link for each other key its roster lists, and for no other key. A link has
a state, one address, one wait and at most one connection.

The rules are one function from a link and an event to the new link and what
to do: `Link::step` in `crates/koi-certmesh/src/link.rs`. It has no network,
clock or disk of its own. One test in `crates/koi-certmesh/src/link/tests.rs`
reads the table below and checks every cell against `Link::step`. It fails if
this page's text for a cell differs from the text it checks, or if a cell is
missing or added.

## 1. What a link holds

| Part | Meaning |
| --- | --- |
| State | No address, Calling, Joined or Refused |
| Address | Where the link calls, and whether it is **proven** or a **guess**. It is proven once a link has joined there. A told address is a guess, whoever tells it, and so is every saved address after a restart. |
| Last call | How the link's last call ended: no answer, refused, or nothing yet. It is "nothing yet" while a call is in progress and after a new address is taken. |
| Wait | How long the link waits before its next call, and the time that wait ends. After a broken rule it is also the time the key is accepted again. |
| Joined since | When the link last joined, while it is Joined |
| Connection | The joined connection, or a call in progress. At most one. |

A new link is in No address, with the shortest wait. Three more parts are
kept for status and change no rule: why the wait last grew (no answer,
refused, ended early, broken rule), who refused (the peer, this machine, or
no common protocol version), and whether the link last joined on the peer's
call, proving the address this machine's own last call went to, while that
call had got no answer, with no call of this machine's joining since (P9:
the peer cannot be called from here). A peer whose call proves another
address has moved, and that says nothing about P9.

## 2. Terms

- **Take it**: the told address becomes the link's address, as a guess, and
  the last call becomes "nothing yet".
- **Calling**, as a cell's result: the state becomes Calling and the next call
  is due after the **first delay**. That is at once for the end whose key is
  lower and after the shortest wait for the other. If the wait has grown, it is
  the wait and its random part instead.
- **Call**: a call starts on a new connection, which becomes the link's
  connection, and the last call becomes "nothing yet".
- **Joined**: the state becomes Joined on the conversation's connection. The
  address becomes the one that conversation proves, as proven: the address
  this machine called, or for a conversation the peer made, its source address
  with the peer port it stated in its opening. Joined since is now. The last
  call becomes "nothing yet", and the link is accepted again at once.
- **Wait longer**: the wait doubles, up to the longest. The next call is due
  after the new wait and its random part. A call in progress on the event's
  connection has ended.
- **Close the connection**: the link's connection ends.
- **Refused**: the state becomes Refused, and the next call is due after the
  wait and its random part.
- **Deleted**: the link is gone. Its connection, joined or a call in
  progress, ends with it.
- **Nothing**, **Ignore**: the link does not change.
- **The old one ends**: whenever a Joined link stops being Joined, its wait
  returns to the shortest if it stayed Joined for at least as long as the wait
  had reached, and doubles otherwise, up to the longest. Every cell of the
  Joined column that leaves Joined does this first.
- **The random part** is up to half the wait.
- **The shortest wait** is 1 second and **the longest** 30 seconds.

## 3. When an event applies

- **Time to call** happens when the wait has ended and no call is in progress.
- **A call gets no answer** and **the connection ends** apply only to the
  link's own connection. An event about any other connection changes nothing.
- **The peer breaks a rule or does not answer in time** applies only to the
  link's joined connection.
- **If this machine called** means the knock was on the link's own call.
- A call that reaches a different key counts as no answer.
- **This machine stops accepting the key** happens when the key is still
  listed but the roster is no longer fresh. A key the roster stops listing is
  the last row instead.
- After the peer breaks a rule, this machine does not accept the key until the
  wait that the broken rule set has ended. A conversation with it until then
  becomes a knock that this machine refuses. That wait ends at the time to
  call that ends it, and the refusal ends with it: if this machine's own call
  at that time gets no answer, the longer wait that follows only delays its
  next call, and a call from the peer is accepted.

## 4. The table

| Event | No address | Calling | Joined | Refused |
| --- | --- | --- | --- | --- |
| Told an address | Take it; Calling | Take it if the last call got no answer | Ignore | Take it if the link has no address or the last call got no answer |
| Time to call | Nothing | Call | Nothing | Call, if the link has an address; a wait after a broken rule ends |
| A conversation, in either direction, becomes a link | Joined | Joined; close a call in progress on another connection | Joined on the new connection; close the old at once | Joined; close a call in progress on another connection |
| A call gets no answer | Nothing | Wait longer | Nothing | Wait longer |
| A knock, in either direction, ends with one side refusing | Refused | Refused; wait longer, if this machine called | Close the connection; Refused | Wait longer, if this machine called |
| This machine stops accepting the key | Nothing | Nothing | Close the connection; Refused | Nothing |
| The connection ends | Nothing | Nothing | Calling | Nothing |
| The peer breaks a rule or does not answer in time | Nothing | Nothing | Close the connection; Refused; wait longer; not accepted until this wait ends | Nothing |
| The roster stops listing the key | Deleted | Deleted | Deleted | Deleted |

## 5. Readings of the ADR table

The ADR's table is the decision. Where this page is more exact, the reading
is stated here, so a reviewer can check it against the ADR.

1. **Refused, told an address.** The ADR says "Take it if the last call got no
   answer". A link that became Refused from No address, through a knock the
   peer made, has no address and so no last call. It takes the address, or it
   could never call.
2. **Calling, a knock ends with one side refusing.** The ADR says "Refused".
   Its paragraph on the wait says the wait grows each time the machine's own
   call is refused, so when this machine made the call, the wait grows too.
3. **Joined, a conversation becomes a link.** The old link ends, so the wait
   returns to the shortest or grows by the rule for a link that ends. The
   connection that just joined is not "a new connection" if it is the link's
   own, and nothing changes.
4. **Joined, the peer breaks a rule.** The old link ends first, then the wait
   grows for the broken rule. A link that breaks a rule before it held for one
   wait therefore grows twice, once for each cause the ADR names.
5. **The first delay.** The ADR says that when a connection ends, or both ends
   learn an address at once, the lower key calls at once and the other waits
   the shortest wait. A link whose wait has grown waits that wait instead,
   with its random part, so a link that keeps ending does not call at once
   every time.
6. **The end of a broken rule's wait.** The ADR says a machine that closed a
   link for a broken rule "does not accept that key again until the wait has
   passed". The wait is the one the broken rule set. The time to call that
   ends it ends the refusal, whatever that call meets, so a later wait (after
   this machine's own call gets no answer) does not refuse the key again. An
   earlier reading kept the refusal until any wait ended, which refused the
   peer beyond one wait; the test
   `a_broken_rule_s_wait_ends_and_after_no_answer_the_peer_s_call_is_accepted`
   names the case.
7. **Calling or Refused, told the address the link holds.** The ADR says
   "Take it if the last call got no answer". Taking means moving to the
   address told; the address the link already holds is not taken again, so
   the unanswered call stands. That call is P9's evidence: when the peer then
   calls, this side says its own call got no answer. An earlier reading took
   it again, which forgot the unanswered call each time another member or
   mDNS gave the same address. The peer was then told its port answered
   when it did not (found at the wrap-up, in
   `p9_a_member_no_one_can_call_joins_by_calling_and_says_how_to_fix_it`).

## 6. Rules above one link

These rules belong to the machine, not to one link's table, and change no
cell.

- **Addresses.** A machine asks its Joined links, in turn, for the address of
  each key whose link is not Joined and either has no address or whose last
  call got no answer. It asks when a link joins (that link is asked), when
  its own call to a key gets no answer (the next Joined link after the one
  last asked is asked), and when a roster comes to list a key it has no
  address for. One ask per link is in flight at a time, and a link is never
  asked for its own key. A member answers only with addresses its own links
  proved; an answer that names a key it was not asked about breaks a rule.
  Each address told is a guess for that key's link (row "Told an address").
  This is `Links::ask_addresses` in `crates/koi-certmesh/src/links.rs`.
- **Presence and calls that fail (P9).** Each side of a Joined link says in
  its presence whether its own last call to the other side got an answer:
  false exactly when the link last joined on the other side's call after
  this side's own call to the same address got no answer, and no call of
  this side's has joined since (section 1). A machine whose Joined links say
  their calls to it fail reports that it cannot be called, with the step that
  fixes it. Neither report changes a cell.
- **Addresses from the local network.** A member whose roster lists it
  advertises its peer port over Koi's own mDNS: service type
  `_koi-certmesh._tcp`, the day's tag as the whole instance name, no TXT
  (format section 13). The tag goes in the instance name rather than TXT so
  a listener reads nothing but a name it compares for equality with tags it
  computed: no new reader of untrusted bytes. What a machine hears under a
  tag of a listed key, the day before or after included, is told to that
  key's link as a guess (row "Told an address"); P10 is this rule with a
  repeated advertisement. An address whose key is not known yet, such as one
  in the settings, is called with the link rules until it shows a key, and
  is then told to that key's link. This is `Node::heard` and
  `Node::advertisement` in `crates/koi-certmesh/src/node.rs`; the daemon
  publishes and browses through `koi-compose`.
- **Handshake.** A call's TCP connect, and then its TLS handshake, may each
  take at most 3 seconds (`links::HANDSHAKE`) before the call counts as no
  answer. Both together stay below the door's 10 seconds, so a slow handshake
  cannot hold a door place for its whole time.

## 7. Messages on the peer port

Every message is `u8 kind, u32 length, payload`, big-endian. Each kind has a
row: the parts of a conversation it may appear in and the payload's length
limits. The reader checks the kind, the part and the length before it
allocates anything, and refuses anything else. A proof is read one frame at a
time and, when the reader holds a pin, checked from the pin as each frame
arrives (format 3.6). `crates/koi-certmesh/src/messages.rs` is the table; its
fuzz target is `messages`.

The parts are the **opening** (each side's first message), the **knock** (the
bounded exchange of evidence when either side does not accept), the
**recovery** (after a knock in which the caller sent recover and was not
accepted: the challenge, the caller's possession and what the member shows
it) and the **link** (a Joined link).

| Code | Kind | Parts | Payload | Length |
| --- | --- | --- | --- | --- |
| 1 | proof | knock, recovery, link | `u8 n` (1 to 255), then n times `u32 length, roster frame` (each at most 256 KiB) | 5 to 1 + 255 × 4 + 16 MiB |
| 2 | stamps | knock, link | `u16 n` (at most 2,048), then n times `u32 length, stamp frame` (each at most 5,391 bytes) | 2 to 2 + 2,048 × 5,395 |
| 3 | shown | knock, recovery | nothing: the end of one side's evidence | 0 |
| 4 | request | knock | a signed join request frame | 1 to 16 KiB |
| 5 | decide | knock | `u8` 0 or 1: whether the sender now accepts the other side | 1 |
| 6 | call | link | `u32 id`, then an operation in JSON | 4 to 4 + 64 KiB |
| 7 | answer | link | `u32 id`, then the answer in JSON | 4 to 4 + 1 MiB |
| 8 | addresses | link | `u16 n`, then n times `key id (32), u8 4 or 6, address (4 or 16), u16 port` | 2 to 2 + 1,024 × 51 |
| 9 | holds | link | presence: `u64 epoch, u64 number, roster hash (32), u8 answered, u16 n, n times u64 stamp time` | 51 to 51 + 1,024 × 8 |
| 10 | ask | link | `u8` 1 (roster) or 2 (stamps) | 1 |
| 11 | ask-addresses | link | `u16 n`, then n key ids (32 each) | 2 to 2 + 1,024 × 32 |
| 12 | open | opening | `u16 peer port, u8 accepts (0 or 1), u8 n (1 to 16), n times u16 version` | 4 to 4 + 32 |
| 13 | recover | knock | nothing: the caller asks to be challenged for a recovery-level key | 0 |
| 14 | challenge | recovery | `u8 n` (1 or 2), then n times `tag (32), u32 length, evidence` (each at most 1 + 255 × 4 + 16 MiB + 16) | 37 to 1 + 2 × (36 + evidence) |
| 15 | possession | recovery | `u8 index` (of the tag it matched), then an ML-DSA-65 signature (3,309) | 3,310 |
| 16 | kept | recovery | `u16 n` (at most 429), then n times `u64 adopted at (ms), u32 length, roster frame` (each at most 256 KiB) | 2 to 2 + 32 MiB |
| 17 | refuses | recovery | `u16 n` (at most 1,024), then n key ids (32 each) | 2 to 2 + 1,024 × 32 |

In **holds**, the epoch, number and hash are the sender's roster, and the
stamp times are each keeper's newest stamp, in the roster's order of keepers
(0 for none). `answered` is 1 when the sender's own last call to the other
side got an answer, or when it never called, and 0 when it did not (section
6). Any other byte is refused. A flag byte other than 0 or 1, a count that
disagrees with the length, an address family other than 4 or 6, or bytes
after the last item are refused as malformed.

In the recovery part (plan Phase 6) the member answers a caller that sent
recover with one challenge: for each recovery-level key its roster names, the
tag `SHA-256("koi-certmesh/recovery-tag/v1" 0 public key, binding)` and the
evidence, the epoch starts up to the first roster that names that key,
encrypted with AES-256-GCM under `SHA-256("koi-certmesh/recovery-evidence/v1"
0 public key, binding)` with the binding as associated data. The binding is
the TLS exporter `EXPORTER-koi-certmesh-recovery-v1` of this connection. Only
a caller that knows the key finds its tag and reads the evidence; it checks
that a roster the key signed is in it before it signs anything. Its
possession is the key's signature over `koi-certmesh/recovery-possession/v1`
0, the binding, the member's key id and the caller's. A member that verifies
it sends its proof, its kept rosters, the listed keys it refuses, then shown;
anything else ends the conversation. A kept roster is read one frame at a
time, like a proof. The fuzz target `recovery` reads challenges, evidence and
kept rosters.

The protocol version is 2, offered with the TLS protocol name `koi-roster/2`.
No mesh has run this protocol, so the `answered` byte was added to version 2
in place.

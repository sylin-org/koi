# Signed and confidential member messages

Koi authenticates the originating machine and its local service across arbitrary transports. A service can send one packet to several recipients through relays, then receive private replies. Applications choose their own discovery, transport and forwarding policy. Koi does not start a gossip listener or send packets for these calls.

## Grant a local service permission

Use the protected management API to issue a workload bearer on each participating machine. For example, an operator can POST this object to `/v1/workloads/tokens`.

```json
{"owner_prefix":"s2","network_scope":"lan","message_purposes":["query","reply"]}
```

Store the returned bearer privately. Use `Authorization: Bearer <token>` on calls to the local Koi API over a trusted local channel. Never put the token in a packet or key announcement. The token also has the ordinary workload rights described in [API.md](API.md). It can send and receive for each granted purpose. A service or purpose is 1–96 lowercase ASCII letters, digits, dots, underscores or hyphens. A grant can name up to 16 purposes. Network scope must be omitted, null or `lan`. Messaging requires the exact owner name. Existing grants, descendants, ambient roles and the operator bearer have no implicit messaging rights.

## Make and open packets

All five operations use JSON POST. See the [OpenAPI schemas](spec/openapi-v1.yaml) for the field types. Treat packets and signed public key announcements as opaque objects. Preserve all their fields when forwarding.

| Path under `/v1/messages/` | Request | Result |
| --- | --- | --- |
| `recipient` | Scope such as `{"service":"s2","purpose":"query"}` | Signed public recipient key for the local service, purpose, machine and roster |
| `sign` | Message | Signed clear packet. Anyone who sees the packet can read its payload. |
| `check` | Open request | Verified header and clear payload for a signed clear packet |
| `encrypt` | `{"message":message,"recipients":[cardB,cardC]}` | One signed confidential packet for exactly the listed machines |
| `decrypt` | Open request | Verified header and decrypted payload for a confidential packet |

A message has the following shape. Replace the audience placeholders with current 64-character machine key IDs. Encode the opaque application bytes as unpadded base64url.

```json
{
  "scope": {"service":"s2","purpose":"query"},
  "audience": ["<machine B>","<machine C>"],
  "correlation": "query-73",
  "ttl_ms": 30000,
  "payload": "AAH_gA"
}
```

1. B and C each call `recipient` for the query scope. A obtains the signed results through the application's directory or gossip transport. A also distributes its own card for the reply scope.
2. A calls `encrypt` with the message and exactly one signed card per audience member. Koi verifies each card before encrypting. For a clear announcement, A calls `sign` with the message alone.
3. A forwards the returned packet. Any relay can forward that same object without signing it again. A relay outside the audience cannot use Koi to open it.
4. B and C call `decrypt` with `scope` and `packet`. For a clear announcement they call `check`. The service supplies its expected scope from its own policy. It can also constrain `expected_sender`, `expected_correlation` and `expected_audience` (exact set). Never select a weaker protection mode from an unverified packet or on error.
5. Use only the successful response's `payload` and `header`. The header contains `origin` (sender machine ID, scope, mesh pin, roster hash, issue and expiry times in Unix milliseconds), sorted audience, protection, a random 128-bit message ID and correlation. The application enforces its sender policy and tracks accepted IDs per origin until expiry. Verification alone does not suppress replays.
6. Each responder encrypts a new message for A alone using its reply card, purpose `reply` and the verified correlation. A checks the reply against its outstanding query, allowed responders and singleton audience. A new message always has a new ID.

## Trust and limits

- The machine's ML-DSA-65 key signs typed packets and recipient announcements under separate labels. A member's Koi daemon and its operator are trusted to enforce local grants. This does not attest to specific application binaries. Revoking a local bearer blocks future calls. Already signed packets remain valid until expiry or a roster change.
- Confidential packets use [age 0.13 recipient encryption](https://docs.rs/age/0.13.0/age/struct.Encryptor.html) with age PQ recipients. Koi signs the header and ciphertext and checks the header again inside the encrypted content. Metadata, including audience and correlation, stays visible. Authorized recipients can share plaintext. There is no guarantee of forward secrecy within the lifetime of a recipient key.
- Each local service and purpose has an in-memory recipient key, up to 128 scopes per node. Private keys stay in Koi. Cards last five minutes. A daemon restart loses recipient keys, so refresh cards and create new packets. Old cards can still verify on a sender until expiry, but the restarted recipient cannot decrypt those packets.
- All participants need the same current, traffic-eligible roster. When the local roster changes, previous packets and cards fail verification even for members who remain. Wait for convergence and refresh cards. An offline node learns about changes through normal Certmesh synchronization.
- Each packet has 1–32 distinct audience members, up to 32 KiB of payload, a correlation of 1–128 visible ASCII characters and a TTL of 1–120,000 ms. Keep clocks synchronized. Issue times over five seconds ahead and expired packets are rejected. Group packets can exceed a UDP datagram. Use a carrier that fits or handles framing.
- Invalid input, unauthorized or expired grants, mismatched identities or scope, stale membership, failed verification, overload and unavailable Certmesh all fail closed. Limit forwarding and reassembly independently. Koi runs up to four concurrent message operations per process. Neither application delivery nor duplicate suppression is part of the API.

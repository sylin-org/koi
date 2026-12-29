# Certmesh 2.0 Document & Wire Format Specification

This document specifies the exact cryptographic primitives, canonical byte encodings, signed documents, recovery formats, and channel-bound transport handshakes implemented by `koi-roster` and `koi`. It replaces the historical v1 binary-frame draft so that an independent verifier can be implemented directly from this specification.

The executable test vectors corresponding to this document live in [`certmesh-vectors.json`](certmesh-vectors.json) and are verified on every test run by [`crates/koi-roster/tests/spec_vectors.rs`](../../crates/koi-roster/tests/spec_vectors.rs).

---

## 1. Cryptographic Primitives & Encodings

| Primitive | Specification | Wire / JSON Encoding |
| :--- | :--- | :--- |
| Signature algorithm | **ML-DSA-65** (FIPS 204, pure mode, empty context) via `aws-lc-rs` | Public key (`1,952` bytes) and signature (`3,309` bytes) encoded as unpadded URL-safe Base64 (`RFC 4648 §5`, `URL_SAFE_NO_PAD`). Seed is `32` bytes. |
| Hash | **SHA-256** (`32` bytes) | `64`-character lowercase hexadecimal ASCII string. |
| KDF | **HKDF-SHA256** (`RFC 5869`) | Raw bytes or `32`-byte ML-DSA-65 seed. |
| Slow KDF | **PBKDF2-HMAC-SHA256** (`600,000` iterations) | Used for 4-word join-request verification phrases and encrypted recovery QR cards. |
| AEAD | **AES-256-GCM** (`12`-byte nonce, `16`-byte tag) | Used for passphrase-encrypted recovery QR cards and host-sealed journals. |
| TOTP | **RFC 6238 / RFC 4226** (`HMAC-SHA1`, `6` digits, `30 s` period) | `20`-byte secret encoded as unpadded Base32 (`RFC 4648`). Accepts ±1 step skew with a strict monotonic replay watermark (`last_accepted_step`). |
| Web PKI | **ECDSA P-256 + SHA-256** X.509 v3 | Web Root CA (private key destroyed immediately after signing the sole Suffix Intermediate CA with X.509 Name Constraints `permittedSubtrees = DNS:<suffix>`), Machine Web Authority (`30` days), and Member Leaf (`15` days). |

---

## 2. Domain-Separation Labels

All domain-separated SHA-256 hashes compute `SHA-256(label ‖ data)`. All domain-separated ML-DSA-65 signatures sign `label ‖ payload`. Labels ending in `\0` include a literal `0x00` NUL byte.

| Purpose | Label Bytes | Input / Construction |
| :--- | :--- | :--- |
| `MachineKeyId` | `koi-certmesh/key-id/v1\0` | `SHA-256(label ‖ public_key_bytes[1952])` → 64 lowercase hex chars |
| Roster hash & space pin | `koi-certmesh/roster-hash/v1\0` | `SHA-256(label ‖ body_bytes)` → 64 lowercase hex chars. The **space pin** is the genesis roster hash. |
| Join request ID | `koi-certmesh/request-hash/v1\0` | `SHA-256(label ‖ canonical_request_bytes)` → 64 lowercase hex chars |
| Daily mDNS discovery tag | `koi-certmesh/mdns-tag/v1\0` | First `16` bytes (`32` lowercase hex chars) of `HMAC-SHA256(key = raw_pin[32], msg = label ‖ raw_key_id[32] ‖ u32_be(utc_day))` |
| Roster signature | `koi-certmesh/roster/v1\0` | `ML-DSA-65.Sign(signer, label ‖ body_bytes)` |
| Operator handover co-signature | `koi-certmesh/roster-new-operator/v1\0` | `ML-DSA-65.Sign(new_operator_key, label ‖ body_bytes)` on handover |
| New recovery co-signature | `koi-certmesh/roster-new-recovery/v1\0` | `ML-DSA-65.Sign(new_recovery_key, label ‖ body_bytes)` on recovery rotation |
| Keeper stamp signature | `koi-certmesh/stamp/v1\0` | `ML-DSA-65.Sign(keeper, label ‖ stamp_payload)` |
| Join request self-signature | `koi-certmesh/request/v1\0` | `ML-DSA-65.Sign(joiner, label ‖ canonical_request_bytes)` |
| Recovery key derivation | salt `koi-certmesh/words/v1`, info `koi-certmesh/recovery-key/v1` | `HKDF-SHA256` from 32-byte sheet entropy → 32-byte ML-DSA-65 seed |
| Invite secret expansion | salt `koi-certmesh/invite/v1`, info `id` / `mac` | `HKDF-SHA256` from 32-byte `InviteSecret` → 32-byte `invite_id` and 32-byte `mac_key` |
| Invite MAC tag | `koi-certmesh/invite-tag/v1\0` | `HMAC-SHA256(key = mac_key, msg = label ‖ canonical_request_bytes)` |
| Founding spot-check indices | `koi-certmesh/spot-check/v1\0` | `SHA-256(label ‖ pin_ascii)` rejection-sampled on `< 240` (`% 24`) for 3 sorted distinct indices |
| 4-word request phrase | salt `koi-certmesh/phrase/v1` | `PBKDF2-HMAC-SHA256(600_000, salt, raw_request_id[32])` → `8` bytes → four 11-bit wordlist indices |
| Recovery QR card AAD | `koi-recovery/v1-enc` | AES-256-GCM Additional Authenticated Data |
| Peer link auth (`koi-peer/2`) | `koi-certmesh/link-auth/v2\0` | Signed over role, both nonces, recipient key ID, TLS exporter, `control_only`, `accepts_peer` |
| Member route proof (`koi-mesh/2`) | `koi-certmesh/protected-route/v1\0` | Signed over JSON tuple `(role, roster_hash, caller, target, route, generation[16], exporter[32])` |
| Operator approval proposal digest | `koi-operator-approval-v1` | `SHA-256(JSON(["koi-operator-approval-v1", roster_hash, review]))` |

---

## 3. Signed Roster (`SignedRoster` & `RosterBody`)

### 3.1 Verify-Bytes-Never-Reencode Rule

A `SignedRoster` carries:
- `body_bytes` carries the original UTF-8 JSON octets in padded standard base64. Hashes and signatures cover decoded bytes.
- The receiver parses `body` from those bytes. Senders omit the redundant object. Legacy journals with a byte array and object remain readable only when both agree.
- `hash`: lowercase hex `SHA-256("koi-certmesh/roster-hash/v1\0" ‖ body_bytes)`.
- `signer_key_id`: 64-char hex `MachineKeyId` of the signing key.
- `signature`: base64url ML-DSA-65 signature over `"koi-certmesh/roster/v1\0" ‖ body_bytes`.
- `new_recovery_signature` *(optional)*: base64url ML-DSA-65 signature over `"koi-certmesh/roster-new-recovery/v1\0" ‖ body_bytes` by the newly named recovery key whenever `recovery_key_id` changes.
- `new_operator_signature` is present only for an intra-epoch operator rotation. It covers `"koi-certmesh/roster-new-operator/v1\0" || body_bytes` under the newly named operator key.

A verifier **must**:
1. Compute `roster_hash(body_bytes)` and require equality with `hash` (`HashMismatch`).
2. Parse `body_bytes` as `RosterBody` and require exact structural equality with `body` (`BodyBytesMismatch`). Never re-encode `body` to verify a signature.
3. Enforce structural bounds on `body`:
   - `members.len() <= 256` (`MAX_MEMBERS`), `removed_keys.len() <= 512` (`MAX_REMOVALS`), `restored_keys.len() <= 256`.
   - `space_name` trimmed non-empty (`<= 255` bytes); `suffix` trimmed non-empty (`<= 253` bytes).
   - `stamp_window_secs` in `3,600..=604,800` (1 hour to 7 days; default `86,400`).
   - Optional `web_root_sha256` must be 64 lowercase hex characters; optional `prev_hash` and all key IDs must be valid 64-char hex.
   - All public keys (`recovery_public_key`, `operator_public_key`, every `member.public_key`) must be exactly `1,952` bytes and match their paired `*_key_id`.
   - Member `key_id` values are unique; member `name` values are `1..=255` bytes, trimmed non-empty, and unique ASCII case-insensitively.
   - Each member has at most 3 unique duties (`keeper`, `guest_issuer`, `lan_names`); at most one member may hold `guest_issuer`.
   - `removed_keys` has no duplicates and is disjoint from listed `members`; `restored_keys` has no duplicates and every entry must be listed in `members`.

### 3.2 Transition & Ordering Rules

- **Genesis (`epoch == 0`, `prev_hash == None`):** `removed_keys` and `restored_keys` must be empty; `new_recovery_signature` must be absent; signed by `body.recovery_key_id`. Its `hash` defines the immutable `SpacePin`.
- Intra-epoch revisions use the current operator signature and a number in `(anchor.number, anchor.number + 2^32]`. Recovery authority, suffix and web root commitment remain unchanged. Restorations and recovery co-signatures are forbidden. Changing the operator requires the new operator co-signature. A retired operator cannot be reinstated within that epoch.
- **Epoch start (`next.epoch == anchor.epoch + 1`):** `next.number` in `(anchor.number, anchor.number + 2^32]`; signed by `anchor.recovery_key_id`. If `web_root_sha256` was present in `anchor`, it may not be removed. If `recovery_key_id` or `recovery_public_key` changes, `new_recovery_signature` is mandatory and must verify under `next.recovery_public_key`; adopting it sets a sticky **checkpoint** to `next.hash` and adds `anchor.recovery_key_id` to `retired_recovery_keys`. Future epochs cannot reinstate retired recovery keys.
- **Total order:** Rosters compare by `(epoch, number, Reverse(hash))`. At identical `(epoch, number)`, the lexicographically **lowest** hex `hash` wins. A node never moves backwards.
- **Sticky removals:** A key added to `removed_keys` is remembered up to `MAX_REMOVALS = 512`. Re-listing a remembered removed key intra-epoch leaves it refused (`refused_listed`); only an epoch-starting recovery roster naming it in `restored_keys` clears the removal.
- A proof contains 1–255 rosters in order, starting with genesis, then each epoch start, every operator handover in the current epoch and the latest revision if distinct. The adopted handovers must form a prefix of subsequent proofs for the epoch. A new recovery epoch discards those handovers and starts at `anchor.number + 1`, even after the operator exhausted its range.

---

## 4. Keeper Freshness Stamp (`SignedStamp`)

A `SignedStamp` contains `roster_hash` (64-char hex), `keeper_key_id` (64-char hex), `stamped_at_ms` (`u64`), and `signature` (base64url ML-DSA-65).

The binary signing payload is:
```text
roster_hash_ascii || 0x00 || keeper_key_id_ascii || u64_be(stamped_at_ms)
```
signed with label `koi-certmesh/stamp/v1\0`.

A node accepts a stamp only if:
- `stamped_at_ms <= now_ms + 300_000` (`CLOCK_TOLERANCE_MS`, 5 minutes).
- `roster_hash` matches the currently held roster hash.
- `keeper_key_id` is an active (listed and not removed) member holding `Duty::Keeper`.
- `signature` verifies under that member's ML-DSA-65 public key.

Freshness is `Unbounded` when zero active keepers exist; otherwise `valid_until_ms = max(roster.signed_at_ms, latest_valid_stamp_ms) + stamp_window_secs * 1000`.

---

## 5. Join Tokens & Join Requests

### 5.1 Join String (`koi-join:v1:<base64url>`)

Encodes UTF-8 JSON `{ "pin", "checkpoint"?, "keeper_hints"?, "invite"? }` with `URL_SAFE_NO_PAD`, prefixed by `koi-join:v1:`. `pin` and optional `checkpoint` must decode as 32-byte hex hashes. `invite` is a 32-byte base64url `InviteSecret` that **never crosses the wire**.

### 5.2 Canonical `JoinRequest` Body

The canonical binary body hashed for `request_id`, self-signed with `koi-certmesh/request/v1\0`, and MACed with `koi-certmesh/invite-tag/v1\0` is:

```text
len32(pin_hex_ascii)
len32(requested_name_utf8)
len32(machine_key_id_hex_ascii)
public_key_bytes[1952]
if address_hint is Some(addr):  0x01 || len32(addr_utf8)
if address_hint is None:        0x00
u64_be(created_at_ms)
```
where `len32(x) = u32_be(x.len()) || x`.

- `request_id = hex(SHA-256("koi-certmesh/request-hash/v1\0" ‖ body))`
- `self_signature = ML-DSA-65.Sign(machine_key, "koi-certmesh/request/v1\0" ‖ body)`
- `invite_mac` *(optional)*: `{ invite_id: hex(HKDF(salt="koi-certmesh/invite/v1", ikm=secret, info="id")[32]), tag: hex(HMAC-SHA256(key=HKDF(..., info="mac")[32], "koi-certmesh/invite-tag/v1\0" ‖ body)) }`, verified in constant time.

---

## 6. Recovery Sheets & Recovery QR Cards

- **24-word sheet:** 256-bit entropy `E[32]` plus checksum byte `SHA-256(E)[0]` yields 264 bits split big-endian into 24 × 11-bit indices into the sorted 2,048-word lowercase English list in `crates/koi-roster/src/words.rs`.
- **Plain vault token:** `koi-recovery:v1:` followed by `URL_SAFE_NO_PAD(E[32])`.
- **Encrypted QR card:** `koi-recovery:v1-enc:` followed by `URL_SAFE_NO_PAD(blob)` where `blob` is `77` bytes:
  ```text
  u8   version     (0x02 => 600,000 PBKDF2-HMAC-SHA256 iterations;
                    0x01 legacy read-only => 210,000 iterations)
  [16] salt
  [12] nonce
  [48] AES-256-GCM(key, nonce, aad="koi-recovery/v1-enc", plaintext=E[32])
  ```
  Passphrases must be at least 8 Unicode scalar values when encoding v2 tokens.

---

## 7. Channel-Bound Transport Handshakes

### 7.1 Certmesh Peer Link (`koi-peer/2`, TCP `5642`)

1. Peers establish **TLS 1.3** (`ALPN = "koi-peer/2"`, SNI `"peer.invalid"`, resumption disabled, ephemeral self-signed P-256 cert; trust comes solely from the ML-DSA-65 roster proof).
2. Both sides export `32` bytes via RFC 8446 exporter label `"koi-peer-v2-channel-binding"` (no context).
3. Frames use `u32_be(len) || json_bytes` with a 256 KiB limit before authentication and for ordinary traffic. The store preflights the compact JSON proof array against `8 × MAX_MEMBERS × 4096` bytes (8 MiB) before adoption. Authenticated proof frames allow another 64 KiB for the envelope, stamp or preparation credentials.
4. Peers exchange `Hello { version: 3, key_id, public_key, nonce_b64 }` (32-byte nonces), then `Auth` carrying ML-DSA-65 signatures over:
   ```text
   "koi-certmesh/link-auth/v2\0"
   || role_byte (1 = Client, 2 = Server)
   || client_nonce[32]
   || server_nonce[32]
   || recipient_key_id_hex_ascii[64]
   || tls_exporter[32]
   || u8(control_only)
   || u8(accepts_peer)
   ```

#### Live links

After three missed 30-second keepalives the receiver closes the idle socket and backs off in Calling. Stale or clock-skewed members close active links and resume dialing when fresh. Only explicit refusal contributes to RefusedByPeers.

A `route_gossip` frame replaces the sender's advertisements. An empty list withdraws them. Each entry carries `prefix`, `port`, `protocol`, `alpn_h2` and `ready`. The receiver keeps at most 64 per peer and derives the machine and address from authenticated membership and the live socket. The HTTPS coordinator accepts ready HTTPS entries for joined machines and drops them when the link ends.

#### Operator handover over authenticated control connections

Upgrade peers together. The peer handshake uses version 3 over ALPN `koi-peer/2`, so older version 2 peers fail fast with `UnsupportedVersion(2)` instead of misparsing the compact envelope or handover messages.

1. `operator_prepare` carries the current proof chain, optional keeper web bundle and an operator signature over `"koi-certmesh/operator-prepare/v1\0" || UTF8(hash + ":" + sender_id + ":" + target_id)`. IDs and hashes use lowercase hex.
2. The target journals a fresh key locally. `operator_prepared` returns a proposal with `base`, `signed_at_ms`, `public_key` and the new operator signature. The source checks that the proposal is within five minutes of its local clock. Both sides draft from the same base, increment number, set previous hash and signing time, clear restorations and substitute the new operator public key and ID.
3. The source signs and journals the handover with its old key removed, then sends `link_roster`. The target activates its staged key upon verified adoption and replies `operator_committed`. Ordinary proof sync can complete activation if the control exchange breaks.
4. For a return, the original delegator stages a new key and sends the proposal in `operator_reclaim`. The current holder checks delegation and local approval policy before committing and replying with `link_roster`. No operator private key crosses the channel.

### 7.2 Automatic Member Calls (`koi-mesh/2`, TCP `443` + Local `KOI/2` IPC)

1. The calling daemon opens TLS 1.3 to the target's `:443` front door with `ALPN = "koi-mesh/2"` and SNI `<service>.<target-machine>.<suffix>`, validating the target leaf certificate against the space's Web Root CA.
2. Both sides export `32` bytes via RFC 8446 exporter label `"EXPORTER-Channel-Binding"` with empty context (`Some(&[])`).
3. The caller sends its 64-byte ASCII `MachineKeyId`. The target replies with a random `16`-byte `generation` and a `3,309`-byte ML-DSA-65 proof; the caller verifies and replies with its own `3,309`-byte ML-DSA-65 proof; the target sends `0x01` on acceptance.
4. Each proof signs `"koi-certmesh/protected-route/v1\0" || JSON([role, roster_hash, caller_key_id, target_key_id, route_fqdn, generation_bytes, exporter_bytes])` where `role` is `"viewer"` (caller) or `"target"` (target).
5. On the local host, the daemon passes the verified caller identity to the member app over the OS-protected IPC socket (`/var/run/koi-mesh.sock` on Unix, `\\.\pipe\koi-mesh-v1` on Windows) using the single-line `KOI/2` preface protocol specified in [`docs/spec/conformance/member.json`](conformance/member.json).

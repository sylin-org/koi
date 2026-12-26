# Koi Security & Cryptography Features

Use `koi cert posture` to inspect the running daemon. Check the machine’s Web Root and DNS with `koi doctor`. An elevated [`koi doctor --fix`](GUIDE.md#repair-system-trust-and-dns) asks the local Operator API to reconcile the active space and report the result.

This guide covers the Koi 2.2 development checkout. See [security policy](../SECURITY.md) and the [threat model](spec/threat-model.md) for trust boundaries and incident response.

## Workload credentials and key storage

`koi auth token create --owner worker --ttl 3600` prints a scoped API bearer once. Protect the output. A grant can restrict both owner and network scope. Set `koi serve --strict-workload-tokens` to require authentication on Workload API listeners and `--require-token` to protect the loopback Operator API. A workload bearer on either listener grants Workload access only. See the [token lifecycle](API.md#scoped-workload-tokens).

`koi auth mint worker --aud api` issues a separate ES256 JWT-SVID. Its default lifetime is 300 seconds, bounded to 30–900 seconds. A Workload caller must have a scoped grant and request its own name or a colon-delimited descendant. Verify the issuer, expected audience, signature and time bounds against a trusted JWKS endpoint. The [SDK verifier](../crates/koi-wire/README.md#verify-a-jwt-svid) uses a configured client and issuer.

The `certmesh` modules own JWT signing, ACME validation and OpenSSH signing. With a data directory, `jwt_svid.json` retains signing material and `acme_state.json` retains accounts, orders and renewal information. ACME nonces are single-use and expire on restart. The kernel stores grant metadata and SHA-256 digests in `workload_tokens.json`. Protect the directory and backups. Ephemeral mode loses these records at shutdown.

`koi logs --follow` reads the local rotating NDJSON log. Koi redacts recognized secret fields and bearer strings. Keep credentials out of free-form messages, command history and issue reports.

## 1. Post-Quantum Cryptography & Zero-Downgrade Transport

Koi protects private networks against both active on-path attackers and "Harvest Now, Decrypt Later" (HNDL) traffic capture using NIST-standardized post-quantum primitives via `aws-lc-rs`:

| Layer | Algorithm / Protocol | Standard | Policy |
| :--- | :--- | :--- | :--- |
| **Machine & roster identity** | `ML-DSA-65` | NIST FIPS 204 | Mandatory for every node identity, signed roster, join request, keeper stamp, and peer link proof. |
| **Koi-to-Koi peer links (`koi-peer/2`)** | TLS 1.3 + `X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` | NIST FIPS 203 / RFC 10024 | **PQ-only (zero classical downgrade).** Classical-only clients are rejected during the handshake. |
| **Authenticated member mesh (`koi-mesh/2`)** | TLS 1.3 + hybrid ML-KEM + exporter-bound `ML-DSA-65` mutual proof | FIPS 203 + FIPS 204 | **PQ-only (zero classical downgrade)** with live roster re-verification and immediate cancel on removal. |
| **Local HTTPS front door (`:443`)** | TLS 1.3 preferring `X25519MLKEM768` with classical fallback | FIPS 203 + TLS 1.3 | **Instant PQ wrapper for legacy apps:** modern browsers and tools get hybrid ML-KEM automatically; older LAN devices still connect without breakage. |
| **Record encryption & hashing** | `AES-256-GCM`, `SHA-256`, `HKDF-SHA256`, `HMAC-SHA256` | NIST SP 800-38D / RFC 5869 | Used across TLS 1.3, sealed journals, recovery cards, domain-separated hashes, and daily mDNS tags. |

### Zero-drop certificate rotation & dual-stack readiness

`TlsFrontDoor` uses an atomic in-memory `ResolvesServerCert` resolver. When a 30-day leaf or machine authority rotates, Koi swaps the active `CertifiedKey` without closing the `:443` listener or dropping active HTTPS, HTTP/2, or WebSocket streams. The resolver also supports an optional post-quantum signing chain slot so Koi can serve browser-compatible `ECDSA-P256` and future `ML-DSA` (RFC 9881) leaf certificates simultaneously based on each client's TLS `signature_algorithms` advertisement.

### Live PQ visibility

- **CLI route check:** `koi explain --check https://<app>.<machine>.internal` reports the exact negotiated TLS key-exchange group (for example, `post-quantum X25519MLKEM768`).
- **Passive telemetry:** Every accepted HTTPS handshake increments `koi_tls_handshakes_total{kx="post_quantum"}` or `koi_tls_handshakes_total{kx="classical"}` on `GET /metrics` and in `GET /v1/status` (`counters.tls_handshakes_pq` / `counters.tls_handshakes_classical`), letting operators see which legacy clients have not yet upgraded without inspecting payloads.

---

## 2. Live Cryptographic Posture & CycloneDX 1.6 CBOM

Auditors and automation can inspect a running daemon's live cryptographic inventory at any time without exposing private keys, bearer tokens, or peer IP addresses:

- **`GET /v1/crypto/posture`** (Operator & Pond read-only): Returns a structured JSON summary of `quantum_ready`, peer `pq_only` policy, local HTTPS PQ vs. classical handshake ratio, SSH CA metadata, recovery root algorithm agility, hardware custody capabilities, and fleet version/link counts.
- **`GET /v1/crypto/cbom`** (Operator & Pond read-only): Exports a live **CycloneDX 1.6 Cryptography Bill of Materials (CBOM)** (`application/vnd.cyclonedx+json; version=1.6`) enumerating every active cryptographic asset (`ML-DSA-65`, `X25519MLKEM768`, `AES-256-GCM`, `SHA-256`, `ECDSA-P256`, `Ed25519`), OIDs, NIST security levels, and live handshake telemetry.
- **Night-Garden Web UI:** **Status** surfaces a calm plain-English post-quantum readiness indicator, and **Network → Quantum & CBOM** provides the full breakdown plus a one-click **Download CBOM** button (`koi-cbom.cdx.json`).

---

## 3. Name-Constrained Private PKI, Revocation, ACME v2/ARI & OpenSSH CA

### Name-constrained Web PKI & SPIFFE workload identities

- At space founding, Koi generates an `ECDSA-P256` Web Root CA and immediately signs a `pathlen:1` Suffix Intermediate CA carrying **X.509 Name Constraints** (`Permitted: .<suffix>, <suffix>`, default `.internal`). The root private key is discarded immediately. The Suffix Intermediate CA cannot validly sign certificates for public internet domains.
- Keepers issue 30-day per-machine authorities (`MachineWebAuthority`) constrained to `<machine>.<suffix>` (`pathlen:0`).
- Issued leaf certificates carry a `spiffe://<suffix>/machine/<machine>` URI Subject Alternative Name (SAN) alongside their DNS SANs for SPIFFE-aware services.

### Roster-backed CRL & OCSP endpoints

- **`GET /v1/certmesh/crl`** (`application/x-pem-file`) and **`GET /v1/certmesh/crl.der`** (`application/pkix-crl`): Deterministic X.509 v2 Certificate Revocation Lists generated from the local signed roster's `removed_keys`.
- **`GET /v1/certmesh/ocsp/{serial}`**: Roster-backed revocation status (`good` or `revoked`) for deterministic CRL serials or `MachineKeyId`s.

### Embedded loopback ACME v2 (RFC 8555) with RFC 9773 ARI & short-lived leaves

For a server that accepts PEM files, run [`koi cert sync api --out ./certs`](GUIDE.md#keep-a-certificate-current) to keep its key and chain current. Use `koi cert issue` for a fresh pair on demand. Only trusted operators should set the shell reload command. It runs with the sync process’s privileges. Use `--short-lived` for the seven-day profile. For clients, `koi trust bundle` combines system trust with the Koi Web Root. See [runtime trust settings](LOCAL-DEV.md#keep-public-and-private-https-working).

Local services, reverse proxies, and containers on the host can request automated certificates from Koi's loopback-only (`Role::Operator`) ACME v2 server under `/v1/acme/*`:

- Verifies ES256 and EdDSA JWS requests with single-use replay-nonce protection.
- Enforces strict `<machine>.<suffix>` domain constraints on every PKCS#10 CSR.
- Advertises two profiles in `/v1/acme/directory`: **`classic`** (30-day leaf) and **`shortlived`** (7-day leaf).
- Implements **RFC 9773 ACME Renewal Information (ARI)** at `GET /v1/acme/renewalInfo/{cert_id}` (`Retry-After: 21600`): suggests normal renewal at two-thirds of the certificate lifetime and immediately pulls the renewal window forward to *now* when the saved space suffix or machine name differs from the current identity. The client also checks the chain against the current Web Root.

### Pure-Rust OpenSSH Ed25519 Certificate Authority

Use `koi ssh cert --user deploy --pubkey ./id_ed25519.pub --ttl 8h --out ./id_ed25519-cert.pub` to request a user certificate from the local Operator API. Send only a public key.

Koi embeds a pure-Rust OpenSSH Certificate Authority (`ssh-ed25519-cert-v01@openssh.com`) with zero `ssh-keygen` subprocesses:

- **`GET /v1/certmesh/ssh/ca`**: Public CA key for `TrustedUserCAKeys` and `@cert-authority` lines.
- **`POST /v1/certmesh/ssh/host-cert`** (`Role::Operator`): Issues host certificates scoped to machine hostnames.
- **`POST /v1/certmesh/ssh/user-cert`** (`Role::Operator`): Issues short-lived user certificates bounded to a maximum 24-hour TTL.

---

### Windows member pipe

Before `koi call`, `koi tunnel` or a listener registration sends a preface, the default `koi-wire` client checks the connected pipe's server PID and session. It requires session zero, the LocalSystem SID and the installed `C:\Program Files\Koi\koi.exe` image. It checks that the process predates the connection and still runs. One verified process handle can serve repeated opens for up to 30 seconds. A changed PID, failed query or exited process invalidates the cache. No PowerShell or WMI subprocess runs on this path.

## 4. Authenticated L4 Mesh, Signed Tags & Multi-Keeper Governance

- **Zero-sidecar authenticated L4 TCP mesh:** Alongside HTTP/HTTPS reverse proxying (`koi map`), Koi authenticates machine-to-machine TCP tunnels over `koi-mesh/2` (mandatory hybrid ML-KEM + exporter-bound `ML-DSA-65` proof against a fresh signed roster) and local OS-protected IPC (`KOI/2`).
- **Signed roster tags & `MeshAclPolicy`:** Operators can attach signed capability tags to members in the canonical roster and enforce local deny-precedence ACL rules before accepting member connections.
- **M-of-N keeper quorum:** High-assurance spaces can require `M` distinct keepers to co-sign governance proposals (`QuorumProposal` / `KeeperCosignature`) in `koi-roster`.
- **Proposal-bound operator TOTP & FIDO2/SSHSIG hardware co-signatures:** Optional RFC 6238 authenticator approval binds each six-digit code to `SHA-256("koi-operator-approval-v1" || roster_hash || review)` under the signing lock, with strict replay watermarks and failure rate limiting. For true cryptographic hardware approval, `koi-roster` and `POST /v1/certmesh/approval/verify-sshsig` verify OpenSSH `SSHSIG` v1 signatures (`ssh-ed25519` and FIDO2 `sk-ssh-ed25519@openssh.com` enforcing the physical user-presence touch bit `0x01`) over `<roster_hash>:<proposal_hash>`.
- **SPIFFE JWT-SVIDs & standard JWKS:** Workloads and local tools can mint short-lived (30–900 seconds) `ES256` SPIFFE JWT-SVIDs (`sub: spiffe://<suffix>/machine/<machine>[/workload/<name>]`) via `POST /v1/identity/jwt-svid` and verify them anywhere using standard `GET /.well-known/jwks.json` (`GET /v1/identity/jwks`).
- **Least-privilege non-root Linux service option & unicast peer bootstrap:** `koi install --machine --service-user koi` previews a non-root systemd unit (`User=koi`, `CAP_NET_BIND_SERVICE`, `--no-auto-system-trust`), and `koi peer add <ip[:5642]>` dials routed/VLAN/WireGuard/Tailscale peers directly over PQ-only `koi-peer/2` without L2 mDNS.
- **Offline algorithm-agile 24-word recovery:** Founding generates one 24-word checksummed recovery sheet (and optional passphrase-encrypted Recovery QR Card using `PBKDF2-HMAC-SHA256` at 600,000 iterations + `AES-256-GCM`). Using domain-separated `HKDF-SHA256`, the exact same 24 words deterministically derive both the active `ML-DSA-65` recovery keypair and an independent 32-byte non-lattice backup seed (reserved for hash-based `SLH-DSA` / FIPS 205 agility) with zero extra human recovery steps.

---

## 5. Encrypted Local DNS (DoH / DoT), Custody & Memory Hardening

- **Encrypted DNS:** Beyond loopback split-DNS (`:53`), Koi serves **RFC 8484 DNS-over-HTTPS** (`GET`/`POST /dns-query`) and **RFC 7858 DNS-over-TLS** backed directly by its local `DnsZone`. When HTTPS and a LAN IP are active, `GET /v1/certmesh/apple-profile` embeds a scoped `com.apple.dnsSettings.managed` DoH payload alongside the public Web Root CA so iOS and macOS devices resolve `.<suffix>` cleanly without manual router edits.
- **Hardened installation profile (`--hardened`):** Combines a per-start rotating 256-bit Operator bearer token (`--require-token`) with OS-backed journal sealing (`--seal-keys`: Windows DPAPI `CurrentUser` as `SYSTEM`, Linux host-bound `systemd-creds` / `LoadCredentialEncrypted`, AES-256-GCM with fresh 96-bit nonces and filename AAD) plus non-relaxed onboarding. Read-only hardware custody probing (`platform::custody`) reports TPM / Secure Enclave / OS-sealing posture without touching private key material.
- **Memory & process hardening:**
  - `#![forbid(unsafe_code)]` and `clippy::unwrap_used = "deny"` across all four workspace crates (`koi`, `koi-wire`, `koi-roster`, `koi-k8s`), with pure-Rust `saphyr` YAML parsing and `cargo-deny` bans on `unsafe-libyaml` and `openssl-sys`.
  - Secret buffers zeroized on drop (`Zeroizing` + recursive JSON scratch wipe).
  - Core dumps disabled unconditionally (`RLIMIT_CORE = 0`, `LimitCORE=0`, `NoNewPrivileges=yes`, systemd sandboxing, macOS `Core = 0`, Windows WER exclusion).
  - Embedded web UI hardened with strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'`, zero `'unsafe-inline'`), native ES modules, and in-memory-only bearer handling.
  - Deterministic `SOURCE_DATE_EPOCH` release archives with offline OpenSSH `CHECKSUMS.txt.sig` verification and GitHub SLSA Build Level 3 provenance attestations.

---

## 6. Quick Verification Commands

Verify live post-quantum posture, route key exchange, and CBOM export against a running local daemon:

```bash
# Check daemon version, key sealing status, and live counters
koi status

# Run built-in local & fleet diagnostics (trust, DNS, peers, PQ posture)
koi doctor

# Generate zero-TOFU OpenSSH client config & CA known_hosts line
koi ssh config
koi ssh config --known-hosts-ca

# Dial a unicast peer across routed subnets / WireGuard without mDNS
koi peer add 10.8.0.5:5642

# Actively verify DNS, TCP, TLS (including negotiated PQ KX group), and HTTP on a route
koi explain --check https://koi.lab.internal

# Inspect live cryptographic posture JSON & JWKS
curl -fsS http://127.0.0.1:5641/v1/crypto/posture
curl -fsS http://127.0.0.1:5641/.well-known/jwks.json

# Download a live CycloneDX 1.6 CBOM
curl -fsS http://127.0.0.1:5641/v1/crypto/cbom -o koi-cbom.cdx.json

# Scrape OpenMetrics PQ vs. classical TLS handshake counters or Prometheus HTTP SD
curl -fsS http://127.0.0.1:5641/metrics
curl -fsS http://127.0.0.1:5641/v1/sd/prometheus
```

# `koi-roster`

Pure sans-I/O ADR-048 Certmesh cryptography, signed roster ledger, 4-state peer link machine, 24-word recovery mnemonic, and RFC 6238 proposal-bound TOTP core.

- Published on crates.io as `koi-roster` (part of the [Koi](https://github.com/sylin-org/koi) workspace).
- Rust: `1.92+` (Edition 2024), `#![forbid(unsafe_code)]`.
- Runtime isolation: zero `tokio`, zero sockets, zero filesystem access. Every transition is a pure function of `(State, Event, Now)` verified by deterministic unit, vector, and property-based test suites.

## Modules

- `crypto`: FIPS 204 ML-DSA-65 keypairs, domain-separated signatures, and SHA-256 key IDs (`aws-lc-rs`).
- `roster`: Canonical `SignedRoster`, `SignedStamp`, `MeshStore` validation, keeper duties, operator transfers, and epoch recovery.
- `join`: Canonical length-prefixed `JoinRequest`, invite secrets/MACs, and `JoinString` encoding.
- `link`: 4-state peer link machine (`Unknown`, `Observed`, `Candidate`, `Joined`) with bounded eviction.
- `words` & `recovery_card`: Checksummed 24-word recovery sheet and encrypted/plain recovery QR token encoding.
- `totp`: RFC 6238 TOTP verification and proposal-bound operator approval challenges.
- `sshsig`: Pure-Rust OpenSSH `SSHSIG` v1 verifier (`ssh-ed25519` and FIDO2 `sk-ssh-ed25519@openssh.com`).

See [docs/spec/certmesh-format.md](../../docs/spec/certmesh-format.md), [docs/spec/certmesh-links.md](../../docs/spec/certmesh-links.md), and [docs/spec/certmesh-vectors.json](../../docs/spec/certmesh-vectors.json) for the wire specification and test vectors.

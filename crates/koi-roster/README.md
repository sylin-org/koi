# `koi-roster`

Pure sans-I/O ADR-048 Certmesh cryptography, signed roster ledger, 4-state peer link machine, 24-word recovery mnemonic, and RFC 6238 proposal-bound TOTP core.

- Workspace version: `2.0.0-rc.1` (`publish = false`; consumed as a workspace/git dependency).
- Rust: `1.92+` (Edition 2024), `#![forbid(unsafe_code)]`.
- Runtime isolation: zero `tokio`, zero sockets, zero filesystem access. Every transition is a pure function of `(State, Event, Now)` verified by deterministic unit, vector, and property-based test suites.

## Modules

- `crypto`: FIPS 204 ML-DSA-65 keypairs, domain-separated signatures, and SHA-256 key IDs (`aws-lc-rs`).
- `roster`: Canonical `SignedRoster`, `SignedStamp`, `MeshStore` validation, keeper duties, operator transfers, and epoch recovery.
- `join`: Canonical length-prefixed `JoinRequest`, invite secrets/MACs, and `JoinString` encoding.
- `link`: 4-state peer link machine (`Unknown`, `Observed`, `Candidate`, `Joined`) with bounded eviction.
- `words` & `recovery_card`: Checksummed 24-word recovery sheet and encrypted/plain recovery QR token encoding.
- `totp`: RFC 6238 TOTP verification and proposal-bound operator approval challenges.

See [docs/spec/certmesh-format.md](../../docs/spec/certmesh-format.md), [docs/spec/certmesh-links.md](../../docs/spec/certmesh-links.md), and [docs/spec/certmesh-vectors.json](../../docs/spec/certmesh-vectors.json) for the wire specification and test vectors.

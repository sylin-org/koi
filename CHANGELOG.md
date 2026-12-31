# Koi 2.3.6

- Share a live OS hostname across HTTP announcements and Certmesh reconciliation. Linux observes native changes through procfs where available. All platforms retain a periodic check.
- Local operators can send `POST /v1/machine/invalidate` with `{"kind":"hostname"}` to request a reread. Koi coalesces hints and reads the value from the OS. A `202` response acknowledges the hint. Membership and naming policy still apply.
- Preserve service and endpoint IDs for proxied routes while HTTP and HTTPS listeners are still starting.
- When upgrading from 2.3.4 or earlier, review the LAN HTTP default and daemon-first upgrade order in the 2.3.5 notes below.

# Koi 2.3.5

**Upgrade the daemon first.** The updated Kubernetes bridge, `koi run` and `OfferSession` use the new atomic observation API. Retire legacy publishers before switching a live owner. Preserve the complete state directory, including the identity receipt. See the [upgrade notes](docs/analysis/invariant-enforcement.md).

- Publish mapped applications over LAN HTTP by default and add HTTPS when Certmesh is active. Use `secure` to require HTTPS or `as-is` to advertise the existing HTTP listener over mDNS. Existing mappings also adopt the new default.
- Separate member connection setup, proof, admission and relay. A rejected TCP_NODELAY request now leaves the connected socket usable. Authentication checks and deadlines are unchanged.
- Register Windows service tasks at normal priority to prevent starvation during busy builds. Reapply the standard installation to update an existing task.
- Add signed and confidential [member messages](docs/MESSAGES.md) for individual recipients and groups, with explicit service grants and original-sender verification through relays.
- Bind readiness to the active endpoint generation, expire abandoned observations and stop stale writers and revoked sessions. Improve recovery after certificate changes and interrupted state updates.
- Add optional [Windows OpenSSH alias tracking](packaging/windows/README.md) for verified fleet identities. Host pins and client keys stay fixed through renames.

# Koi 2.3.4

- Add automatic, native, hosts-only and disabled OS DNS policies. Unix machine services now use loopback port 5354. Windows keeps port 53 and NRPT plus ephemeral hosts by default.
- Withdraw unproven peer names, clean managed hosts entries on shutdown and startup, and use durable receipts for offline removal. Keep hostname tracking active without mDNS.
- Keep the DNS records table and DoH current without a UDP or TCP listener. Support native delegation on resolved, NixOS, macOS and FreeBSD.
- Retire obsolete resolved rules when falling back and allow diagnostics and authenticated member calls on joined, address-proven gossip routes without mDNS metadata.

# Koi 2.3.3

- Use the active package executable for machine installations on immutable Linux, including Bluefin. Preserve writable standalone destinations and reject conflicting installations.

# Koi 2.3.2

- Ship both programs for FreeBSD 15 amd64 with release checksums, SBOM and npm launcher support.
- Use one static musl build per Linux architecture across standalone archives, npm and native packages. Linux archive selection no longer depends on libc.

# Koi 2.2.1

**Released 2026-12-27.** Automated main-driven GitHub, crates.io, and npm OIDC release pipeline, enriched `@sylin-org/koi` package documentation and metadata, and workspace hygiene cleanup.

## Highlights

- **Automated release publication:** Main-driven GitHub Releases, crates.io publication with sparse-index propagation waits, and OIDC-trusted `@sylin-org/koi` npm publication with dist-tag rollback guards.
- **Package documentation & metadata:** Enriched `@sylin-org/koi` npm README covering the four intent groups, companion environment contract, MCP stdio config, and Node/TypeScript `KoiClient`; refreshed `koi-roster` crate documentation.
- **Code & docs hygiene:** Removed dead test anchors, unused `unwrap` exemptions, and anonymous roster tuples; synchronized documentation links across the repository.

---

# Koi 2.2.0

**Released 2026-12-26.** Intent-aligned operator CLI, unattended certificate and trust self-healing, universal 4-tier app companion surface, and `LinqR 0.3.0` modernization.

## Highlights

- **Intent-aligned CLI:** Reorganized `koi --help` into four plain-language intent groups (**Expose & Run**, **Find & Connect**, **Diagnose**, **Trust, Credentials & Service**) with unified families (`koi trust`, `koi cert`, `koi ssh`, `koi auth`, `koi mcp`, `koi dns`, `koi udp`) and hidden backward-compatible aliases for every 2.0 command.
- **Universal 4-tier app companion & `koi-wire` SDK:** Added `koi run` (auto-port, CA/env injection, `/v1/lifecycle` restart replay, graceful withdrawal, offline fallback), `koi env` (`sh`/`pwsh`/`dotenv`/`json`, `--resolve`, `--svid`), `koi trust bundle` (combined system + Koi CA PEM), `koi call`/`koi tunnel` over authenticated `KOI/2`, `GET /v1/peers/{prefix}`, federated `koi ask --mesh`, and reusable `koi-wire` helpers (`OfferSession`, `mesh_peers`, `member`, opt-in `jwt`) while keeping `koi-wire --no-default-features` runtime-free.
- **Unattended self-healing & performance:** Added RFC 9773 ARI-driven `koi cert sync` (rotation-only reload hook), OS trust/split-DNS drift self-healing + `koi doctor --fix`, native `#![forbid(unsafe_code)]` Windows `winsafe` pipe verification (replacing per-connection PowerShell spawns), event/deadline-driven idle loops (`linqr-fs` drop-ins, `sleep_until` expiry), `SustainedTracker` readiness hysteresis, zero-allocation `[u8; 253]` TLS `:443` SNI lookup, and private rotating redacted NDJSON logs (`koi logs`).
- **Security hardening & `LinqR 0.3.0` spine:** Moved JWT-SVID, ACME, and SSH CA services into `certmesh/` with durable `StateDir` rotation/renewal state, added scoped workload tokens (`--strict-workload-tokens`), upgraded to `LinqR 0.3.0` (`#[linqr(key)]` across all 12 tables, sealed `Permit`/`Guard`/`Veil`, 5 formal `verify_grants` proofs, permit-driven MCP `_meta.koi/schemas`, `?delta=true` keyed CDC, and shell-native `koi ask`/`koi watch`).

---

# Koi 2.0.0

**Released 2026-12-25.** Production release for owner-operated private networks. No automatic update, cloud account, public DNS, or hosted control plane is required. The operating system, applications, and build tools can have their own network requirements.

## Changes since the legacy releases

- The daemon handles discovery, private names, split DNS, HTTPS routing and machine identity. The optional Kubernetes bridge runs separately. Applications still decide what callers may do.
- Certmesh uses signed membership, keeper renewals, TLS peer protocol v2, offline recovery, optional authenticator approval and optional OS-backed journal sealing.
- A single selected LAN interface drives discovery and address reconciliation. Active `koi explain --check` diagnostics report the resolver, TCP, TLS and HTTP stages.
- The machine installer can protect the Operator API with a rotating token. On conventional systemd hosts the package executable can serve directly without copying it over a second installation.
- Standard trust & interop: roster-backed X.509 v2 CRL/OCSP endpoints, SPIFFE URI SANs on leaf certs, ES256 SPIFFE JWT-SVIDs & `/.well-known/jwks.json`, embedded loopback ACME v2 (RFC 8555) server with RFC 9773 ARI and 7-day `shortlived` profile, pure-Rust OpenSSH Ed25519 CA + `koi ssh-config`, FIDO2/OpenSSH `SSHSIG` v1 hardware proposal verification, RFC 8484 DoH + RFC 7858 DoT, and scoped DoH inside Apple `.mobileconfig` onboarding profiles.
- Operations & agentic ergonomics: built-in `koi doctor [--json]`, `koi find [QUERY] [--kind all|https|mcp|ai|lan] [--json]`, `koi posture [--cbom]`, `koi mcp-config`, Prometheus HTTP Service Discovery (`GET /v1/sd/prometheus`), direct unicast peer bootstrap (`koi peer add <ip[:5642]>`), opt-in least-privilege Linux systemd `--service-user koi` unit rendering, and an expanded read-only MCP `2025-03-26` server with tool annotations (`readOnlyHint`/`idempotentHint`), 9 tools (`koi_find`, `koi_routes`, `koi_doctor`, `koi_crypto_posture`, plus the 5 core tools), 5 live `koi://` resources (including CycloneDX 1.6 CBOM), and 3 workflow prompts.
- Post-quantum transport & CBOM: zero-downgrade hybrid ML-KEM key exchange on `koi-peer/2` and `koi-mesh/2`, zero-drop hot-swap dual-stack `ResolvesServerCert` on the local HTTPS front door, passive PQ vs. classical TLS handshake telemetry (`koi_tls_handshakes_total`), negotiated KX reporting in `koi explain --check`, algorithm-agile backup recovery HKDF derivation from the same 24-word mnemonic, live `/v1/crypto/posture`, downloadable CycloneDX 1.6 CBOM (`/v1/crypto/cbom`), and a calm Quantum Readiness panel in the embedded UI.
- Multi-subnet & zero-sidecar mesh: unicast `KOI/2` route gossip, health-aware floating `<service>.<suffix>` DNS records, signed roster tags with local `MeshAclPolicy`, zero-sidecar authenticated L4 TCP tunneling, per-SNI HTTP/2 ALPN passthrough, declarative `<data_dir>/routes.d/` drop-ins, M-of-N keeper quorum co-signing, OpenMetrics `/metrics`, `sd_notify` readiness/watchdog, and zero-dependency Python/Node/Go SDKs.
- Review archives include the operator guides, both programs and licenses. The release set includes checksums and one CycloneDX inventory per target.

## Upgrade boundary

Read **MIGRATION.md** before installing. The four-crate implementation replaces the legacy embedding, dashboard and client packages. Treat a legacy 0.9 or 1.0 RC installation as a separate deployment. Do not point this build at its state. For an existing rebuilt space, freeze membership changes while moving all peers to the same protocol.

## Known limits

Windows and conventional systemd Linux are the first deployment targets. Test ARM, macOS, immutable systems, OpenRC, runit, NixOS, FreeBSD and Guix separately. Availability of a build does not establish installation support. macOS machine acceptance and offline Gatekeeper behavior need hardware verification. The Guix service requires a separately managed system configuration. Windows clients that require certificate revocation evidence may reject private certificates. Ordinary browser HTTPS carries no verified member identity. Check the current security policy before using shared computers.

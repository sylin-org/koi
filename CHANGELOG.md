# Koi 2.0.0-rc.1

**Unreleased.** Candidate for testing on owner-operated private networks. No automatic update, account, public DNS or hosted control plane is required. The operating system, applications and build tools can have their own network requirements.

## Changes since the legacy releases

- The daemon handles discovery, private names, split DNS, HTTPS routing and machine identity. The optional Kubernetes bridge runs separately. Applications still decide what callers may do.
- Certmesh uses signed membership, keeper renewals, TLS peer protocol v2, offline recovery, optional authenticator approval and optional OS-backed journal sealing.
- A single selected LAN interface drives discovery and address reconciliation. Active `koi explain --check` diagnostics report the resolver, TCP, TLS and HTTP stages.
- The machine installer can protect the Operator API with a rotating token. On conventional systemd hosts the package executable can serve directly without copying it over a second installation.
- Review archives include the operator guides, both programs and licenses. The release set includes checksums and one CycloneDX inventory per target.

## Upgrade boundary

Read **MIGRATION.md** before installing. The four-crate implementation replaces the legacy embedding, dashboard and client packages. Treat a legacy 0.9 or 1.0 RC installation as a separate deployment. Do not point this build at its state. For an existing rebuilt space, freeze membership changes while moving all peers to the same protocol.

## Known limits

Windows and conventional systemd Linux are the first deployment targets. Test ARM, macOS, immutable systems, OpenRC, runit, NixOS, FreeBSD and Guix separately. Availability of a build does not establish installation support. macOS machine acceptance and offline Gatekeeper behavior need hardware verification. The Guix service requires a separately managed system configuration. Windows clients that require certificate revocation evidence may reject private certificates. Ordinary browser HTTPS carries no verified member identity. Check the current security policy before using shared computers.

# PoC and harvest index

Prior prototypes and branches are preserved in git branches and annotated tags so the monolith on `dev` starts from scratch while keeping earlier lessons and platform quirks available for reference.

## Archived git references

| Branch | Tag | Commit | What it contains |
| :--- | :--- | :--- | :--- |
| `poc/mainline-2026-12` | `archive/poc-mainline-2026-12` | `e4f4aa72` | 20-crate mainline Koi (ADR-043/046/047/048/049), full container lifecycle, mDNS coexistence, OS installers, Windows/Linux CI and lab harnesses. |
| `poc/certmesh-roster-mainline-2026-12` | `archive/poc-certmesh-mainline-2026-12` | `6f2f7af2` | ADR-048 Certmesh wrap-up including Windows `NT SERVICE\koi` + `koi-system` privilege split, Linux root-step answer channel, interactive `koi install` elevation, and fuzz corpus. |
| `poc/certmesh-roster-trial-2026-12` | None | `a3d0ab2b` | Early Gate-2 ADR-048 trial build with 249-peer link tests and mutant-killing rule tests. |
| `poc/rebuild-2026-12` | `archive/poc-rebuild-2026-12` | `3e06465f` | Clean-room rebuild (~16.7k LOC single crate) demonstrating `linqr` + `linqr-wire` + `linqr-stream`, saved views, standing demand UDP sharing, and compact mDNS/DNS/Health/Proxy engines. |

## Recommended harvest guide

Pull facts, edge cases, OS recipes, and test vectors from the archives; leave the legacy layering behind:

- Certmesh crypto, wire format, and vectors: Already preserved in [docs/spec/](spec/) (`certmesh-format.md`, `certmesh-links.md`, `certmesh-security.md`, `certmesh-vectors.json`). Inspect `poc/certmesh-roster-mainline-2026-12` for Windows `koi-system` ACL and service details, DPAPI/keystore wrapping, and Chromium/Firefox/OS distrust mechanics.
- `linqr` integration, mDNS, and UDP sharing: Inspect `poc/rebuild-2026-12` (`src/catalog.rs`, `src/wire.rs`, `src/mdns.rs`, `src/receivers.rs`, `src/views.rs`, `src/follow.rs`).
- Docker/Podman edge cases and OS service units: Inspect `poc/mainline-2026-12` (`crates/koi-runtime`, `crates/koi/src/platform`, `scripts/lab/`).
- Visual design system: Preserved in [docs/design/visual-dictionary.md](design/visual-dictionary.md) and `assets/koi.png`.

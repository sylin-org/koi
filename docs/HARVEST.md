# PoC & Harvest Index

Prior prototypes and branches are preserved losslessly in git branches,
annotated tags, and read-only sibling worktrees so the ground-up DDD monolith on
`dev` starts completely clean while keeping every battle-tested lesson and
platform quirk easy to inspect.

## Archived Git References

| Branch | Tag | Commit | What It Contains |
| :--- | :--- | :--- | :--- |
| `poc/mainline-2026-12` | `archive/poc-mainline-2026-12` | `e4f4aa72` | 20-crate mainline Koi (ADR-043/046/047/048/049), full container lifecycle, mDNS coexistence, OS installers, Windows/Linux CI & lab harnesses. |
| `poc/certmesh-roster-mainline-2026-12` | `archive/poc-certmesh-mainline-2026-12` | `6f2f7af2` | Latest ADR-048 Certmesh wrap-up including Windows `NT SERVICE\koi` + `koi-system` privilege split, Linux root-step answer channel, interactive `koi install` elevation, and fuzz corpus. |
| `poc/certmesh-roster-trial-2026-12` | — | `a3d0ab2b` | Early Gate-2 ADR-048 trial build with 249-peer link tests and mutant-killing rule tests. |
| `poc/rebuild-2026-12` | `archive/poc-rebuild-2026-12` | `3e06465f` | Clean-room `codex/koi-rebuild` (~16.7k LOC single crate) demonstrating `linqr` + `linqr-wire` + `linqr-stream`, saved views, standing demand UDP sharing, and compact mDNS/DNS/Health/Proxy engines. |

## Read-Only Sibling Worktrees (Untouched)

- `E:\repo\github\sylin-org\koi-certmesh-mainline` (`claude/certmesh-roster-mainline`)
- `E:\repo\github\sylin-org\koi-certmesh-roster` (`claude/certmesh-roster`)
- `C:\Users\Leo\.codex\worktrees\koi-rebuild\koi` (`codex/koi-rebuild`)

## Recommended Harvest Guide

Harvest **facts, edge cases, OS recipes, and test vectors**—never copy legacy
layering or accidental complexity:

- **Certmesh crypto, wire format & vectors:** Already preserved in
  [docs/spec/](spec/) (`certmesh-format.md`, `certmesh-links.md`,
  `certmesh-security.md`, `certmesh-vectors.json`); inspect
  `poc/certmesh-roster-mainline-2026-12` for Windows `koi-system` ACL/service
  details, DPAPI/keystore wrapping, and Chromium/Firefox/OS distrust mechanics.
- **`linqr` integration, mDNS & UDP sharing:** Inspect `poc/rebuild-2026-12`
  (`src/catalog.rs`, `src/wire.rs`, `src/mdns.rs`, `src/receivers.rs`,
  `src/views.rs`, `src/follow.rs`).
- **Docker/Podman edge cases & OS service units:** Inspect
  `poc/mainline-2026-12` (`crates/koi-runtime`, `crates/koi/src/platform`,
  `scripts/lab/`).
- **Visual design system:** Preserved in
  [docs/design/visual-dictionary.md](design/visual-dictionary.md) and
  `assets/koi.png`.

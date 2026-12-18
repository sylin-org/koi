# STACK-0001: The Sylin stack — layering, contracts, and trust topology

**Status:** Accepted on 2026-06-13. Revised on 2026-12-17 by the owner's ruling, as [Revisions](#revisions) records.
**Date:** 2026-06-13
**Deciders:** Enterprise Architect (Epic analysis `epic-assessment/03`–`04`); the owner for the 2026-12-17 revision

> **Cross-repo canonical ADR.** This is a stack-level decision shared across the Sylin repos, filed here under Koi's `docs/adr/` with the shared `STACK-0001` id rather than the local 3-digit sequence so the same id is greppable in every repo. Identical copies live — and **edits propagate to all of them** (the three stack layers — Koi, Zen Garden, Koan — plus the `agyo-tools` tooling repo, split out after this ADR was first written):
> - `koi/docs/adr/STACK-0001-sylin-stack-canon.md`
> - `zen-garden/docs/decisions/STACK-0001-sylin-stack-canon.md`
> - `koan-framework/docs/decisions/STACK-0001-sylin-stack-canon.md`
> - `agyo-tools/docs/decisions/STACK-0001-sylin-stack-canon.md`
>
> This is **transcription, not design**: every decision traces to the Epic analysis cited below (the portable `epic-assessment/` set, outside this repo). Do not edit a decision here without an upstream architect decision.
>
> The 2026-12-17 revision is the owner's decision, recorded in Koi's [ADR-048](048-certmesh-signed-roster.md) and [ADR-049](049-koi-runs-only-as-a-service.md). It is made in this copy first. The other copies and the upstream set take the same text.

---

## Context

The three repositories — **Koi** (this repo, the Rust LAN substrate), **Zen Garden** (Rust fleet orchestrator), **Koan** (.NET application framework) — form a strict layered stack: Koi is depended on by Zen Garden, which is depended on by Koan. The dependency gradient lived only in code wiring and the architect's head, never in a governed artifact. Every cross-repo edge had the wrong *form*: build-time where it should be runtime, private where it should be versioned, with consumer names flowing downhill into Koi's own cryptographic constants. This ADR is the stack's first governed artifact: before it, no document in any repo adjudicated the cross-repo decisions, and that absence caused real divergences (Zen Garden planned to archive the AI crate Koan's adapter targets; Koan's sovereign profile named orchestrators that are stubs). It ratifies the ten decisions that fix the form of every edge and binds all three repos to them. For Koi specifically, it codifies the layering law that Koi may not name its consumers (the vocabulary leakage tracked as K2) and the frozen-constant allowlist that protects existing vaults (K3).

---

## Decision

The Sylin stack is bound by ten decisions, transcribed from the Epic analysis (`epic-assessment/03` §0 conflicts #1–#5, `epic-assessment/04` R1–R10) with ledger evidence from `epic-assessment/01` §2. This ADR adjudicates the stack; it does not redesign it.

### D1 — Layering law: Koi → Zen Garden → Koan, strictly acyclic; names never flow down

**Decided:** Koi depends on nothing in the family and may not name, special-case, or document its consumers (in code, defaults, or doc-comments). Zen Garden depends only on Koi, through Koi's API at runtime (D2), and never on Koan. Koan consumes both siblings only through network contracts and satellite adapter packages, never mainline compile-time references; sibling names may appear only in satellite packages, and no mainline pillar/connector may reference a satellite. **Knowledge flows up (a consumer may know its provider); names never flow down (a provider that knows its consumer has leaked product into substrate).**
**Rationale:** the gradient already holds directionally (`01` §3); ratifying it as canon with mechanical gates is what stops the leaks the ledger records — under a solo, AI-amplified process, a rule without a gate is a wish.
**Violated today by / fixed by:** Koi formerly named consumers — the roster "Non-Moss client" doc, the init ceremony, the TOTP issuer string, the koi-dns zone comment, and `koi-embedded` builder docs (K2), all cleared in the 0.4.x K2 scrub; five Koan mainline csproj refs to `Koan.ZenGarden.*` (N1); ZG `Cargo.toml:38` `authors = ["Koan Framework"]` (N7) → fixed by Koi de-consumer-ization (E05/R5), Koan satellite inversion (E06/R4), and gates (Koi greps moss/rake/zengarden/koan outside the frozen allowlist; ZG clean-clone build; Koan arch test asserting no mainline csproj references `Koan.ZenGarden*`).
**Retired namespace:** the HKDF domain-separation byte strings live in one `b"koi-…-v1"` namespace. Three v1 labels were frozen to protect existing vaults (K3): `b"koi-unlock-slot-totp-v1"`, `b"koi-promote-v1"` and `b"koi-seal-group-v1"`. Since 2026-12-17 no code uses them, because the earlier Certmesh, its unlock slots and its key agreement were deleted with no migration (ADR-048). They stay retired: a retired label is never reused, and every new signature or derivation takes a new versioned label of its own.

### D2 — Contract types per seam: Koi's runtime API into Koi, versioned protocols between languages

**Decided:** every seam into Koi is **Koi's versioned runtime API** (HTTP/SSE and local IPC, published as an OpenAPI artifact). Koi runs only as its own service (ADR-049), so no product hosts Koi's domains in its own process; Rust callers may use the published `koi-client` crate, a client of that API. Koan → ZG = **versioned HTTP/SSE contracts published as OpenAPI artifacts** (the `GET /api/cluster/connect` connection-string shape and the `/v1/mdns/*` bridge are the right form; endpoints documented stable, not hardcoded). Cross-language semantics = **convention docs + published conformance fixtures** (the URI-corpus pattern, `zen-garden/src/common/tests/uri_corpus.rs`), owned by the layer that owns the semantics and consumed downward as test fixtures — never a shared assembly.
**Rationale:** one seam form serves every caller and language, and one Koi on a machine owns its ports, names, trust store and mesh identity; versioned protocols carry the language boundary; the only conformance-tested contract in the stack today (the URI corpus, N6) is the template to generalize.
**Violated today by / fixed by:** build-time path deps (Z1), in-tree ProjectReferences (N1), hardcoded endpoints (KN1), and a 119,907-byte hand-rolled `ZenGardenClient` → fixed by the contract corpus (E07) and a generated thin client once the OpenAPI specs exist. The earlier ZG → Koi seam of published crates (koi-embedded/-certmesh/-common/-crypto/-truststore + koi-udp, E03/E04) is withdrawn with no compatibility period; ZG moves to the runtime API.

### D3 — Coupling form: "works alone, lights up together"

**Decided:** autonomous fallback is mandatory and is the **only** permitted coupling shape. The reference implementation is `koan-framework/src/Connectors/Data/Mongo/MongoOptionsConfigurator.cs:74-93` (resolve a sibling offering if present; fall back to an autonomous connection otherwise). Never add a hard sibling dependency to anything mainline.
**Rationale:** the N2 fallback is the one healthy coupling shape in the stack; ratifying it as canon prevents a mainline data plane from being held hostage to a sibling product.
**Violated today by / fixed by:** the S3 provider's presign **throws** without a Moss endpoint (N3); the Training/Eval facades can **only throw** (N4) → fixed by the S3 split + Training/Eval relocation under Koan's satellite inversion (E06/R4).

### D4 — Discovery doctrine: one seam per layer; the garden mesh stays ZG-internal forever

**Decided:** Koi is the **sole LAN mDNS/DNS naming authority**. The UDP-7184 garden mesh (`stone_chirp`/`tools_beacon`) is **ZG-internal gossip, never a cross-project contract** — koi-udp bridges containers *into* it; it does not export it. Koan keeps only its discovery-candidate pipeline (env → config → container-DNS → localhost → Aspire); siblings plug in as satellite candidate sources. `Koan.ServiceMesh`'s UDP multicast discovery and `ZenGardenClient`'s raw 239.255.42.99 multicast probe are slated for deletion (Koan prompt E06/R7).
**Rationale:** ~6 discovery mechanisms coexist across the stack (KN3/Z7); collapse to one per layer.
**Violated today by / fixed by:** Koan carries three discovery stacks plus `ZenGardenClient`'s raw multicast probe (KN3) → fixed by the E06/R7 deletions, gated by first confirming Koi's `/v1/mdns/subscribe` SSE latency covers any Koan consumer that needed sub-second fleet-presence events (no-stopgaps).

### D5 — MCP layering: substrate MCP vs application MCP

**Decided:** Koi = **network-substrate MCP** (discover/resolve, DNS, certs, health — and discovery *of other* MCP servers via `_mcp._tcp`). Koan = **application MCP** (entity tools + governance). Koi advertises Koan endpoints; **it never wraps them.**
**Rationale:** Koi's #1 opportunity and Koan's MCP pillar claim the same agent interface; the resolution is layering, not arbitration (`03` §0.1).
**Violated today by / fixed by:** no document adjudicates the overlap, so both layers claim the agent surface → fixed by this ADR plus koi-mcp + the `_mcp._tcp` announce satellite + the composed demo (E13).

### D6 — Trust topology: two fabrics, one binding

**Decided:** two layered trust fabrics, never merged and never independent. **Koi Certmesh = machine identity** under ADR-048: an operator-signed roster of machine keys. Each machine generates its own key and the key never leaves it; a removal reaches every connected member in seconds; members get short-lived web certificates under the mesh's name suffix for HTTPS. **Koan Security.Trust/KSVID = workload/agent identity** (token envelope, grants/audit, coherence-epoch revocation). A KSVID binds to the roster machine it names, so a token is honored only on a channel whose peer proves that machine's key. The binding's format is defined against ADR-048's roster when a consumer builds it; nothing carries over from the earlier X.509 CN/SAN binding or its `koi_id`/`koi_ca` claims. Epoch revocation still covers verifiers without Koi, which can accept a removed machine's web authority until it expires. Certmesh + koi-trust installs the mesh's web root in the OS store, the cryptographic root Koan otherwise lacks (zero-code on .NET). **Prerequisite before anyone claims mTLS-grade workload identity:** client authentication in the consuming service (E09); until then ship the token fabric with web-root-only binding and state the interim honestly. The sovereign profile must work with Certmesh alone (no online-issuer assumption).
**Rationale:** the two fabrics patch each other's verified holes; merging them takes the refused SPIFFE/enterprise-PKI road, and full independence forfeits the mutual hole-patching.
**Violated today by / fixed by:** zero certificate-handling code exists in Koan src (KN2, aspirational); moss is `with_no_client_auth()` (Z5) → fixed by E09 (moss client-auth) and E10 (KSVID binding, redefined on the roster). E08 (CSR enrollment) is met by design under ADR-048, because a joining machine sends only its public key.

### D7 — Koi contract scope: the proven planes; the TLS proxy is excluded until tested

**Decided:** the formal Koi contract surface is exactly **mdns (register/browse + HTTP/SSE bridge), dns, udp bridging, truststore**, plus **Certmesh's operations in the runtime API once ADR-048's plan passes its last gate**. Until then the Certmesh API is provisional, and no sibling builds on it. **The TLS proxy is outside all stack contracts** until data-plane tests exist and `status()` reports truth. Do not build on it; do not delete it either — it is excluded-until-tested, not abandoned.
**Withdrawn (2026-12-17, the owner's ruling):** the earlier certmesh REST surface and ADR-020's extension of this line (the signed `Envelope`, the `Posture` descriptor and the same-port dual-mode transport handshake) are deleted with no replacement and no compatibility period (ADR-048, ADR-049).
**Rationale:** a contract is only as good as the substrate's *guarded* surface; the proxy regressed silently after the axum 0.8 upgrade (startup panic; `status()` hardcodes `running: true`) with zero data-plane tests, and neither sibling needs it (moss terminates its own TLS).
**Violated today by / fixed by:** the proxy panics and misreports `running: true` (Koi README Corrections) → fixed by excluding it from the contract until data-plane tests + a truthful `status()` re-admit it (R6).

### D8 — AI succession (joint): the ollama orchestrator is the contract target; the `ai` crate is archived

**Decided:** the `ollama` orchestrator (`zen-garden/src/orchestrators/ollama`) is the present and the contract target; the `ai` crate's designs are harvested and the crate is archived with a succession note. Koan's single-endpoint AI adapter targets the ollama orchestrator's surface; Koan's Training/Eval facades move to a satellite package or are cut. This is decided **jointly** — ZG cannot archive the `ai` crate while it is the designated endpoint of `Koan.AI.ZenGarden` and the sole implementor of Koan's Training/Eval surface.
**Rationale:** pick the deployed generation (ollama) now and define the single-endpoint contract on it, rather than freezing against a crate slated for archival.
**Violated today by / fixed by:** `ZenGardenAiAdapter` routes all nine AI capabilities through ZG's orchestrator at priority 0, and Koan's Training/Eval facades can only throw because their sole providers live in the external crate (N4) → fixed by this joint succession ADR plus the Training/Eval relocation/cut (E06; Koan's own MLOps shed).

### D9 — Sovereign composition v1 = Mongo + Ollama

**Decided:** the v1 sovereign composition anchors on the two real orchestrators — **Mongo + Ollama**. Postgres/Weaviate are **not named in any sovereign profile** until real choreography exists. The ZG stub orchestrators (postgresql/valkey/weaviate) are deleted per ZG's shed register.
**Rationale:** name only what is real; either build real Postgres/Weaviate choreography later or stop naming them.
**Violated today by / fixed by:** Koan's sovereign profile names orchestrators that are stubs, and ZG carries stub orchestrators marked Delete → fixed by the sovereign profile + zero-egress CI lane (E14) and the ZG stub deletion (ZG shed register).

### D10 — Mission canon: capacitation + the enabler doctrine binds all three

**Decided:** the mission — **capacitation** (enabling individuals and small teams to take on capabilities usually denied them) under the **enabler-not-competitor** doctrine (export in the incumbent's formats, never require import in ours; be the substrate, not the surface; every capability needs an exit; degrade gracefully when a layer is owned) — binds all three projects. **Nothing in the sovereign path may require an account, an external service, or telemetry; every capability needs an exit.** Honesty is the product: the audience being capacitated is the one most harmed by fictional docs and silent failures.
**Rationale:** the social mission governs every design choice; when a choice trades our surface against feeding a tool the user already runs, the feeder posture wins.
**Violated today by / fixed by:** nothing forces docs or artifacts to be true across the three repos (`02` §3) — Koan's 25/59 false quickstart claims, ZG's failing help examples, Koi's 401-ing examples + dead proxy → fixed by executable front doors and the verifiability package (E15/E16) and the zero-egress sovereign lane (E14).

---

## Consequences

### Positive
- The stack has a single governed artifact: no future session in any repo can contradict the cross-repo decisions without visibly violating an ADR discoverable from that repo's agent context.
- Each decision names its enforcement vehicle (E03–E16), so canon and the work that realizes it are linked.
- The "violated today by" pointers give the next agent the exact ledger evidence (`01` §2) without re-deriving it.

### Negative
- Three full copies must be kept in sync by hand (the DEFAULT chose repo-standalone copies over a single source + pointers). The header's propagation note is the only guard; a future surface ledger (E02) or a CI string-equality check on the **Decision** block would harden it.

### Neutral
- This ADR is transcription, not design. Decisions change only upstream (a new architect decision in `epic-assessment/03`–`04` or a successor STACK-000x), then propagate to all three copies.
- Filenames are identical across all three repos by intent (cross-repo grep-identity), which slightly bends Koi's 3-digit ADR-numbering convention; this file carries the `STACK-0001` id rather than a `0NN-` sequence number.

---

## Alternatives considered

- **One canonical full text in `epic-assessment/` + thin per-repo pointer files.** Rejected per the card's DEFAULT: repos must stand alone, so each carries the full copy with a propagation header. (DEFAULT honored, not deviated.)
- **Unify the three self-description schemas / share a cross-language library.** Rejected — repeats ZG's orchestrator-common mistake (1,359 lines of shared abstraction the flagship consumers declined). Cross-language sharing happens only as protocols, JSON schemas, and conformance fixtures (D2; see R9).
- **Merge the two trust fabrics into one PKI.** Rejected — takes the refused SPIFFE/enterprise-PKI road and forfeits the mutual hole-patching that makes epoch revocation and certmesh complementary (D6).

---

## References

- `epic-assessment/04-architecture-alignment.md` (R1–R10) — the seam design transcribed here.
- `epic-assessment/03-strategic-opportunities.md` §0 — the five cross-project conflicts (MCP, discovery, AI succession, sovereign composition, coupling form).
- `epic-assessment/01-stack-anatomy.md` §2 — the verified interlock ledger (Z*/K*/N*/KN* evidence).
- `epic-assessment/prompts/CHARTER.md` — the shared session contract (mission, canon, frozen constants).

---

## Revisions

**2026-12-17, the owner's ruling.** The owner accepted ADR-048, which rebuilds Certmesh as an operator-signed roster, and ruled that no compatibility is owed to any consumer and that Koi has no embedded mode (ADR-049). The revision changes four decisions:

- **D1:** Zen Garden reaches Koi only through its runtime API. The three frozen labels are retired: no code uses them, and none is ever reused.
- **D2:** every seam into Koi is its runtime API. The ZG → Koi seam of published crates is withdrawn.
- **D6:** Koi's fabric is ADR-048's roster of machine keys. The KSVID binding is redefined on the roster, and E08 is met by design.
- **D7:** the earlier certmesh REST surface and ADR-020's `Envelope`, `Posture` and dual-mode handshake are withdrawn. Certmesh's new operations join the contract when ADR-048's plan passes its last gate.

Siblings that built on the withdrawn pieces move to the runtime API, with no compatibility period. D3 lets each of them work alone meanwhile.

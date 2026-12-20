# Koi Architecture Blueprint

**Ground-up DDD Monolith · Powered by `linqr` · Aligned with STACK-0001, ADR-048, and ADR-049**

> *99% invisible while operating; 1% unforgettable when a human steps in.*

---

## 1. Design Principles

1. **Minimum number of maximally meaningful moving parts.** One clean modular
   monolith instead of fragmented multi-crate ceremony.
2. **Prepare knowledge ahead of demand; answer from memory.** Reads never trigger
   network or disk I/O. Idle state produces zero churn, zero polling storms, and
   zero spurious revisions.
3. **One daemon, progressive privilege** ([ADR-049](adr/049-koi-runs-only-as-a-service.md)).
   User installs need no administrator and never touch port 53, firewalls, or OS
   trust stores. Whole-machine installs opt into Certmesh, `.internal` DNS, and
   a minimal cryptographically gated privilege step.
4. **Say only what the evidence supports.** Discovery proves advertisement; a
   probe proves readiness for one specific endpoint generation; a live ML-DSA-65
   mTLS handshake against a fresh signed roster proves membership. Never collapse
   distinct facts into a single green badge, and never confuse an unavailable
   provider with an empty network.
5. **Same question, same answer.** CLI, HTTP/SSE, Local IPC, MCP, Web UI, and
   Pond all execute the exact same `linqr` queries under the caller's capability
   grant.
6. **Sans-I/O protocol cores + Deterministic Simulation Testing.** Cryptographic
   trust, peer links, mDNS, and reconciliation state machines are pure functions
   of `(State, Input, Clock)` so partitions, crash recovery, IP changes, and
   clock jumps are exhaustively testable in milliseconds.
7. **Enabler, not competitor** ([STACK-0001](adr/STACK-0001-sylin-stack-canon.md)).
   Coexist cleanly with Avahi/Bonjour/Windows mDNS, Pi-hole/AdGuard,
   Caddy/Traefik, Docker/Podman/Kubernetes, and Tailscale.

---

## 2. Workspace & Bounded Contexts

Keep the Cargo workspace deliberately small (2–3 crates maximum):

- **`koi-wire`** *(thin, zero server deps)* — Versioned wire DTOs, `linqr-wire`
  query/view contracts, OpenAPI schema, and thin Rust client (`koi-client`) for
  CLI, downstream apps, and integration tests.
- **`koi-roster`** *(optional pure sans-I/O crate for zero-Tokio fuzzing)* —
  ADR-048 cryptographic documents, roster chain validation, 4-state/9-event link
  state machine, door admission rules, web-authority deadlines, and test vector
  verification.
- **`koi`** *(the DDD monolith binary)* — Six strictly separated bounded
  contexts as internal modules with unidirectional dependency rules:

```text
  surfaces (CLI · HTTP/SSE · Local IPC · MCP · Built-in Web UI & Pond)
       │  authenticate edge -> CallerContext (Principal + Grants + Scope)
       ▼
  kernel (linqr Fact Store · Query Engine · Stream Hub · Intent Ledger)
       ▲                                                      │
       │ publishes observed Facts         standing linqr      │
       │                                  demand queries      ▼
  ┌────┴─────────┐       ┌────────────────────┐       ┌───────────────┐
  │   certmesh   │       │      network       │       │   workloads   │
  │ (ADR-048 I/O │       │ mDNS · DNS · UDP   │       │  Docker /     │
  │  link/door)  │       │ Health · TLS Front │       │  Podman (OCI) │
  └──────┬───────┘       └─────────┬──────────┘       └───────────────┘
         │ self-verifying proof    │
         ▼                         ▼
  platform (OS service lifecycle · progressive install · minimal root step)
```

### Boundary Law
- `certmesh`, `network`, and `workloads` **never import one another**. They
  communicate exclusively by publishing typed Facts into `kernel` and watching
  standing `linqr` demand queries from `kernel`.
- `surfaces` **never hold independent inventories** or infer availability; they
  authenticate callers into a `CallerContext` and invoke `kernel` queries,
  streams, and commands.
- `platform` owns OS-specific primitives (service install, keystore wrapping,
  firewall/trust-store/name-rule privilege step) behind narrow ports.

---

## 3. Ubiquitous Language & `linqr` Spine

`linqr` (`linqr`, `linqr-wire`, `linqr-stream`) is both Koi’s public query
language and its internal reactive glue.

### Revisioned Fact Tables (Query / Watch)

| Table | What Each Row Represents | Key Identity |
| :--- | :--- | :--- |
| `services` | Logical service across observers (mDNS, runtime offer, explicit intent) | `service_id` (stable across container recreation) |
| `endpoints` | Concrete reachable/local binding of a service at a specific generation | `(service_id, endpoint_id, generation)` |
| `evidence` | Attributed observations (mDNS claim, HTTP/TCP probe, runtime health, TLS status) with observer, scope, time, and expiry | `(subject_id, observer, kind)` |
| `mdns_records` | Raw DNS-SD observations per interface/link for live network inspection | `(interface, service_type, instance)` |
| `dns_records` | Effective local zone records (mesh names, runtime names, operator records) with owner precedence | `(zone, fqdn, rtype, owner)` |
| `machines` | Certmesh roster members + local machine identity, duties, web-root step status, adoption revision | `machine_key_id` |
| `links` | Live peer link state (`NoAddress`, `Calling`, `Joined`, `Refused`), proven address, reachability | `peer_key_id` |
| `knocks` | Pending join requests arriving during an active join window with verification evidence | `request_id` |
| `offers` | Admitted workload/app intents (owner, stable ID, generation, listener, readiness & exposure policy, lifetime) | `(owner, stable_id)` |
| `udp_bindings` | Active host UDP socket bindings and subscriber/lease demand | `binding_key` |
| `attention` | Computed human-actionable items (pending knocks, offline keeper, blocked peer port, approaching web deadline, clock skew) | `attention_id` |
| `views` | Saved portable `linqr` questions shared across UI, CLI, and MCP | `view_id` |

### Occurrence Streams (`linqr-stream`)
- **`udp.<binding>`** — Ordered datagrams preserving byte-identical repeats and
  reporting explicit lag/gaps; never advances global state revisions.
- **`activity`** — Bounded operational transition ring with explicit gap markers.

### Five `linqr` Patterns Exercised & Hardened in Koi
1. **Unified Catalog & Machine Queries:** Every CLI command, UI screen, and MCP
   read executes a `linqr` query with identical filtering, grouping, sorting,
   and paging semantics.
2. **Grant-Sealed Authorization:** `kernel` seals mandatory row/field predicates
   from `CallerContext` *before* caller filters, counts, or pages run. Pond is
   simply an optional LAN listener binding a `PondReadOnly` grant.
3. **Live UX Watches:** Pending knocks, member adoption convergence after
   removals, and container recreation readiness transitions stream as coalescing
   `linqr` watches (initial snapshot + meaningful diffs).
4. **Standing Demand Queries (Koi Watching Itself):** Providers subscribe to
   derived `linqr` questions (*"Which distinct UDP bindings are demanded?"*,
   *"Which `(endpoint, generation)` targets need HTTP probing?"*, *"Which mDNS
   advertisements must be active on each link?"*). When the last consumer drops,
   the provider releases the resource cleanly.
5. **Explicit Coverage Metadata:** Every query result distinguishes a healthy
   empty answer from unavailable/stale provider coverage.

---

## 4. Container & External Orchestrator Contract

`kernel` has zero knowledge of Docker, Podman, or Kubernetes. Every workload
engine projects into the exact same **`Offer` + `Coverage`** boundary:

- **Docker & Podman:** One built-in `workloads::oci` adapter speaking the OCI
  Engine socket API (Linux Docker, Windows Docker Desktop, rootful/rootless
  Podman + Quadlets + Pods). Subscribes before listing, atomically reconciles
  via `replace_offers(owner, snapshot)`, and emits `Coverage::Unavailable` on
  engine disconnect rather than deleting history.
- **Kubernetes:** An optional, thin external **`koi-k8s` bridge** watching
  annotated `Service`, `EndpointSlice`, and `HTTPRoute` resources and calling
  Koi's public Offer API with a scoped grant—keeping `kube-rs` out of the core
  daemon binary while feeding real K8s pod readiness into Koi.
- **Precedence & Locality:** Operator records always win name collisions;
  loopback-only container bindings are never falsely advertised as LAN endpoints.

---

## 5. Certmesh & Privilege Separation (ADR-048 / ADR-049)

- **Authority:** Offline 24-word recovery key → wrapped local operator key →
  ML-DSA-65 machine keys (never leave host). No online CA.
- **Web Branch:** Destroyed-key installed root → name-constrained suffix
  authority → per-machine 90-day web authorities (auto-renewed by keepers in
  automatic mode, or by operator approvals in manual mode) → short-lived leaf
  certificates for Koi’s exact-service TLS front-door and PEM/reload-hook export
  for Caddy/Traefik.
- **Privilege Step:** Both Windows (`NT SERVICE\koi` + demand-start `koi-system`)
  and Linux (`koi` service + root step) share one tiny auditable contract: the
  unprivileged daemon stages a cryptographically verifiable proof anchored to
  the admin-recorded space pin, and the elevated step validates it before
  applying OS trust-store, distrust, or local DNS name-rule mutations.

---

## 6. Delightful Human Moments (Architectural Requirements)

1. **Founding:** Name space → choose Automatic/Manual → save 24-word sheet →
   3-word spot check → instant founding member with browser-trusted HTTPS.
2. **Knock & Admit:** One copy-pasteable join command → machines knock live via
   `linqr` watch with non-visual verification badges → one batch **Admit** →
   live stage progression (`Knocking → Linked → Web root installed → Ready`).
3. **Explainability (`koi explain`):** One causal chain across interface, mDNS,
   DNS, workload generation, readiness probe, and Certmesh trust—stating *what
   failed, who observed it, and the exact fix*.
4. **Preview → Confirm → Live Convergence:** Risky mutations (remove, duty swap,
   web-root replace) preview exact consequences before signing, then stream live
   per-member adoption counts afterward.
5. **Calm Recovery:** Enter 24 words on a new machine → discover & verify mesh
   chain → inspect timeline diff since theft date → restore wrongly removed
   machines by name in one epoch without re-joining servers.

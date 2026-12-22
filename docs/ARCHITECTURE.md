# Koi Architecture Blueprint

**Ground-up DDD Monolith · Powered by `linqr` · `#![forbid(unsafe_code)]` · Aligned with STACK-0001, ADR-048, and ADR-049**

> *99% invisible while operating; 1% unforgettable when a human steps in.*

---

## 1. Design Principles

1. **Minimum number of maximally meaningful moving parts.** One clean modular monolith (`koi`) backed by two zero-Tokio foundational crates (`koi-wire`, `koi-roster`) and one optional external bridge (`koi-k8s`).
2. **Prepare knowledge ahead of demand; answer from memory.** Reads never trigger network or disk I/O. Idle state produces zero churn, zero polling storms, and zero spurious revisions.
3. **One daemon, progressive privilege** ([ADR-049](adr/049-koi-runs-only-as-a-service.md)). Per-user installs require no administrator and never touch port 53, firewalls, or OS trust stores. Whole-machine installs opt into Certmesh, TLS `:443`, local `.internal` split-DNS, firewall rules, and automatic machine-wide Web Root CA installation.
4. **Say only what the evidence supports.** Discovery proves advertisement; a probe proves readiness for one specific endpoint generation; a live ML-DSA-65 mutual handshake against a fresh signed roster proves membership. Never collapse distinct facts into a single green badge, and never confuse an unavailable provider with an empty network.
5. **Same question, same answer.** CLI, HTTP/SSE, MCP, Night-Garden Web UI, and read-only LAN Pond all execute the exact same `linqr` queries under the caller's sealed capability grant.
6. **Sans-I/O protocol cores + Deterministic Simulation Testing.** Cryptographic trust, peer links, mDNS cache, and reconciliation state machines are pure functions of `(State, Input, Clock)` verified under deterministic chaos tests (`tests/dst_simulation.rs`).
7. **Enabler, not competitor** ([STACK-0001](adr/STACK-0001-sylin-stack-canon.md)). Coexist cleanly with Avahi/Bonjour/Windows mDNS, Pi-hole/AdGuard, Caddy/Traefik, Docker/Podman/Kubernetes, and Tailscale.

---

## 2. Workspace & Bounded Contexts

The Cargo workspace contains four focused crates, all compiled with `#![forbid(unsafe_code)]` and verified by automated boundary tests ([`tests/architecture_boundaries.rs`](../crates/koi/tests/architecture_boundaries.rs)):

- **`koi-wire`** *(zero server deps)* — Versioned wire DTOs, 12 `Source` tables, `linqr-wire` query/view contracts, and thin async `KoiClient` for CLI, external bridges, and tests.
- **`koi-roster`** *(pure sans-I/O, zero Tokio)* — ADR-048 cryptographic documents, ML-DSA-65 signing/verification, 24-word recovery sheet derivation & 3-word spot check, canonical roster chain validation, 4-state/9-event `LinkTable`, invite MACs, and 4-word request phrases.
- **`koi`** *(the DDD monolith binary)* — Six strictly separated bounded contexts as internal modules with unidirectional dependency rules:
- **`koi-k8s`** *(optional stateless bridge)* — Watches annotated Kubernetes `Service` and `EndpointSlice` resources and reconciles offers plus batched readiness observations (`POST /v1/evidence/readiness/batch`) via Koi's public HTTP API, keeping Kubernetes dependencies completely out of the core daemon.

```text
  surfaces (CLI · HTTP/SSE · MCP stdio/HTTP · Night-Garden UI & Pond · HTTPS Coordinator)
       │  authenticate edge -> CallerContext (Role + Principal + NetworkScope)
       ▼
  kernel (linqr Fact Store · Query Engine · Stream Hub · Intent Ledger · StateDir)
       ▲                                                      │
       │ publishes observed Facts         standing watches    │
       │                                  & demand queries    ▼
  ┌────┴──────────┐       ┌─────────────────────┐      ┌────────────────┐
  │   certmesh    │       │       network       │      │   workloads    │
  │ ML-DSA-65 TCP │       │ mDNS · DNS · UDP    │      │ Docker/Podman  │
  │ Door & Links  │       │ Health · TLS Front  │      │ OCI Engine API │
  │ Web PKI/Leafs │       │ (Dynamic SNI :443)  │      │ (Auto-Offers)  │
  └───────────────┘       └─────────────────────┘      └────────────────┘
                                   │
                                   ▼
  platform (ADR-049 service install · OS Web Root CA · Split-DNS ·
            Windows/Linux firewall detection · Home/Away network posture)
```

### Enforced Boundary Laws

Verified at test time by `crates/koi/tests/architecture_boundaries.rs`:

- `koi-wire` and `koi-roster` stay completely free of `tokio`, `axum`, and `hyper`.
- `certmesh`, `network`, `workloads`, and `platform` **never import one another** (zero sideways imports). They coordinate exclusively through `kernel` facts/watches and `surfaces` orchestration.
- `surfaces` never hold independent inventories; they authenticate callers into a `CallerContext` and invoke `kernel` queries, streams, and bounded-context services.

---

## 3. Ubiquitous Language & `linqr` Spine

`linqr` (`linqr`, `linqr-wire`, `linqr-stream`) is both Koi's public query language and its internal reactive glue.

### Revisioned Fact Tables (Query / Watch)

| Table | What Each Row Represents | Key Identity |
| :--- | :--- | :--- |
| `services` | Logical service across observers (mDNS, OCI offer, explicit intent) | `service_id` (stable across container recreation) |
| `endpoints` | Concrete reachable/local binding of a service at a specific generation | `(service_id, endpoint_id, generation)` |
| `evidence` | Attributed observations (mDNS claim, HTTP/TCP probe, K8s EndpointSlice, TLS status) with observer, scope, time, and expiry | `(subject_id, observer, kind)` |
| `mdns_records` | Raw DNS-SD observations per interface/link for live network inspection | `(interface, service_type, instance)` |
| `dns_records` | Effective local zone records (mesh names, mapped routes, operator records) with owner precedence | `(zone, fqdn, rtype, owner)` |
| `machines` | Certmesh roster members + local machine identity, duties, web-root status, adopted epoch/number | `machine_key_id` |
| `links` | Live peer link state (`no_address`, `calling`, `joined`, `refused`), proven address, reachability | `peer_key_id` |
| `knocks` | Pending join requests arriving during an active join window with verification evidence | `request_id` |
| `offers` | Admitted workload/app/door intents (owner, stable ID, generation, listener, readiness & exposure policy, lifetime) | `(owner, stable_id)` |
| `udp_bindings` | Active host UDP socket bindings and subscriber demand | `binding_key` |
| `attention` | Computed human-actionable items (pending knocks, single/missing keeper, stale roster, weak evidence, clock skew, unverified recovery sheet) | `attention_id` |
| `views` | Saved portable `linqr` questions persisted in `StateDir` and shared across UI, CLI, and MCP | `view_id` |

### Occurrence Streams (`linqr-stream`)

- **`udp.<binding>`** — Ordered datagrams from shared host UDP sockets preserving byte-identical repeats and explicit lag/gap markers; never advances global state revisions.
- **`activity`** — Bounded operational transition ring with explicit gap markers.
- **`/v1/watch/ui`** — Single multiplexed SSE stream feeding the Night-Garden UI (`snapshot`, `table`, `https_info`, `eligible`, `activity`), avoiding HTTP/1.1 6-connection browser starvation.

### Grant-Sealed Authorization

`kernel` seals mandatory row/role predicates from `CallerContext` *before* caller filters, counts, or pages execute:

- `Role::LocalOperator` — Full loopback read/write access (CLI, local UI, loopback `https://koi.<machine>.<suffix>`).
- `Role::PondReadOnly` — Strictly read-only LAN inspection (never sees operator mutations, knocks, or write routes; served on `--pond-bind` and to non-loopback browsers hitting `https://koi.<machine>.<suffix>`).
- `Role::AgentRead` — Strictly read-only + causal explain grant enforced on every MCP call (`koi mcp-serve` and `POST /v1/mcp`).
- `Role::WorkloadBridge` — Scoped offer/readiness projection for external bridges such as `koi-k8s`.

---

## 4. Certmesh, Local HTTPS Routing & OS Integration

### Cryptographic Authority & Fleet Onboarding (ADR-048)

- **Founding:** Generates a 24-word recovery sheet (verified by a 3-word spot check), derives the offline recovery key, creates a local operator key + ML-DSA-65 machine identity, signs genesis roster `epoch 0 #1`, and mints a **name-constrained Web Root CA** (`Permitted: .<suffix>`, default `internal`).
- **One-Click Fleet Onboarding:** Machines outside a space advertise an ambient `_koi-door._tcp` offer over mDNS (preferring IPv4 on dual-stack hosts). Keepers discover eligible machines and can deliver `InviteOffer`s to the selected fleet in one click (`POST /v1/certmesh/invite-fleet`), batch-admitting every auto-accepted knock into a single signed roster.
- **Per-Machine Web Authorities & Restart Resilience:** Over every joined ML-DSA-65 peer link, the keeper issues a name-constrained `MachineWebAuthority` scoped to `<machine>.<suffix>` plus the public Web Root CA PEM. Joined members immediately persist their adopted roster `proof_chain`, `MachineWebAuthority`, and Web Root CA to `certmesh.journal.json` and auto-reconnect to their persisted `keeper_hints` on boot.

### Unified Dynamic SNI TLS 1.3 Router (`TlsFrontDoor`)

Every machine with a Web Root bundle or `MachineWebAuthority` runs a dynamic SNI TLS 1.3 front-door (`0.0.0.0:443` in whole-machine mode) serving wildcard + apex certificates (`<machine>.<suffix>`, `*.<machine>.<suffix>`):

- **Koi Dogfoods Route #1:** `https://koi.<machine>.<suffix>` routes loopback browsers to the local Operator HTTP surface (`127.0.0.1:5641`) and LAN browsers to the strictly read-only Pond surface (`0.0.0.0:5643`).
- **User-Mapped & Workload Routes:** `koi map <prefix> <port>` (or `PUT /v1/routes`) transactionally persists `routes.json` before updating in-memory routing, projects an authoritative `operator-route` offer (encoding upstream, health path, and locality in `generation`), carries exact `service_id` / `endpoint_id` attribution on `IngressRouteRow`, and projects matching DNS/hosts records immediately. Local HTTP offers from containers are also projected with exact `service_id` / `endpoint_id` attribution while preserving operator-route precedence.

### Platform Integration & Network Posture (`platform`)

- **OS Adapter Model (`PlatformAdapter`):** Isolates OS-specific behavior behind clean adapters (`windows`, `linux-default` for Debian/Ubuntu/Pop!_OS/Arch/CachyOS, `linux-immutable` for OSTree/SELinux such as Bluefin, `linux-openrc` for Alpine/OpenRC, `linux-runit` for Void Linux/`runit`, `linux-nixos` for declarative NixOS `/etc/nixos/koi.nix`, `freebsd` for FreeBSD `rc.d`/`certctl`, and experimental `macos` for `launchd`/Keychain) rather than scattering conditional paths through core domains.
- **Web Root CA Trust:** Automatically installs machine-wide when elevated (`LocalMachine\Root` via `certutil` on Windows; Debian/Ubuntu, Arch/CachyOS, and RHEL/Fedora trust stores on Linux with `restorecon -F` on SELinux-enforcing immutable hosts; `/usr/local/share/certs` + `certctl rehash` on FreeBSD; `/Library/Keychains/System.keychain` on macOS).
- **Scoped Split-DNS:** Routes **only** `*.<suffix>` locally—never hijacking public DNS. Configures Windows NRPT + fenced `# BEGIN KOI-MANAGED (<suffix>)` hosts reconciliation (so DoH-enabled Chromium browsers resolve `.internal` too), Linux `systemd-resolved` drop-ins (`Domains=~<suffix>`) + fenced `/etc/hosts`, FreeBSD fenced `/etc/hosts`, or macOS `/etc/resolver/<suffix>`. Local machine FQDNs resolve to `127.0.0.1` locally (taking the loopback Operator path) and to the host's LAN IP for peers.
- **Firewall Automation:** `koi install --machine --apply` configures Windows Firewall Private-profile inbound rules or auto-detects the active Linux firewall (`ufw`, `firewalld`, or `nftables`) and opens `5642/tcp` (Certmesh peer), `443/tcp` (HTTPS front-door), and `5353/udp` (mDNS). `koi uninstall --machine --apply` cleans them up.
- **Home/Away Network Posture:** Evaluates Windows network profile (`Public`/`Private`/`Domain`) and router gateway MAC (`arp` / `/proc/net/route` + `/proc/net/arp` / FreeBSD `netstat -rn` + `arp -an`). On public or untrusted networks, LAN onboarding pauses automatically unless the operator explicitly trusts that network fingerprint. Three onboarding modes balance safety and convenience: `ask` (default on workstations), `timed` (15-minute window), and `relaxed` (homelab mode: always ready on trusted LANs).

---

## 5. Verification & Testing Strategy

- **Architecture Boundary Tests (`tests/architecture_boundaries.rs`):** Statically enforces zero sideways imports between bounded contexts and zero runtime deps in pure crates.
- **Deterministic Simulation Testing (`tests/dst_simulation.rs`):** 50-node Certmesh partition/checkpoint chaos, 200-step `Kernel`/`linqr` chaos, and mDNS packet reorder/duplicate/goodbye simulation.
- **Real-TCP & TLS Integration Suites (`tests/two_daemon_mesh.rs`, `tests/certmesh_peer_wire.rs`, `tests/certmesh_e2e.rs`, `tests/http_sse_e2e.rs`, `tests/workloads_oci.rs`, `crates/koi-k8s/tests/k8s_bridge_e2e.rs`):** End-to-end verification across real loopback TCP sockets, TLS 1.3 SNI routing, one-click fleet onboarding, home/away gates, multiplexed SSE, MCP, OCI engine mocks, and Kubernetes bridge reconciliation.
- **Strict Quality Gate:** `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`.

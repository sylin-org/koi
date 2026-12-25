# Koi architecture blueprint

Koi is a modular Rust monolith built on `linqr`, compiled with `#![forbid(unsafe_code)]`, and aligned with [STACK-0001](adr/STACK-0001-sylin-stack-canon.md), [ADR-048](adr/048-certmesh-signed-roster.md), and [ADR-049](adr/049-koi-runs-only-as-a-service.md).

## 1. Design principles

1. Minimum number of maximally meaningful moving parts. Koi is one modular monolith (`koi`), backed by two foundational crates (`koi-wire` and sans-I/O `koi-roster`) and one optional external bridge (`koi-k8s`).
2. Prepare knowledge ahead of demand and answer from memory. Reads never trigger network or disk I/O. Idle state produces no polling storms and no spurious revisions.
3. One daemon with progressive privilege ([ADR-049](adr/049-koi-runs-only-as-a-service.md)). Per-user installs require no administrator and never touch port 53, firewalls, or OS trust stores. Whole-machine installs opt into Certmesh, TLS `:443`, local `.internal` split-DNS, firewall rules, and automatic machine-wide Web Root CA installation.
4. Say only what the evidence supports. Discovery proves advertisement; a probe proves readiness for one specific endpoint generation; an ML-DSA-65 mutual handshake against a fresh signed roster proves membership. Koi never collapses distinct facts into a single green badge or confuses an unavailable provider with an empty network.
5. Same question, same answer. CLI, HTTP/SSE, MCP, the Night-Garden Web UI, and the read-only LAN Pond all execute the same `linqr` queries under the caller's sealed capability grant.
6. Sans-I/O protocol cores and deterministic simulation testing. Cryptographic trust, peer links, the mDNS cache, and reconciliation state machines are pure functions of `(State, Input, Clock)`, verified under deterministic chaos tests (`tests/dst_simulation.rs`).
7. Enabler, not competitor ([STACK-0001](adr/STACK-0001-sylin-stack-canon.md)). Koi coexists with Avahi, Bonjour, Windows mDNS, Pi-hole, AdGuard, Caddy, Traefik, Docker, Podman, Kubernetes, and Tailscale.

## 2. Workspace and bounded contexts

One [LAN observer](../crates/koi/src/kernel/lan.rs) per daemon owns link selection. Multicast, the HTTPS and DNS coordinator, onboarding and automatic invitation hints consume the same snapshot. [Discovery conventions](../crates/koi/src/kernel/discovery.rs) define which offers are publishable and how to parse a route hint for both HTTPS and Certmesh redial. A hint can locate a candidate. Certmesh still verifies machine identity before any member call.

The Cargo workspace contains four crates, all compiled with `#![forbid(unsafe_code)]` and verified by automated boundary tests ([`tests/architecture_boundaries.rs`](../crates/koi/tests/architecture_boundaries.rs)):

- `koi-wire`: Versioned wire DTOs, 12 `Source` tables, `linqr-wire` query and view contracts, and an optional async `KoiClient` (enabled by the default `client` feature; disable with `default-features = false` for zero `tokio`/`hyper` dependencies).
- `koi-roster` (pure sans-I/O, zero Tokio): ADR-048 cryptographic documents, ML-DSA-65 signing and verification (via `aws-lc-rs`), 24-word recovery sheet derivation (with algorithm-agile backup HKDF slot) and 3-word spot check, canonical roster chain validation, signed roster `tags` + `MeshAclPolicy`, M-of-N keeper quorum co-signing, pure-Rust OpenSSH Ed25519 CA signing, the 4-state/9-event `LinkTable`, invite MACs, and 4-word request phrases.
- `koi-k8s` (optional stateless bridge): Polls annotated Kubernetes `Service` and `EndpointSlice` resources and reconciles offers plus batched readiness observations (`POST /v1/evidence/readiness/batch`) over Koi's public HTTP API, keeping Kubernetes dependencies out of the core daemon.
- `koi` (the DDD monolith binary): Organizes six separated bounded contexts as internal modules with unidirectional dependency rules:

```text
  surfaces (CLI · HTTP/SSE · MCP stdio/HTTP · Night-Garden UI & Pond · HTTPS Coordinator)
       │  listener-bound CallerContext (Role + Principal + NetworkScope)
       ▼
  kernel (linqr Fact Store · Query Engine · Stream Hub · Intent Ledger · StateDir)
       ▲                                                      │
       │ publishes observed Facts         standing watches    │
       │                                  & demand queries    ▼
  ┌────┴──────────┐       ┌─────────────────────┐      ┌────────────────┐
  │   certmesh    │       │       network       │      │   workloads    │
  │ ML-DSA-65 TLS │       │ mDNS · DNS · UDP    │      │ Docker/Podman  │
  │ Door & Links  │       │ Health · TLS Front  │      │ OCI Engine API │
  │ Web PKI/Leafs │       │ (Dynamic SNI :443)  │      │ (Auto-Offers)  │
  └───────────────┘       └─────────────────────┘      └────────────────┘
                                   │
                                   ▼
  platform (ADR-049 service install · OS Web Root CA · Split-DNS ·
            Windows/Linux firewall detection · Home/Away network posture)
```

### Enforced boundary laws

Verified at test time by `crates/koi/tests/architecture_boundaries.rs`:

- `koi-roster` stays free of `tokio`, `axum`, and `hyper`; `koi-wire` stays free of `axum` and server dependencies (and free of `tokio`/`hyper` when compiled with `default-features = false`).
- `certmesh`, `network`, `workloads`, and `platform` never import one another (zero sideways imports). They coordinate only through `kernel` facts and watches and `surfaces` orchestration.
- `surfaces` never hold independent inventories; they map each listener to a `CallerContext` and invoke `kernel` queries, streams, and bounded-context services.

## 3. Ubiquitous language and `linqr` spine

`linqr` (`linqr`, `linqr-wire`, `linqr-stream`, pinned at `0.2.0-rc.2`) is both Koi's public query language and its internal reactive layer.

### Revisioned fact tables (query and watch)

| Table (`snake_case` HTTP) | What each row represents | Key identity |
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

### Occurrence streams (`linqr-stream`)

- `udp.<binding>`: Ordered datagrams from shared host UDP sockets preserving byte-identical repeats and explicit lag/gap markers; never advances global state revisions.
- `activity`: Bounded operational transition ring with explicit gap markers.
- `/v1/watch/ui`: Single multiplexed SSE stream feeding the Night-Garden UI (`table`, `https_info`, `activity`), avoiding HTTP/1.1 6-connection browser starvation.

### Grant-sealed authorization

`kernel` seals mandatory row and role predicates from `CallerContext` before caller filters, counts, or pages execute:

- `Role::Operator`: Full loopback read/write access (CLI, local UI, loopback `https://koi.<machine>.<suffix>`).
- `Role::Workload`: Scoped read, UDP bridge, readiness reporting, and non-reserved offer writes for containers and external bridges (auto-bound on Linux `docker0`/`podman0`/`cni-podman0` or explicit `--workload-bind`).
- `Role::AgentRead`: Read-only and causal explain grant enforced on every MCP call (`koi mcp-serve` and `POST /v1/mcp`).
- `Role::PondReadOnly`: Read-only LAN inspection on `services`, `endpoints`, and `mdns_records` (served on `--pond-bind` and to non-loopback browsers hitting `https://koi.<machine>.<suffix>`).

## 4. Certmesh, local HTTPS routing, and OS integration

### Cryptographic authority and fleet onboarding (ADR-048)

- Founding generates a 24-word recovery sheet (verified by a 3-word spot check), derives the offline ML-DSA-65 recovery key, creates a local operator key and ML-DSA-65 machine identity, signs genesis roster `epoch 0 #1`, and mints a Web Root CA plus a name-constrained Suffix Intermediate CA (`Permitted: .<suffix>, <suffix>`, default `internal`; the root private key is discarded immediately after signing the intermediate).
- Machines outside a space advertise an ambient `_koi-door._tcp` offer over mDNS (preferring IPv4 on dual-stack hosts). Keepers discover eligible machines and can deliver `InviteOffer`s to the selected fleet in one click (`POST /v1/certmesh/invite-fleet`), batch-admitting every auto-accepted knock into a single signed roster.
- Over every joined ML-DSA-65 peer link, the keeper issues a 30-day name-constrained `MachineWebAuthority` scoped to `<machine>.<suffix>` plus the public Web Root CA PEM. Joined members persist their adopted roster `proof_chain`, `MachineWebAuthority`, and Web Root CA to `certmesh.journal.json` and auto-reconnect to their persisted `keeper_hints` on boot. Peer links use TLS 1.3 (`koi-peer/2`) with mandatory hybrid ML-KEM key exchange (zero classical downgrade) and exporter-bound ML-DSA-65 mutual proofs, and carry unicast `RouteGossip` for routed/multi-subnet meshes. See [peer transport and first contact](../SECURITY.md#peer-transport-and-first-contact) and [security features](SECURITY-FEATURES.md).

### Unified dynamic SNI TLS 1.3 router (`TlsFrontDoor`)

Every machine with a Web Root bundle or `MachineWebAuthority` runs a Layer-4 TLS-terminating SNI router (`0.0.0.0:443` in whole-machine mode) serving 30-day wildcard and apex certificates (`<machine>.<suffix>`, `*.<machine>.<suffix>`, carrying SPIFFE URI SANs) via an atomic in-memory `HotSwapCertResolver` (zero-drop certificate rotation and dual-stack PQ readiness). It prefers hybrid `X25519MLKEM768` with graceful classical fallback for older clients, records passive PQ vs. classical handshake telemetry (`GET /metrics`, `GET /v1/crypto/posture`, `GET /v1/crypto/cbom`), supports per-SNI HTTP/2 ALPN passthrough, and forwards decrypted TCP streams bidirectionally (supporting WebSockets transparently):

- `https://koi.<machine>.<suffix>` routes loopback browsers to the local Operator HTTP surface (`127.0.0.1:5641`) and LAN browsers to the read-only Pond surface (`0.0.0.0:5643`).
- `koi map <prefix> <upstream>` (or `PUT /v1/routes`) transactionally persists `routes.json` before updating in-memory routing, projects an authoritative `operator-route` offer (encoding upstream, health path, and locality in `generation`), carries exact `service_id` / `endpoint_id` attribution on `IngressRouteRow`, and projects matching DNS and hosts records immediately. Local HTTP offers from containers are also projected with exact `service_id` / `endpoint_id` attribution while preserving operator-route precedence.
- [Member calls](design/automatic-member-routes.md) and zero-sidecar L4 TCP tunnels share the same TLS port and service name. ALPN selects `koi-mesh/2` with mandatory hybrid ML-KEM key exchange. Koi verifies both machines against the current roster (and local `MeshAclPolicy` tags) and connects only to the application's private IPC endpoint or declared tunnel upstream. Ordinary HTTPS carries no verified machine identity.
- Trust & interop HTTP endpoints expose roster-backed CRL/OCSP (`/v1/certmesh/crl`, `/v1/certmesh/ocsp/{serial}`), loopback ACME v2 with RFC 9773 ARI and 7-day `shortlived` profiles (`/v1/acme/*`), a pure-Rust OpenSSH Ed25519 CA (`/v1/certmesh/ssh/*`), RFC 8484 DoH (`/dns-query`) + RFC 7858 DoT, and live cryptographic posture / CycloneDX 1.6 CBOM (`/v1/crypto/posture`, `/v1/crypto/cbom`).

### Platform integration and network posture (`platform`)

- OS-specific behavior lives behind `PlatformAdapter` implementations (`windows`, `linux-default` for Debian/Ubuntu/Pop!_OS/Arch/CachyOS, `linux-immutable` for OSTree/SELinux such as Bluefin, `linux-openrc` for Alpine/OpenRC, `linux-runit` for Void Linux/`runit`, `linux-nixos` for declarative NixOS `/etc/nixos/koi.nix`, `freebsd` for FreeBSD `rc.d`/`certctl`, and `macos` for `launchd`/Keychain) so core domains stay OS-agnostic.
- When elevated, Koi installs the Web Root CA machine-wide (`LocalMachine\Root` via `certutil` on Windows; Debian/Ubuntu, Arch/CachyOS, and RHEL/Fedora trust stores on Linux with `restorecon -F` on SELinux-enforcing immutable hosts; `/usr/local/share/certs` + `certctl rehash` on FreeBSD; `/Library/Keychains/System.keychain` on macOS).
- Split-DNS routes only `*.<suffix>` locally without touching public DNS. Koi configures Windows NRPT plus fenced `# BEGIN KOI-MANAGED (<suffix>)` hosts reconciliation (so DoH-enabled Chromium browsers resolve `.internal` too), Linux `systemd-resolved` drop-ins (`Domains=~<suffix>`) plus fenced `/etc/hosts`, FreeBSD fenced `/etc/hosts`, or macOS `/etc/resolver/<suffix>`. Local machine FQDNs resolve to `127.0.0.1` locally (taking the loopback Operator path) and to the host's LAN IP for peers.
- `koi install --machine --apply` configures Windows Firewall Private-profile inbound rules or auto-detects the active Linux firewall (`ufw`, `firewalld`, or `nftables`) and opens `5642/tcp` (Certmesh peer), `443/tcp` (HTTPS front-door), and `5353/udp` (mDNS). `koi uninstall --machine --apply` removes those rules.
- Home/away network posture checks the Windows network profile (`Public`/`Private`/`Domain`) and router gateway MAC (`arp`, `/proc/net/route` + `/proc/net/arp`, or FreeBSD `netstat -rn` + `arp -an`). On public or untrusted networks, LAN onboarding pauses automatically unless the operator explicitly trusts that network fingerprint. Three onboarding modes cover workstations and homelabs: `ask` (default on Windows/macOS), `timed` (15-minute window, default on Linux/FreeBSD), and `relaxed` (homelab mode: always ready on trusted LANs).

## 5. Verification and testing strategy

- Architecture boundary tests (`tests/architecture_boundaries.rs`): Statically enforce zero sideways imports between bounded contexts and zero server/runtime leaks in pure crates.
- Deterministic simulation testing (`tests/dst_simulation.rs`): Covers 50-node Certmesh partition/checkpoint chaos, 200-step `Kernel`/`linqr` chaos, and mDNS packet reorder, duplicate, and goodbye simulation.
- Real-TCP and TLS integration suites (`tests/two_daemon_mesh.rs`, `tests/certmesh_peer_wire.rs`, `tests/certmesh_e2e.rs`, `tests/http_sse_e2e.rs`, `tests/workloads_oci.rs`, `tests/operational_independence.rs`, `crates/koi-k8s/tests/k8s_bridge_e2e.rs`): End-to-end verification across real loopback TCP sockets, TLS 1.3 SNI routing, one-click fleet onboarding, home/away network checks, multiplexed SSE, MCP, OCI engine mocks, offline loopback lifecycle, and Kubernetes bridge reconciliation.
- Quality gate: `cargo fmt --all -- --check && cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`.

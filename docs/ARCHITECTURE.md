# Koi architecture blueprint

Koi is a modular Rust monolith built on `linqr`, compiled with `#![forbid(unsafe_code)]`, and aligned with [STACK-0001](adr/STACK-0001-sylin-stack-canon.md), [ADR-048](adr/048-certmesh-signed-roster.md), and [ADR-049](adr/049-koi-runs-only-as-a-service.md).

## 1. Design principles

1. Minimum number of maximally meaningful moving parts. Koi is one modular monolith (`koi`), backed by two foundational crates (`koi-wire` and sans-I/O `koi-roster`) and one optional external bridge (`koi-k8s`).
2. Prepare knowledge ahead of demand and answer from memory. Fact-table queries read in-memory snapshots. Explicit probes and federated queries perform network I/O. Idle state produces no polling storms and no spurious revisions.
3. One daemon with progressive privilege ([ADR-049](adr/049-koi-runs-only-as-a-service.md)). Per-user installs require no administrator and never touch port 53, firewalls, or OS trust stores. Whole-machine installs opt into Certmesh, TLS `:443`, local `.internal` split-DNS, firewall rules, and automatic machine-wide Web Root CA installation.
4. Say only what the evidence supports. Discovery proves advertisement; a probe proves readiness for one specific endpoint generation; an ML-DSA-65 mutual handshake against a fresh signed roster proves membership. Koi never collapses distinct facts into a single green badge or confuses an unavailable provider with an empty network.
5. Same question, same answer. CLI, HTTP/SSE, MCP, the Night-Garden Web UI, and the read-only LAN Pond all execute the same `linqr` queries under the caller's sealed capability grant.
6. Sans-I/O protocol cores and deterministic simulation testing. Cryptographic trust, peer links, the mDNS cache, and reconciliation state machines are pure functions of `(State, Input, Clock)`, verified under deterministic chaos tests (`tests/dst_simulation.rs`).
7. Coexistence ([STACK-0001](adr/STACK-0001-sylin-stack-canon.md)). Koi coexists with Avahi, Bonjour, Windows mDNS, Pi-hole, AdGuard, Caddy, Traefik, Docker, Podman, Kubernetes, and Tailscale.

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

Koi pins LinqR `v0.3.0` across its query, stream, codec, tracing and filesystem adapters. `linqr-codec` parses `ask` and `watch` clauses against a catalog for the caller's scope. The daemon compiles the resulting `WireQuery` through `Questions` into a `PreparedAnswer`. The tracing monitor records error kinds only. `ask --mesh` combines independently authorized answers in the CLI. It never expands a remote server's permit.

The default `koi-wire` feature, `client`, provides HTTP/SSE, `OfferSession`, peer discovery and member IPC. `tls` adds HTTPS and `jwt` adds ES256 verification. The [SDK guide](../crates/koi-wire/README.md) describes the runtime-free build.

### KOI/2 member connections

The [router](../crates/koi/src/surfaces/mesh.rs) owns admission limits, route selection and revalidation. [Session setup](../crates/koi/src/surfaces/mesh/lifecycle.rs) gives TCP, TLS, member proof and peer admission one five-second outbound deadline. The receiving side shares its own setup deadline across verification, local application admission and its acknowledgement. The IPC preface and delivery of `READY` retain their own bounds.

[Socket tuning](../crates/koi/src/tcp.rs) requests `TCP_NODELAY` once per connection. If the OS declines the option, the same stream proceeds with its current settings. No transport error is retried. [Proof](../crates/koi/src/surfaces/mesh/proof.rs) binds both machines to the TLS channel. [Admission](../crates/koi/src/surfaces/mesh/admission.rs) requires the exact local response and the peer's acceptance before handing the caller a usable stream. The [relay](../crates/koi/src/surfaces/mesh/relay.rs) stops on revocation, route withdrawal or a closed stream.

For local diagnosis, enable `koi::surfaces::mesh=debug`. The `member session outcome` event reports the final phase and OS error separately from a failed tuning request. It is emitted on failure or when tuning was unavailable, after the session ends. No application content or peer identifiers are recorded by this event.

### Revisioned fact tables (query and watch)

| Table (`snake_case` HTTP) | What each row represents | Key identity |
| :--- | :--- | :--- |
| `services` | Logical service across observers (mDNS, OCI offer, explicit intent) | `service_id` (stable across container recreation) |
| `endpoints` | Concrete reachable/local binding of a service at a specific generation | `endpoint_id` |
| `evidence` | Attributed observations (mDNS claim, HTTP/TCP probe, K8s EndpointSlice, TLS status) with observer, scope, time, and expiry | `evidence_id` |
| `mdns_records` | Raw DNS-SD observations per interface/link for live network inspection | `record_id` |
| `dns_records` | Effective local zone records (mesh names, mapped routes, operator records) with owner precedence | `record_id` |
| `machines` | Certmesh roster members + local machine identity, duties, web-root status, adopted epoch/number | `machine_key_id` |
| `links` | Live peer link state (`no_address`, `calling`, `joined`, `refused`), proven address, reachability | `peer_key_id` |
| `knocks` | Pending join requests arriving during an active join window with verification evidence | `request_id` |
| `offers` | Admitted workload/app/door intents (owner, stable ID, generation, listener, readiness & exposure policy, lifetime) | `offer_id` |
| `udp_bindings` | Active host UDP socket bindings and subscriber demand | `binding_key` |
| `attention` | Computed human-actionable items (pending knocks, single/missing keeper, stale roster, weak evidence, clock skew, unverified recovery sheet) | `attention_id` |
| `views` | Saved portable `linqr` questions persisted in `StateDir` and shared across UI, CLI, and MCP | `view_id` |

### Watches and standing demand

Each table declares a `#[linqr(key)]` string identity. Ordinary watches coalesce unchanged answers. The [keyed watch](API.md#keyed-change-streams) uses `KeyedView::preserving_baseline_order` to emit a complete baseline and incremental edits. Coverage changes reset the baseline. These streams represent current state. Use occurrence streams for events where repeated identical values matter.

The UI multiplexes table streams with `SelectAll` instead of spawning a task per table per tab. Each visible table carries its total count and a truncation flag at 1,024 rows. Internal standing queries share a `Router<OfferRow>` so providers can react to changes in offer demand.

### Occurrence streams (`linqr-stream`)

- `udp.<binding>`: Ordered datagrams from shared host UDP sockets preserving byte-identical repeats and explicit lag/gap markers; never advances global state revisions.
- `activity`: Bounded operational transition ring with explicit gap markers.

### Grant-sealed authorization

`kernel` builds a sealed `Permit` from `CallerContext`. A row predicate limits the input, `Guard` checks how columns may be used, and `Veil` masks projected values. MCP derives `_meta["koi/schemas"]` from the discovery permit. The server checks each query again.

[`verify_grants`](../crates/koi/tests/verify_grants.rs) uses dev-only `linqr/verify` to prove that Pond inventory implies LAN and mDNS, Operator visibility strictly contains Pond visibility, workload owner namespaces are disjoint from reserved owners, and scoped agent reads are narrower than unscoped reads. A fifth test checks MCP schema visibility against the caller's grant.

- `Role::Operator`: Full loopback read/write access (CLI, local UI, loopback `https://koi.<machine>.<suffix>`).
- `Role::Workload`: Scoped read, UDP bridge, readiness reporting, and non-reserved offer writes for containers and external bridges (auto-bound on Linux `docker0`/`podman0`/`cni-podman0` or explicit `--workload-bind`).
- `Role::AgentRead`: Read-only and causal explain grant enforced on every MCP call (`koi mcp-serve` and `POST /v1/mcp`).
- `Role::PondReadOnly`: Read-only LAN inspection on `services`, `endpoints`, and `mdns_records` (served on `--pond-bind` and to non-loopback browsers hitting `https://koi.<machine>.<suffix>`).

### Reconciliation and readiness

`linqr-fs` wakes the `routes.d` reconciler on filesystem changes. The daemon sleeps until pending expiry deadlines, and mDNS uses its next protocol deadline. Linux routing netlink, FreeBSD routing sockets and Windows IP Helper interface notifications (via `if-watch`) wake the LAN selector on address changes. The selector coalesces bursts for 100 ms and re-reads the local interface policy. Scheduled checks back off to 30 seconds and cover missed notifications, unavailable sockets and other platforms. `--no-oci` skips automatic container bridge discovery. The health prober still schedules checks for active targets.

Koi advertises its selected HTTPS front door under a dedicated mDNS SRV target, `koi.<machine>.local`. The OS may publish several addresses under `<machine>.local` on a dual-connected host. Those records must not replace the selected listener address. The public route label, signed member name and HTTPS URL remain unchanged. A service alias still requires the announcement to match the proven address of a joined peer.

The intent ledger feeds failed health observations to `SustainedTracker`. Readiness reflects current evidence immediately. A failure must persist through the grace period (10 seconds by default) before Koi raises a readiness attention item. Recovery or loss of the matching generation clears the episode.

### Clocks and resume

Signed messages, certificate and roster validity, API observations and activity
use current Unix time. Local leases, readiness deadlines and mDNS TTLs use elapsed
time. The production clock compares adjacent wall and monotonic samples. It
counts a forward gap of at least one second toward elapsed time once, and
never subtracts a backward correction. A two-second timer bounds detection
during network silence. On platforms where monotonic time advances in sleep,
a gap of more than ten seconds between samples also triggers recovery.

Resume wakes deadline and signed-freshness consumers. The reconnect worker
retires existing sockets and proof-derived routes, clears retry delays and
uses normal authenticated dials. No membership or trust checks are bypassed.
In deterministic runs, use `ManualClock::set_ms` for ordinary simulation
progress and `step_wall_ms` for suspend or a clock correction.

## 4. Certmesh, local HTTPS routing, and OS integration

The HTTP surface decodes requests and dispatches to `certmesh/identity.rs`, `certmesh/acme.rs` and `certmesh/ssh_ca.rs` for key custody, signing and validation. The kernel holds the separate workload grant registry. With a state directory the daemon restores JWT signing keys, ACME accounts and orders, renewal data and token digests. See [credential lifetimes](SECURITY-FEATURES.md#workload-credentials-and-key-storage).

### Cryptographic authority and fleet onboarding (ADR-048)

- Founding generates a 24-word recovery sheet (verified by a 3-word spot check), derives the offline ML-DSA-65 recovery key, creates a local operator key and ML-DSA-65 machine identity, signs genesis roster `epoch 0 #1`, and mints a Web Root CA plus a name-constrained Suffix Intermediate CA (`Permitted: .<suffix>, <suffix>`, default `internal`; the root private key is discarded immediately after signing the intermediate).
- Machines outside a space advertise an ambient `_koi-door._tcp` offer over mDNS (preferring IPv4 on dual-stack hosts). Keepers discover eligible machines and can deliver `InviteOffer`s to the selected fleet in one click (`POST /v1/certmesh/invite-fleet`), batch-admitting every auto-accepted knock into a single signed roster.
- When the selected LAN IPv4 address changes, the moving daemon retires connections bound to the previous source and immediately schedules a fresh authenticated dial to those peers. A temporary gap with no address preserves the prior selection for comparison. Only a successful handshake establishes the new peer address. Route gossip uses the live authenticated channel and cannot move an existing TCP connection. Superseded connections cannot publish or erase the replacement's routes.
- Over every joined ML-DSA-65 peer link, the keeper issues a 48-hour name-constrained `MachineWebAuthority` scoped to `<machine>.<suffix>` plus the public Web Root CA PEM. Joined members persist their adopted roster `proof_chain`, `MachineWebAuthority`, and Web Root CA to `certmesh.journal.json` and auto-reconnect to their persisted `keeper_hints` on boot. Peer links use TLS 1.3 (`koi-peer/2`) with mandatory hybrid ML-KEM key exchange (zero classical downgrade) and exporter-bound ML-DSA-65 mutual proofs, and carry unicast `RouteGossip` for routed/multi-subnet meshes. See [peer transport and first contact](../SECURITY.md#peer-transport-and-first-contact) and [security features](SECURITY-FEATURES.md).

### Unified dynamic SNI TLS 1.3 router (`TlsFrontDoor`)

The SNI hot path normalizes the hostname in a 253-byte stack buffer and resolves the upstream and ALPN policy in one lookup. [The allocation test](../crates/koi/tests/tls_front_hotpath.rs) measures zero heap allocations for those lookups. The measurement excludes the TLS handshake.

Every machine with a Web Root bundle or `MachineWebAuthority` runs a Layer-4 TLS-terminating SNI router (`0.0.0.0:443` in whole-machine mode) serving 48-hour wildcard and apex certificates (`<machine>.<suffix>`, `*.<machine>.<suffix>`, carrying SPIFFE URI SANs) via an atomic in-memory `HotSwapCertResolver` (zero-drop certificate rotation). It prefers hybrid `X25519MLKEM768` with graceful classical fallback for older clients, records passive PQ vs. classical handshake telemetry (`GET /metrics`, `GET /v1/crypto/posture`, `GET /v1/crypto/cbom`), supports per-SNI HTTP/2 ALPN passthrough, and forwards decrypted TCP streams bidirectionally (supporting WebSockets transparently):

- `https://koi.<machine>.<suffix>` routes loopback browsers to the local Operator HTTP surface (`127.0.0.1:5641`) and LAN browsers to the read-only Pond surface (`0.0.0.0:5643`).
- `koi map <prefix> <upstream>` (or `PUT /v1/routes`) transactionally persists `routes.json` before updating in-memory routing, projects an authoritative `operator-route` offer (encoding upstream, health path, and locality in `generation`), carries exact `service_id` / `endpoint_id` attribution on `IngressRouteRow`, and updates the in-memory zone and any active hosts fallback. Local HTTP offers from containers are also projected with exact `service_id` / `endpoint_id` attribution while preserving operator-route precedence.
- [Member calls](design/automatic-member-routes.md) and zero-sidecar L4 TCP tunnels share the same TLS port and service name. ALPN selects `koi-mesh/2` with mandatory hybrid ML-KEM key exchange. Koi verifies both machines against the current roster and connects only to the application's private IPC endpoint or declared tunnel upstream. Ordinary HTTPS carries no verified machine identity.
- Koi serves loopback ACME v2 with renewal information, an OpenSSH Ed25519 CA and DNS over HTTPS at `/dns-query`.
- Signed roster removal closes authenticated `koi-peer/2` and `koi-mesh/2` connections as soon as a node adopts the removal. Browsers do not verify the roster. A removed member can still use its name-constrained machine authority until expiry, at most 48 hours from issuance. Older certificates retain their original expiry. A compromised keeper with the suffix signing key requires replacement of the trusted CA.
- Delegation and reclaim authenticate the expected keeper. The recipient stages a fresh local ML-DSA-65 key and co-signs the next roster. The holder commits that roster and clears its old key in one journal update before distributing the proof. A lost reply can delay activation until sync. Check both machines before retrying and use the offline recovery sheet if the new holder is unreachable.
- The daemon requires mutual roster membership and hybrid post-quantum key exchange on `koi-mesh/2` for `koi call` and `koi tunnel`. Signed tag ACL evaluation (`MeshAclPolicy`) and M-of-N keeper quorum signatures are library primitives in `koi-roster`. Daemon connections and governance do not enforce these policies.

### Platform integration and network posture (`platform`)

See [adapter contracts and verification](design/adapter-contracts.md) for effective service plans, ownership rules, failure handling and the cross-platform test matrix.

- OS-specific behavior lives behind `PlatformAdapter` implementations (`windows`, `linux-default` for Debian/Ubuntu/Pop!_OS/Arch/CachyOS, `linux-immutable` for OSTree/SELinux such as Bluefin, `linux-openrc` for Alpine/OpenRC, `linux-runit` for Void Linux/`runit`, `linux-nixos` for declarative NixOS `/etc/nixos/koi.nix`, `freebsd` for FreeBSD `rc.d`/`certctl`, and `macos` for `launchd`/Keychain) so core domains stay OS-agnostic.
- When elevated, Koi installs the Web Root CA machine-wide (`LocalMachine\Root` via `certutil` on Windows; Debian/Ubuntu, Arch/CachyOS, and RHEL/Fedora trust stores on Linux with `restorecon -F` on SELinux-enforcing immutable hosts; `/usr/local/share/certs` + `certctl rehash` on FreeBSD; `/Library/Keychains/System.keychain` on macOS).
- `NetworkRuntime` maintains one in-memory zone from published offers even when UDP/TCP is disabled or fails to bind. DNS and DoH share the zone. Certmesh publishes a remote address only for a listed, healthy member with a joined, address-proven link matching that machine. The coordinator withdraws records on roster expiry, clock skew, loss of proof or removal. Dynamic answers have a 30-second TTL. Local front-door names use loopback for local callers.
- Certmesh pushes signed roster proofs and current route snapshots over authenticated unicast links. On reconnect the peers compare versions and reconcile proof chains. A route advertisement alone cannot authorize a new address. Hostname polling runs every 30 seconds and on link changes, including with `--no-mdns`.
- `--os-dns auto` installs a static native suffix rule when available. Unix machine services use `127.0.0.1:5354` for systemd-resolved, macOS resolver files or FreeBSD local_unbound. Windows uses `127.0.0.1:53` and NRPT plus ephemeral hosts pending the browser drill. See [resolver policies](GUIDE.md#repair-system-trust-and-dns) for `native`, `hosts` and `off`.
- The serialized trust worker verifies native configuration before removing a legacy hosts fence. Only hosts-backed methods watch the file. Shutdown drains the writer and removes its fences while retaining the Web Root and native rule. After an abrupt stop the next elevated automatic startup uses durable receipts for cleanup. Offline machine uninstall retires all three resources after service removal.
- The [Windows task adapter](../crates/koi/src/platform/windows/task.rs) registers both machine and per-user daemons with [Task Scheduler priority 4](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-priority-settingstype-element) for normal CPU, I/O and memory scheduling. The default background setting (7) can leave a ready task waiting longer than the entire member handshake budget during a parallel build. Privileges and startup triggers remain scope-specific. Applying the standard install again replaces a recognized older registration and verifies its priority. Copying a binary alone leaves existing task settings intact.
- `koi install --machine --apply` configures Windows Firewall Private-profile inbound rules or auto-detects the active Linux firewall (`ufw`, `firewalld`, or `nftables`) and opens `5642/tcp` (Certmesh peer), `443/tcp` (HTTPS front-door), and `5353/udp` (mDNS). `koi uninstall --machine --apply` removes those rules.
- Home/away network posture checks the Windows network profile (`Public`/`Private`/`Domain`) and router gateway MAC (`arp`, `/proc/net/route` + `/proc/net/arp`, or FreeBSD `netstat -rn` + `arp -an`). On public or untrusted networks, LAN onboarding pauses automatically unless the operator explicitly trusts that network fingerprint. Three onboarding modes cover workstations and homelabs: `ask` (default on Windows/macOS), `timed` (15-minute window, default on Linux/FreeBSD), and `relaxed` (homelab mode: always ready on trusted LANs).

## 5. Verification and testing strategy

- Architecture boundary tests (`tests/architecture_boundaries.rs`): Statically enforce zero sideways imports between bounded contexts and zero server/runtime leaks in pure crates.
- Deterministic simulation testing (`tests/dst_simulation.rs`): Covers 50-node Certmesh partition/checkpoint chaos, 200-step `Kernel`/`linqr` chaos, and mDNS packet reorder, duplicate, and goodbye simulation.
- Real-TCP and TLS integration suites (`tests/two_daemon_mesh.rs`, `tests/certmesh_peer_wire.rs`, `tests/certmesh_e2e.rs`, `tests/http_sse_e2e.rs`, `tests/workloads_oci.rs`, `tests/operational_independence.rs`, `crates/koi-k8s/tests/k8s_bridge_e2e.rs`): End-to-end verification across real loopback TCP sockets, TLS 1.3 SNI routing, one-click fleet onboarding, home/away network checks, multiplexed SSE, MCP, OCI engine mocks, offline loopback lifecycle, and Kubernetes bridge reconciliation.
- Quality gate: `cargo fmt --all -- --check && cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`.

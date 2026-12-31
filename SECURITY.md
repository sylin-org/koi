# Security policy

Koi operates local discovery, naming, readiness checks, UDP bridging, local HTTPS routing, and private-space trust for networks administered by the machine owner. Finding a service on a network does not make it authorized, reachable, or trusted.

This document describes the security model and exact current behavior of Koi `2.0.0`. For an overview of shipped cryptographic and security capabilities (post-quantum key exchange, live CycloneDX 1.6 CBOM, ACME v2/ARI, OpenSSH CA, DoH, and authenticated L4 mesh), see [docs/SECURITY-FEATURES.md](docs/SECURITY-FEATURES.md).

## Report a vulnerability

Report privately using GitHub's repository Security Advisory flow or email hello@sylin.org with "koi security" in the subject. Include the affected version or commit, impact, and a minimal sanitized reproduction. Do not put an unfixed vulnerability, private key, or recovery words in a public issue.

Coordinate disclosure with the maintainer. There is no guaranteed response SLA.

## Release status and ADR-048 target spec

Koi is currently `2.0.0`. Its long-term Certmesh security design is recorded in [ADR-048](docs/adr/048-certmesh-signed-roster.md), [docs/spec/certmesh-format.md](docs/spec/certmesh-format.md), [docs/spec/certmesh-security.md](docs/spec/certmesh-security.md), and the [STRIDE threat-model traceability matrix](docs/spec/threat-model.md).

Several hardening controls described in `docs/spec/certmesh-security.md` remain opt-in or partially staged in `2.0.0`:
- Dedicated non-root service accounts: opt-in on Linux systemd via `koi install --machine --service-user koi` (renders `User=koi`, `Group=koi`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `--no-auto-system-trust` for steady-state least privilege after one-shot root CA/DNS setup). Default `koi install --machine` still runs as `root` / `SYSTEM` to keep zero-config `/etc/hosts` and OS trust-store reconciliation automatic.
- Local authority Unix/named-pipe sockets (`/run/koi/certmesh.sock` separate from `/var/run/koi-mesh.sock`).
- Standby recovery keys and ACME guest bindings. (Hardware-backed FIDO2/OpenSSH `sk-ssh-ed25519@openssh.com` proposal co-signature verification is available via `koi_roster::sshsig` and `POST /v1/certmesh/approval/verify-sshsig`.)

Read the sections below as the exact behavior of the current codebase before evaluating a pilot or installing on a real host.

## Installation profiles

The default machine install assumes trusted local callers. For Windows or systemd, `koi install --machine --hardened` combines a rotating Operator token and OS-backed journal sealing. The Windows protected installer restricts the machine state directory to SYSTEM and administrators. Review existing file ACLs and backups separately. The token also works independently via `--require-token`. Check [bootstrap and restart behavior](docs/OPERATIONS.md) before changing installed consumers. Neither mode silently enrolls an authenticator.

## Optional operator approval

A durable operator can [enroll an authenticator](docs/GUIDE.md#authenticator-approval)
for individual admissions, removals, renames, duty changes and delegations.
This control starts **off**. It is independent of `--require-token` and never
identifies an OS user. Secure the Operator listener before enrollment. Anyone
with Operator access could enroll first or replace a pending setup. Treat
the enrollment QR, secret, URI and journal as private key material.

Koi checks the reviewed proposal and roster under the signing lock and commits
the accepted step with the decision. A TOTP code proves possession of a shared
secret. It does **not** sign the displayed content. Malware with a live code
and Operator access can race the operator. Anyone controlling the host or
restoring an old journal can defeat local checks. Use the recovery sheet to
reset authority after losing the device. See [limits and transfer behavior](docs/spec/certmesh-security.md#operator-approval-in-hardened-mode).

## Listener and caller authentication matrix

The [v1 contract](docs/spec/README.md) lists listener roles before owner, scope and token checks. KOI/2 preface parsing checks syntax only. A matching label, key ID or READY line never substitutes for authentication of the local IPC peer or validation of the mesh connection.

Koi assigns a static `CallerContext` (`Role`, `principal`, and optional `network_scope`) per bound HTTP listener and evaluates row and capability grants inside the kernel before caller filters or projections run. Each listener checks `Host`, rejects mismatched origins and same-site or cross-site browser fetches on unsafe methods, and caps concurrent SSE responses at 64. These browser defenses cannot authenticate a local process. The built-in UI denies framing and object loading. Only same-origin scripts and styles run. The UI uses external ES modules with a non-executable JSON bootstrap, accepts HTTP(S) web links without credentials, and displays server-supplied SVG previews in isolated image elements. The browser blocks inline scripts, style attributes and external network resources.

With `koi serve --require-token --data-dir <private-dir>`, all Operator `/v1/*` requests require a bearer, including read-only calls, browser streams and HTTP MCP. Koi generates 32 fresh random bytes after binding and atomically writes their unpadded base64url encoding to `operator-127.0.0.1-5641.token` for the default listener. Restart invalidates the previous token. Unix creates the file with mode 0600. On Windows protect the parent directory with private ACLs. Anyone who can read the file or execute code in the UI origin can act as Operator. The token is a shared capability. No OS user identity is inferred. The UI shell and health probe remain public. Workload and Pond receive no extra permissions from an Operator bearer. See [CLI and UI bootstrap](docs/GUIDE.md#optional-operator-token).

| Listener | Default bind (`koi serve` / machine install) | Assigned role | Authentication & current exposure |
| :--- | :--- | :--- | :--- |
| Operator HTTP/SSE & UI | `127.0.0.1:5641` / `127.0.0.1:5641` | `Role::Operator` | Loopback listener only. By default any local process able to reach `127.0.0.1:5641` has full operator access (Certmesh ceremonies, routes, DNS, UDP). Never bind `--bind` to `0.0.0.0`. |
| Linux container bridge | Auto-bound on `docker0`, `podman0`, `cni-podman0` at port `5641` (or `--workload-bind`) | `Role::Workload` | Scoped to container bridge IP. Can read non-Certmesh tables, stream/send UDP, report readiness, and write `PUT /v1/offers` for non-reserved owners. Returns `403` on reserved host owners (`mdns`, `docker`, `podman`, `kubernetes`, `k8s:`, `koi-routes`, `koi-door`, `operator-route`), durable DNS, private Certmesh tables, and Certmesh mutations. |
| Windows/macOS Docker Desktop | Proxies `host.docker.internal:5641` to host `127.0.0.1:5641` | `Role::Operator` | Because Docker Desktop forwards container traffic onto host loopback, the container can reach the Operator socket. The bridge hostname is refused there, but a native caller can set a loopback Host. Enable `--require-token` when local callers are untrusted. Start `--workload-bind` on a separate port if you need `Role::Workload` isolation for containers on Windows or macOS. |
| LAN Pond HTTP | Off / `0.0.0.0:5643` | `Role::PondReadOnly` | Unauthenticated to any host able to reach port `5643`. Read-only on `services`, `endpoints`, and `mdns_records` (scoped to `lan`/`mdns`), plus redacted `/v1/routes` and `/v1/certmesh/https-info`, and public CA/onboarding downloads. Firewall automation does not open `5643/tcp`, but hosts with no firewall expose it on the LAN. |
| TLS 1.3 SNI front-door | Off / `0.0.0.0:443` | `Role::Operator` (loopback) or `Role::PondReadOnly` (LAN) | Terminates TLS 1.3 with no client certificates. On `koi.<machine>.<suffix>`, loopback peers route to `Role::Operator` and non-loopback peers route to unauthenticated `Role::PondReadOnly`. Routes mapped with `--loopback-only` reject non-loopback peers before proxying. The peer address is canonicalized before the loopback check, including IPv4-mapped IPv6 addresses. |
| Mapped HTTPS upstream | Application socket | No verified caller | Koi opens a new connection. An upstream may see loopback for every caller. Neither that address nor forwarding headers establish Local or Mesh. Keep sensitive endpoints off this path. |
| [Automatic member calls](docs/design/automatic-member-routes.md) | Machine daemon and private application IPC | Verified remote machine | A separate ALPN protocol on the existing TLS port requires mutual proof against a fresh shared roster. The receiving application must explicitly listen on private IPC and enforce policy. Unix local socket users and privileged Windows pipe clients can initiate calls as their machine. No user identity is asserted. |
| MCP HTTP / stdio | `POST /v1/mcp` and `koi mcp-serve` | `Role::AgentRead` | Rejected (`403`) on `PondReadOnly`. Forces `Role::AgentRead` on every call; MCP tools can query state and run `koi_explain`, and cannot mutate records or approve Certmesh trust. |
| Certmesh peer listener | `127.0.0.1:5642` / `0.0.0.0:5642` | Roster peer | ML-DSA-65 mutual challenge-response verified against the space pin, signed roster, and freshness window. TLS 1.3 only, with ALPN `koi-peer/2` and exporter-bound machine signatures. |
| Local DNS | Off / `127.0.0.1:53` | Local resolver | Loopback UDP/TCP DNS serving only the configured local suffix (default `.internal`). |

To avoid exposing LAN Pond completely during manual runs, omit `--pond-bind` and either omit `--tls-bind` or bind `--tls-bind 127.0.0.1:443`.

### Member IPC and revocation

On Windows Koi runs the system `whoami.exe /user /fo csv /nh` command and requires a successful response with exactly one record and the SYSTEM SID (`S-1-5-18`) before creating the first instance of `\\.\pipe\koi-mesh-v1`. The safe pipe API uses the default SYSTEM descriptor. Koi does not supply a custom SDDL or grant additional write access. Remote clients are rejected, every role must write first and a replacement server instance is created before handing off a connection. Administrators are within the local trust boundary. Clients must independently verify the server. Each service prefix may have eight idle registrations, subject to a shared 64-registration ceiling. Test pipes use unique disposable names without claiming the service identity.

A roster change, shutdown, lost route, or expired freshness cancels affected calls. Unix service socket replacement is checked separately once per second, initially after half a second.

## Route diagnostics

Ordinary explain calls perform no active checks. The local Operator POST and unscoped read-only MCP tool can explicitly request a diagnostic. Koi selects a visible HTTPS route, checks every OS resolver answer against it, rechecks the selection, and connects only to its pinned address. A remote route needs port 443 and a matching joined, address-proven Certmesh link. A roster name plus mDNS alone is insufficient. Local routes must use the loopback front door.

The diagnostic verifies TLS against the Koi Web Root and sends only `HEAD /` with no credentials or redirect handling. It cannot establish browser trust or authenticated caller status. One shared slot, a ten-second interval and two-second stage deadlines bound the work. The slot remains held if an OS lookup outlives its deadline. Diagnostic results do not submit readiness evidence.

## API clients and workload boundaries

The CLI shares the bounded HTTP client with library callers. MCP stdio readers cap each line before parsing and close on excess input.

### Rust client HTTPS

The optional `koi-wire/tls` feature verifies the requested server name and certificate chain against the caller’s explicit PEM trust bundle. Missing or invalid trust fails closed. Never bootstrap trust by fetching a root over an unverified connection. The client does not follow redirects.

### Offer identities and time

Revoking a workload grant wakes open watches, lifecycle and UDP event streams. Expiring grants are rechecked on clock notifications and at least once per second while polled. Buffered data already delivered to the transport cannot be recalled. TCP mesh relays stop on registration removal or replacement and roster invalidation. SSH CA trust lines are process-local and need refreshing after restart.

The ledger rejects conflicting service or endpoint identities before publication and enforces capacity ceilings (`256` concurrent owners per namespace, `2,048` offers per owner and `64` observers per endpoint). A workload cannot acquire a sibling’s evidence by choosing a colliding ID. Offers declaring `lifetime: "lease"` expire automatically after `lease_ttl_ms` (default `60,000` ms) unless renewed; `session` and `durable` offers remain owner-replaced state without automatic persistence. Evidence deadlines, lease expiry, and daemon uptime use elapsed monotonic time anchored to the initial wall epoch. Correct the system clock before startup. Restart after a large clock correction to refresh the epoch, as signed timestamps can otherwise disagree with other hosts.

- A Workload readiness batch is checked against live endpoint ownership and network grants under the ledger lock before any mutation. Host observer names are reserved. The unrestricted bridge remains a shared application namespace. Use separately scoped callers to isolate application owners. The in-process OCI watcher publishes inventory as a host provider.

### Kubernetes bridge

The bridge CLI requires explicit CA trust for HTTPS and only accepts bearer credentials on HTTP for loopback destinations. Its Koi and Kubernetes clients use separate tokens and trust bundles. Only load trusted kubeconfig files. They can select local files and credential destinations. Authentication plugins are never executed. The CLI omits token values from help, and Kubernetes HTTP error bodies are excluded from published coverage. A local proxy and the local Operator API remain trusted endpoints. Scope Kubernetes read permissions to the required namespaces.

## Peer transport and first contact

Local ceremonies and authenticated peer changes commit through the same locked state. A journal failure prevents the candidate roster from being projected or relayed. Address hints only select dial targets. Peer authentication and signed membership checks remain mandatory.

Every peer frame, including an initial invite, travels inside TLS 1.3. Both endpoints require `koi-peer/2` and hybrid post-quantum ML-KEM key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, or `SecP384r1MLKEM1024`); classical-only key exchange is rejected with no v1 or classical downgrade. The same PQ-only policy applies to `koi-mesh/2`. Each runtime generates an ephemeral P-256 certificate in memory, separate from Web PKI. Koi validates the certificate against itself and checks the handshake signature. TLS resumption is disabled. The 32-byte exporter uses the label `koi-peer-v2-channel-binding`. Each ML-DSA-65 signature covers the v2 domain, signer role, both nonces, recipient key ID, exporter, channel mode and signer’s acceptance decision. The server echoes the requested mode. Transfer, reclaim and live links require mutual roster acceptance.

An outside machine has no pre-established machine pin. A successful TLS handshake alone establishes no roster authority. Initial invitation delivery protects against passive observation but cannot identify an unknown recipient on a hostile LAN. Confirm the destination independently before sending a join secret. Keep the invite policy restrictive on unfamiliar networks. Upgrade both ends together before attempting membership changes.

- Peer frame debug output identifies the message type and redacts the payload. Ceremony debug output also hides join tokens, recovery material and delegated keys. Redaction does not protect the contents of saved journals.
- Delegation and reclaim authenticate the expected keeper. The recipient stages a fresh local ML-DSA-65 key and co-signs the next roster. The holder commits that roster and clears its old key in one journal update before distributing the proof. A lost reply can delay activation until sync. Check both machines before retrying and use the offline recovery sheet if the new holder is unreachable.
- Koi limits knock and invitation queues and per-IP admission attempts. Peer cryptography and local ceremonies use bounded blocking jobs. Secret buffers are cleared on drop where Koi owns them, including temporary journal JSON, invitation payloads and decoded key material. This does not erase external copies in clients, OS caches or backups. PEM export replaces key files from private temporary files (Unix mode `0600`).

## Key custody, PKI lifetimes, and revocation limits

- Machine identities and roster signatures use ML-DSA-65 (FIPS 204) via `aws-lc-rs`. Offline recovery authority derives from a 24-word recovery sheet generated when founding a space; the same entropy also supports domain-separated HKDF derivation of an independent 32-byte non-lattice backup seed (`koi-certmesh/recovery-backup-key/v1`) for future hash-based recovery agility without changing the human recovery sheet.
- In `filesystem_only` mode (default), active keys (`machine_key`, `operator_key`, `suffix_ca_key_pem` and the `machine_authority` key) are base64/PEM inside `<data_dir>/certmesh.journal.json`. SHA-256 checksums provide no confidentiality. Protect this file and the optional authenticator seed like a private key.
- [Optional journal sealing](docs/GUIDE.md#journal-sealing) encrypts the entire journal payload with AES-256-GCM and a 32-byte random key. Koi generates a fresh 96-bit nonce per write, binds the filename and format as associated data and authenticates before deserialization. Startup migrates plaintext schemas 1 and 2 atomically before publishing restored state. A missing key for a sealed journal, bad tag, wrong key or failed migration stops startup.
- The Windows task protects its key with [DPAPI CurrentUser](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.dataprotectionscope) as SYSTEM. PowerShell receives bytes through stdin. Linux uses [host-bound systemd credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html) and [LoadCredentialEncrypted](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html). The sealed systemd unit disables privilege gains across exec and sets a zero core size limit. Services still run as SYSTEM or root.
- Sealing protects a copied journal. It cannot prevent rollback, replacement with an older valid plaintext journal, access by the running service, or compromise of the host key or service account. Separate PEM exports, routes, DNS, views, tokens, snapshots and backups need their own protection. Atomic replacement cannot securely erase old blocks.
- On Unix, `StateDir` creates missing directories with mode `0700` and writes new and replacement state files with mode `0600`, subject to the process umask. Existing directories and untouched files keep their permissions. Before enabling verified callers, check ownership and effective access to the state directory, the journal and any backups. On Windows restrict state ACLs to the service and administrators. If access may already have occurred, investigate and rotate affected identities before relying on them.
- Web PKI hierarchy and lifetimes:
  - The ECDSA P-256 Web Root lasts 3650 days. At founding it signs one suffix intermediate and, for a publishing space, its final CRL. Koi then discards the root key. Retiring a compromised suffix requires removing the root from every trust store.
  - Suffix Intermediate CA: ECDSA P-256, 10 years (`3650` days), `pathlen:1`, with X.509 Name Constraints `Permitted: .<suffix>, <suffix>` (default `.internal`). It cannot validly sign certificates for public internet domains. Because Koi validates `--dns-zone` / space suffixes only for DNS label syntax, always choose a private suffix such as `internal` and never a public TLD.
  - Co-keeper blast radius: promoting a machine to co-keeper streams the live `WebRootBundle` (including `suffix_ca_key_pem`), which can sign certificates for any name under `.<suffix>`. Promote only machines you trust at the space level.
  - A fresh joined keeper can supply a machine authority. Koi verifies the local DNS name, signing key and certificate chain by issuing a disposable leaf and validating it under the offered root. Only a keeper may receive the suffix signing key. New spaces commit to the exact Web Root PEM digest in the signed genesis roster. A keeper cannot substitute another root on first delivery. An ordinary Operator cannot change the digest or suffix within an epoch. Koi checks the self-signed CA, chain and critical suffix name constraints. Legacy spaces without a signed digest retain first-keeper pinning on live links. The privileged ADR-049 stage verifier refuses such spaces until a recovery epoch signs a locally pinned root. The verifier requires an independently recorded space pin. It is separate from direct certificate import and the running daemon’s OS trust reconciler.
  - Per-machine authorities (`MachineWebAuthority`) and leaf certificates: ECDSA P-256, 48 hours (or 24 hours via the loopback ACME `shortlived` profile), constrained to `<machine>.<suffix>` (`pathlen:0`), with `spiffe://<suffix>/machine/<machine>` URI SANs. `TlsFrontDoor` rotates active certificates atomically in memory (`HotSwapCertResolver`) without closing the listener or dropping live streams, prefers hybrid `X25519MLKEM768` with classical fallback for legacy web clients, and reserves a resolver slot for future ML-DSA leaves.
  - Loopback-only (`Role::Operator`) embedded ACME v2 (RFC 8555 + RFC 9773 ARI) and pure-Rust OpenSSH Ed25519 CA (`POST /v1/certmesh/ssh/*`, max 24-hour user cert TTL) stay strictly confined to local Operator callers; read-only `/v1/crypto/posture` and `/v1/crypto/cbom` export only public algorithm metadata and aggregate handshake telemetry (zero keys, tokens, or peer IPs).
- Removal and certificate lifetimes
  - For spaces founded with LAN Pond and TLS, the keeper journals each machine CA serial, admission, DNS label, expiry and signed leaf CRL before delivery. Removal or a change of admission or label retires the entire machine CA, including all of its leaves. The leaf list is fixed for that authority's lifetime. There is no independent leaf revocation. Each keeper signs a partition of the suffix CA's list for the machine CAs it issued. The list expires after ten minutes at most. Cached lists, delayed roster delivery and clients that skip checks can delay enforcement.
  - HTTP avoids a circular TLS dependency. Clients verify signatures, scope and freshness. Blocking access can deny service to strict clients. Keep the original publisher names, ports and journals available. An unreachable issuer, a lost journal or unavailable DNS requires operator attention. A compromised issuer requires replacing trust even if its lists look healthy.
  - Signed roster removal closes authenticated `koi-peer/2` and `koi-mesh/2` connections as soon as a node adopts the removal. Browsers do not verify the roster. A removed member can still use its name-constrained machine authority until expiry, at most 48 hours from issuance. Older certificates retain their original expiry. A compromised keeper with the suffix signing key requires replacement of the trusted CA.
  - Members that learn of a removal drop the peer link and remember the key across restarts. A later operator signature alone cannot undo that removal. The journal stores local removal history alongside the compact proof. Older files load with only the evidence still in their proofs. An upgrade cannot reconstruct a previously discarded removal.
  - Nodes validate stamp signatures, roster hashes and active keeper duty on receipt and restart. Live stamps more than five minutes ahead are rejected. A future journaled stamp puts the node in clock skew until the clock recovers. Stale or skewed nodes close active links. The default freshness window is 24 hours. A partition with a keeper can renew its last known roster.
  - The recovery sheet confirmation flag records an operator assertion. Koi cannot verify offline storage. The UI requires the three-word check or explicit confirmation of a saved card. Supplying invalid words fails the ceremony.

### Offline recovery cards

Recovery QR Cards encrypt recovery entropy with `PBKDF2-HMAC-SHA256` (600,000 iterations for new cards, 210,000 when reading legacy cards) and `AES-256-GCM`. Use a strong, high-entropy passphrase and store the card offline or in an encrypted password manager; do not store screenshots in cloud-synced photo libraries.

## Memory safety and privilege scope

- Every crate in the workspace (`koi`, `koi-wire`, `koi-roster`, `koi-k8s`) enforces `#![forbid(unsafe_code)]` and `clippy::unwrap_used = "deny"` on non-test targets. Pure-Rust `saphyr` parses YAML 1.2 without `unsafe-libyaml`.
- Process memory hardening disables core dumps unconditionally (`RLIMIT_CORE = 0` at startup on Unix, `LimitCORE=0` + `NoNewPrivileges=yes` + kernel/namespace sandboxing directives in `systemd`/NixOS units, `ulimit -c 0` / `rc_ulimit="-c 0"` on OpenRC/runit/FreeBSD, `Core = 0` resource limits on macOS `launchd`, and Windows Error Reporting `ExcludedApplications` for `koi.exe`).
- Under [ADR-049](docs/adr/049-koi-runs-only-as-a-service.md), per-user installations (`koi install --apply`) run with `--no-certmesh`, require no elevation, and never touch OS trust stores, split-DNS, port 53, or host firewalls.
- Whole-machine installations (`koi install --machine --apply`) currently run as `SYSTEM` on Windows (Scheduled Task `Koi`) and `root` on Linux and FreeBSD. Removal (`koi uninstall --machine --apply --suffix <suffix>`) reverses the service, firewall rules, Web Root CA, and split-DNS/hosts entries.
- On Windows, firewall rules for `5642/tcp`, `443/tcp`, and `5353/udp` are scoped to the `Private` network profile. On Linux (`ufw`, `firewalld`, `nftables`, NixOS), those three ports are currently opened globally with no per-profile scoping, so roaming Linux laptops should review their firewall zone rules before enabling whole-machine mode.

- Windows opens validated HTTP(S) browser URLs as a separate argument to the system URL handler without a command shell. Certificate imports use the daemon state directory or a fresh private temporary directory.
- Durable state uses a same-directory temporary file, file sync and atomic replacement on Windows and Unix. Envelopes larger than 16 MiB and schema zero fail closed. On Unix a directory sync failure after the successful rename logs a crash durability warning. The new file is already visible at that point.
- OS adapters validate DNS suffixes before interpolation, select programs in system directories and reject absent user home paths. Windows looks up trust receipts by scope and suffix and removes only matching certificate bytes. A missing receipt makes cleanup a no-op. Review unrecorded roots manually. Invalid digests stop cleanup. The NixOS daemon stages CA changes for administrative activation.

### OpenRC service ownership

On OpenRC a copied executable has a SHA-256 receipt in the matching data directory. Removal checks the binary against that receipt. Keep the data directory private after uninstall, since removing a service does not erase keys or the journal. Hosts reconciliation rejects whitespace, line breaks and comment characters in record names.

### macOS service ownership

LaunchAgents run as the logged-in user with Certmesh disabled. LaunchDaemons use a separate, private system data directory. Service replacement checks the generated plist and executable receipt. Web Root installation records a per-suffix DER SHA-256 in the selected scope. Removal uses that exact digest and Keychain, never a common name search. Remove old scoped trust explicitly before replacing a different root. Only an intact Koi resolver file and the fenced hosts block are eligible for automatic cleanup.

## Host integration attack surface

- Container runtime socket: unless started with `--no-oci`, Koi connects to the local Docker or Podman socket (`DOCKER_HOST`, `/var/run/docker.sock`, `\\.\pipe\docker_engine`, or Podman sockets) to observe container lifecycle events. Treat Koi's host process as having container-engine visibility. Root never automatically scans user sockets. Unprivileged Unix discovery checks socket ownership against the effective UID. `DOCKER_HOST` is an explicit trust decision. Inventory responses are capped at 8 MiB and individual event lines at 256 KiB.
- TLS front-door (`:443`): `TlsFrontDoor` is a TLS-terminating TCP tunnel with 512 slots per listener. The handshake and ordinary upstream connection each have a five-second deadline. An ordinary tunnel closes after 90 seconds without progress in either direction. It does not inspect, rewrite, or strip HTTP headers (`Host`, `X-Forwarded-*`), and `koi map` / `PUT /v1/routes` accepts any `SocketAddr` upstream (including remote LAN IPs) without an SSRF blocklist.
- DNS has a 128-client TCP limit and five-second exchange deadline. Unicast DNS discards arbitrary record sections, gives no bulk ANY answers and truncates oversized UDP replies. Discovery bounds observed mDNS state to 2,048 instances and 1,024 hosts. Duplicate PTR questions share one response per published offer with a one-second resend interval. These caps do not authenticate discovery records.
- Shared host UDP bridge (`/v1/udp/listen`, `/v1/udp/send`): accessible to `Role::Operator` and `Role::Workload` (denied with `403` to `PondReadOnly` and `AgentRead`). Koi caps live bindings and subscribers at 64 each. There are no port allowlists, target CIDR restrictions, send rate limits or disable flags on `/v1/udp/*`.
- Koi checks only the selected LAN. Unknown networks start closed. A previously trusted gateway MAC can authorize onboarding. Windows Private or Domain profiles permit initial setup. RFC1918 addresses and IP-only fingerprints never confer trust. Gateway MACs can be spoofed, so this check cannot authenticate a network against an active attacker. The posture gate controls invitations and door advertisements, separately from authenticated mesh traffic.
- No silent downgrade: failed TLS or Certmesh verification never downgrades to plaintext HTTP or skips certificate validation.

## Incident response summary

- Compromised member machine: remove the member from the operator UI (`POST /v1/certmesh/remove`) to drop its live peer link and stop future renewals. Its 48-hour `MachineWebAuthority` remains valid to non-Koi browsers until expiry.
- Compromised co-keeper: remove the machine immediately and assume it held `suffix_ca_key_pem` for `.<suffix>`. Rotate to a fresh space if you need to revoke trust in the compromised Suffix Intermediate CA across browsers and phones.
- Compromised operator computer or lost operator key: recover authority on a clean host using the offline 24-word recovery sheet (`POST /v1/certmesh/recover`, advancing the roster epoch) and remove the compromised host.
- Leaked recovery words or Recovery QR Card: treat the space's root authority as compromised; found a new space, re-enroll machines, and remove the old Web Root CA from hosts and phones.

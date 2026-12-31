# Invariant enforcement in Koi

This is the implementation record for the [50-invariant audit](invariants-22c303c3/README.md) of 22c303c3, reconciled with the development tree at 9ad0fd4a. The historical probes describe the earlier behavior. The [daemon regressions](../../crates/koi/tests/invariants.rs) and [Kubernetes regressions](../../crates/koi-k8s/tests/invariants.rs) assert the intended behavior.

## Upgrade notes

Upgrade the daemon first. The bridge, `koi run` and `OfferSession` now require the [atomic observation API](../API.md#atomic-leased-observations). Stop legacy publishers or clear their inventory before switching a live owner. A legacy session has no automatic expiry. Existing v1 clients submitting standalone readiness must follow the published endpoint generation across re-admissions. Discard pending work across daemon restarts.

Keep the complete state directory together, including the new identity receipt. A stale writer must reopen state. A saved operator DNS name must already belong to the configured zone. The loader rejects ambiguous route keys. Back up the original directory before changing zone or migrating an older hand-edited file.

## What enforces each guarantee

“Existing” means the development checkout already provided the named guard. A boundary describes the limit of the guarantee, including cases where an external policy or a cooperating consumer is needed.

| ID | Enforcement | Path and boundary |
|---|---|---|
| I01 | Runtime | The intent ledger checks the requested probe, destination, origin, locality, scope and producer generation before reusing a generation. |
| I02 | Runtime | Withdrawal retires the effective generation. After 65,536 retained fingerprints, new admissions always receive fresh random generations. History lasts for the daemon process. |
| I03 | Runtime | Expire leases under the publication lock before replacement, coverage or evidence changes. Timer and writer paths share events and metrics. |
| I04 | Runtime | The ledger uses acceptance order and elapsed deadlines. Explanations and peers use the selected endpoint result. Unsequenced remote samples follow arrival order. |
| I05 | Runtime | Reject conflicting endpoint duplicates and mixed service metadata before mutation. Scope and origin must agree across siblings. |
| I06 | Runtime | The bridge matches ports, protocol, scope and available Service ownership. Missing attribution leaves readiness unknown. See the [bridge rules](../../crates/koi-k8s/README.md). |
| I07 | Existing | HTTPS auto-routing declines hostnames. Host-engine wildcard binds have a specific local translation. |
| I08 | Runtime | Existing rotation and renewal timers track identity. An unsuccessful authority or name change stops the old door. |
| I09 | Runtime | Operator keys must be canonical on map, removal and restore. Automatic collisions produce attention in deterministic precedence order. Same-key PUT remains an intentional upsert. |
| I10 | Runtime | Serving holds the directory lock. DNS, views, tokens, operator routes and membership compare the loaded baseline under a file lock before commit. Raw file utilities and external editors must coordinate separately. |
| I11 | Existing | Successor-key handover fences the previous operator in the adopted roster. Disconnected nodes can still hold an older roster. |
| I12 | Runtime | Strict drop-in scans return an error on partial or unreadable inventory. The legacy preview remains best effort. mDNS unavailability degrades derived inventory. |
| I13 | Runtime | Stale and unavailable coverage degrade aggregate results. Recovered endpoints require fresh evidence. |
| I14 | Runtime | HTTPS caches only acknowledged projections and retries failures. Malformed OCI events force inventory reconciliation. Rejected learned mDNS updates invalidate coverage. |
| I15 | Structural and runtime | One bounded HTTP snapshot validates leases, reports and grants before exposure. Oversize snapshots fail as a unit. |
| I16 | Runtime | Live writer IDs fence renewals, withdrawal and coverage. Supervisor and bridge leases limit crash residue. Legacy unfenced publishers still require one writer. |
| I17 | Structural | The attention slice mutex covers merge and publication. |
| I18 | Runtime | Rejected proofs can transfer only the validated warning to the accepted store. Journal memory retains it across restart. |
| I19 | Runtime | An episode deadline wakes the scheduler. Expired evidence is pruned first. |
| I20 | Runtime | The OS worker returns the checked desired state. A different request shows pending status and outstanding repairs follow the newer job. |
| I21 | Platform dependent | Existing native DNS, ownership receipts and verification remain in place. Shared hosts edits use Windows writer exclusion or an advisory Unix file lock. Noncooperating Unix editors and interrupted in-place writes remain outside this guarantee. |
| I22 | Runtime and consumer contract | Issue and sync share the output lock. A verified manifest commits both digests. Reload failures leave a retry receipt. Readers of the two legacy paths must [verify the manifest](../GUIDE.md) to exclude mixed reads. |
| I23 | Existing | The web revocation ledger tracks issued certificates. Client enforcement remains independent. |
| I24 | Existing | mDNS matches binding details and gives shared goodbyes a grace period. |
| I25 | Existing | Escaped identity components and stable endpoint-derived offer keys survive sibling changes. |
| I26 | Runtime | Fold repeated observer updates before publication and compare final evidence. The unchecked fast path is crate-private. |
| I27 | Structural | Related ledger and roster projections and joining reads share a guard. Independent watches, route status and remote queries retain separate clocks. |
| I28 | Existing | Retained watch sends and baseline reconstruction are exercised by the incremental query suite. |
| I29 | Structural | Prepare activity text before sequencing. One mutex orders sequence allocation, replay and broadcast. |
| I30 | Runtime | Each UDP socket gets a binding ID alongside its sequence. Existing lag and last-lease handling remain in place. |
| I31 | Runtime | Shared owner admission limits, leased slot reclamation and a 64-observer endpoint limit bound retained entries. |
| I32 | Structural | Socket address formatting brackets IPv6 literals in endpoint authorities. |
| I33 | Runtime | DNS admission validates wire names. Restore checks zone membership, duplicate keys and record types. Client-specific wire answers remain authoritative. |
| I34 | Runtime | SSH uses only joined proven socket addresses for listed peers and otherwise derives the canonical name. Discovery alone cannot prove identity. |
| I35 | Runtime | Mesh queries report counts, exclusions, failures and successful shard revisions. Incomplete results carry stale coverage. |
| I36 | Existing plus new API | The snapshot path reuses owner, scope, role and observer checks. In-process Rust callers remain trusted. |
| I37 | Runtime | Token-backed SSE and UDP streams monitor grant removal and expiration. Buffered bytes cannot be recalled. |
| I38 | Runtime | LAN posture must correspond to the current link and trusted network list. Consent and signed membership remain separate transitions. |
| I39 | Existing | Verified proof transitions and restart memory protect anchors, rank and removals. There is no independent checkpoint outside a restored directory. |
| I40 | Existing policy | Renewal is tied to the current roster and its freshness window. The explicit zero-keeper unbounded rule remains unchanged. |
| I41 | Existing policy | Approval checks remain bound to the reviewed transition. The optional quorum library does not impose a new mandatory deployment policy. |
| I42 | Existing | Authenticated connection IDs, roster synchronization and bounded proof frames remain the transport controls. |
| I43 | Runtime | Per-name route epochs invalidate member relays when published routes are withdrawn and re-added between watch polls. Ordinary HTTPS supplies no member identity. |
| I44 | Runtime | TCP forwarding rechecks before acknowledgement and stops on registration replacement, removal, runtime shutdown or roster invalidation. |
| I45 | Existing | Restored and renewed issuer state follows roster commitments and duty checks. Revocation cannot recall exported material. |
| I46 | Runtime and documentation | Shared listener credentials remain in place. SSH CA metadata and CLI output identify process lifetime. |
| I47 | Runtime | Durable mutation checks precede publication. Restore validates the full DNS, route and view-key set before swapping it. Parent sync uncertainty after rename remains a warning. |
| I48 | Runtime | The provisioned identity receipt distinguishes unexpected journal loss from first start and offline departure. Sealed and corrupt reads fail closed. A coordinated rollback of an entire backup still requires external detection. |
| I49 | Existing | Installation scope and managed cleanup receipts remain platform-specific. No deployment or machine-wide installation is part of this patch. |
| I50 | Structural and tests | The wire client feature owns writer ID generation. The DTO-only build remains runtime-free. The Kubernetes adapter remains outside the daemon. Architecture and behavioral tests cover both imports and results. |

## Verification

Run `cargo test --workspace --locked --offline --no-fail-fast`, `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` and `cargo fmt --all -- --check` from the repository root. The workspace tests include the original counterexamples, clock simulations, restart and persistence checks, contract conformance and the bridge tests. Run platform-specific suites on their matching operating systems before deployment.

# Koi invariant audit

Reviewed Koi 2.3.0 on dev at [22c303c38f79](https://github.com/sylin-org/koi/tree/22c303c38f79094328cff4a991782cb0a455658d). This is a behavioral review of the four Rust crates. It covers the daemon, its principal adapters, the CLI, the Rust client, and the contracts they expose. It does not certify every platform, packaging script, UI path, language SDK or dependency. No service, machine configuration or authority was changed.

**Evidence.** The [16 probes](probes.rs) reproduced the current behavior. The selected existing suites passed 157 tests. The 50 entries include implemented safeguards, incomplete guarantees and assumptions that callers must respect.

[Highest priorities](#what-to-fix-first) · [Readiness, routing and authority](#incorrect-answers-that-can-look-successful) · [Coverage and side effects](#coverage-side-effects-and-loss-of-evidence) · [Identity and ordering](#identity-ordering-and-publication) · [Trust and durability](#trust-boundaries-and-durable-controls) · [Verification](#verification-and-reuse)

## What to fix first

| Priority | Silent outcome | First change | Acceptance check |
|---|---|---|---|
| 1 | An endpoint can inherit readiness from a previous check, lifetime or service port. | Bind evidence to the admission and check, and select it once inside the ledger. | I01–I06 agree across endpoints, services, peers and explain under reordered events. |
| 2 | An admitted endpoint and the HTTPS upstream can differ. A bound listener can advertise an obsolete certificate. | Compile one validated route and certificate snapshot, with an explicit pending state. | I07–I09 survive a hostname backend, same-name renewal, rename and failed swap. |
| 3 | A successful save can disappear. An operator transfer can leave responsibility ambiguous. | Take an exclusive state-directory writer lease and persist transfer phases on both participants. | I10–I11 survive a second writer and interruption after each durable step. |
| 4 | A missing source, failed projection or partial poll can look complete. | Return explicit reconciliation outcomes and publish accepted generations and coverage together. | I12–I16 survive failed scans, rejected admission, chunk loss, shutdown and reconnect. |
| 5 | Status can lose an alarm or report success before the effect exists. | Serialize attention publication, preserve validated alarms and identify the exact applied generation. | I17–I23 remain truthful across concurrent writes, clock changes and failed side effects. |

**Reading the entries.** Each numbered statement gives the required invariant. *Operations* lists the mutation, publication and consumption paths that can break it, grouping equivalent front ends where they converge on the same function. *Structural* means types or ownership constrain the operation. *Runtime* means a check or synchronization step enforces it. *Conventional* means a producer, operator or consumer must cooperate. *Absent* means the named guarantee has no enforcing step on that path. Mixed entries identify the exact limit. *Probe* links to an executed example in [probes.rs](probes.rs). *Trace* is a minimal sequence inferred from the source. *Control* shows what a working guard rejects or tolerates. Some entries spell out the boundary of an intentional contract. Stronger behavior in those entries is a recommendation.

## Incorrect answers that can look successful

### I01. A positive observation must belong to the currently requested check

**Operations and enforcement.** Drop-in reload, OCI relist, operator remap, direct offer replacement, health task completion, and external report or batch submission. **Runtime** checks endpoint and generation before updating an observer slot. **Conventional** generation semantics. Drop-ins use IP and port, OCI uses container ID, operator routes include the path and visibility. The ledger prunes by generation alone. [workloads/dropin.rs:229](../../../crates/koi/src/workloads/dropin.rs#L229) [workloads/oci.rs:223](../../../crates/koi/src/workloads/oci.rs#L223) [surfaces/https/reconcile.rs:194](../../../crates/koi/src/surfaces/https/reconcile.rs#L194) [kernel/intent.rs:518](../../../crates/koi/src/kernel/intent.rs#L518) [kernel/intent.rs:834](../../../crates/koi/src/kernel/intent.rs#L834) [network/health.rs:156](../../../crates/koi/src/network/health.rs#L156)

**[Probe](probes.rs#L49).** Report success for `/old`. Change only the drop-in path to `/new`. The offer shows the new path and the endpoint stays ready before a new check.

**Enforce.** Compute a server-side version over readiness mode, effective path, scheme, destination, scope and provider generation. Clear incompatible evidence and episodes in the same publication. Bind in-flight results to that version.

### I02. Withdrawal ends an incarnation even if all public identifiers recur

**Operations and enforcement.** Empty replacement, deletion of one sibling, expiry, removal and recreation, provider reconnect, delayed probe completion and retry. **Runtime** drops stored evidence on withdrawal. **Absent** protection against an old message after identical readmission. [wire/offer.rs:227](../../../crates/koi-wire/src/offer.rs#L227) [kernel/intent.rs:390](../../../crates/koi/src/kernel/intent.rs#L390) [kernel/intent.rs:519](../../../crates/koi/src/kernel/intent.rs#L519) [kernel/intent.rs:834](../../../crates/koi/src/kernel/intent.rs#L834)

**[Probe](probes.rs#L58).** Prepare a result, withdraw, recreate the same tuple and generation, then deliver the result. It marks the new endpoint ready.

**Enforce.** Allocate an admission ID at the daemon. Return it to publishers and require it on reports. Preserve stable IDs for lookup. Until the wire format changes, require non-repeating provider generations and reject ambiguous reuse.

### I03. Lease continuity must be independent of timer scheduling

**Operations and enforcement.** Renew unchanged or changed sets, report readiness, tick, reconcile for another owner, resume after sleep. **Runtime** elapsed deadlines, **absent** expiry barrier before renewal. The identical-set path overwrites deadlines and returns. Full replacement also installs new deadlines before reconciliation. The report path expires evidence only. [kernel/intent.rs:347](../../../crates/koi/src/kernel/intent.rs#L347) [kernel/intent.rs:397](../../../crates/koi/src/kernel/intent.rs#L397) [kernel/intent.rs:514](../../../crates/koi/src/kernel/intent.rs#L514) [kernel/intent.rs:695](../../../crates/koi/src/kernel/intent.rs#L695) [kernel/intent.rs:725](../../../crates/koi/src/kernel/intent.rs#L725) [kernel/mod.rs:335](../../../crates/koi/src/kernel/mod.rs#L335)

**[Probe](probes.rs#L69).** A 10 ms lease has 1,000 ms of evidence. Renew at 11 ms. Tick first gives unknown readiness. Renew first preserves success. Expirations performed inside reconciliation also discard their event list, so only the tick path counts those expirations.

**Enforce.** At one elapsed timestamp under the mutation lock, expire due leases before comparing, renewing or accepting evidence. Stage expiration events and counters there. Publish the final state once.

### I04. All readers must agree on the winning unexpired observation

**Operations and enforcement.** Single and batch reports, observer replacement, expiry, wall correction, peer enumeration and readiness-based routing. **Runtime** selection in two places with different orderings. The ledger takes the last maximum elapsed arrival from an observer-sorted map. Peers retain the first maximum wall timestamp and reject future wall observations. [kernel/clock.rs:37](../../../crates/koi/src/kernel/clock.rs#L37) [kernel/intent.rs:548](../../../crates/koi/src/kernel/intent.rs#L548) [kernel/intent.rs:989](../../../crates/koi/src/kernel/intent.rs#L989) [kernel/intent.rs:1010](../../../crates/koi/src/kernel/intent.rs#L1010) [surfaces/http/peers.rs:75](../../../crates/koi/src/surfaces/http/peers.rs#L75) [surfaces/http/peers.rs:113](../../../crates/koi/src/surfaces/http/peers.rs#L113)

**[Tie probe](probes.rs#L88) and [clock probe](probes.rs#L275).** At one millisecond, `z` succeeds then `a` fails. The ledger chooses `z`. The peer loop over the sorted rows would choose `a` for a matching route. Moving wall time back also makes live evidence appear future-dated to that loop. The probes exercised ledger state. The HTTP consequences follow from the reader code.

**Enforce.** Resolve once using an elapsed deadline and a strictly increasing acceptance sequence. Export a tri-state result with observer, generation and decision revision. Use wall timestamps for display. For delayed reports from a single observer, admit a per-incarnation sample sequence as well.

### I05. Every service summary must describe one coherent set of endpoints

**Operations and enforcement.** Multi-address or multi-port replacement, deduplication, summary rebuild, readiness refresh, scoped query and explain. **Runtime** grouping by owner and stable ID and any-ready aggregation. **Absent** agreement checks for service-level metadata. Name, kind, origin and scope come from the first sorted endpoint, host and project from the last collected spec, and URL from the first ready endpoint if any. [kernel/intent.rs:270](../../../crates/koi/src/kernel/intent.rs#L270) [kernel/intent.rs:861](../../../crates/koi/src/kernel/intent.rs#L861) [kernel/intent.rs:1042](../../../crates/koi/src/kernel/intent.rs#L1042) [kernel/grant.rs:182](../../../crates/koi/src/kernel/grant.rs#L182) [kernel/query.rs:251](../../../crates/koi/src/kernel/query.rs#L251)

**[Probe](probes.rs#L116).** Two ports of one stable ID declare `first/one` and `second/two`. The service reports `first/two`, a pair neither declared. Mixed scopes would also make a row-level scope predicate insufficient to describe the contributing set.

**Enforce.** Store service metadata once, validate consistency before admission and partition by effective visibility before aggregating. Reject conflicting duplicate endpoint specs instead of depending on input order.

### I06. Kubernetes evidence must justify the exact service port being reported

**Operations and enforcement.** Service recreation, two separate list calls, slice selection, port filtering, generation calculation, readiness counting and reporting. **Runtime** namespace/name association, Service protocol filter, ready and nonterminating conditions. **Absent** slice port, protocol and owner UID matching. The slice model discards ports, and counts are computed outside the loop. [k8s/lib.rs:155](../../../crates/koi-k8s/src/lib.rs#L155) [k8s/lib.rs:199](../../../crates/koi-k8s/src/lib.rs#L199) [k8s/lib.rs:233](../../../crates/koi-k8s/src/lib.rs#L233) [k8s/lib.rs:288](../../../crates/koi-k8s/src/lib.rs#L288) [k8s/lib.rs:606](../../../crates/koi-k8s/src/lib.rs#L606)

**[Probe](probes.rs#L151).** Ports `web` and `other` share one Service. Only `web` has a ready slice backend. Both reports say ready. A recreated same-name Service can also overlap old slices.

**Enforce.** Carry slice ports and owner references. Match namespace, Service identity where available, port name and protocol before counting. Define explicit handling for manually managed slices. Use unknown for insufficient attribution and version each port's relevant inputs.

### I07. The selected route must reach the endpoint whose facts it cites

**Operations and enforcement.** Load-balancer projection, manual or client offers, automatic HTTP route selection, health probe, SNI connection and explanation. **Runtime** for literal socket inputs. **Absent** for a permitted hostname. The bridge accepts a load-balancer hostname while route reconciliation converts a failed IP parse or unspecified IP to IPv4 loopback and retains the original endpoint ID. [k8s/lib.rs:564](../../../crates/koi-k8s/src/lib.rs#L564) [surfaces/https/reconcile.rs:103](../../../crates/koi/src/surfaces/https/reconcile.rs#L103) [network/health.rs:173](../../../crates/koi/src/network/health.rs#L173) [surfaces/explain.rs:175](../../../crates/koi/src/surfaces/explain.rs#L175)

**Trace.** A Service with only `lb.example` at port 8080 produces a hostname endpoint. If chosen by the automatic HTTP router, its upstream is `127.0.0.1:8080`. The inventory still names the load balancer.

**Enforce.** Represent literal, wildcard bind and resolvable host as different target types. Resolve and validate hostnames through an explicit policy or decline the route with a diagnostic. Derive the probe, route and displayed target from the same plan.

### I08. A front door advertised as active must have a usable chain for its advertised name

**Operations and enforcement.** Initial bind, machine rename, same-domain authority replacement, keeper change, space transition, leaf expiry, failed issuance and swap. **Runtime** domain check and hot swap. **Absent** expiry-driven replacement in this loop. The cached identity contains suffix, label and authority domain. The certificate watch wakes the loop without changing this key. A previous listener can survive an unsuccessful refresh. [surfaces/https/coordinator.rs:94](../../../crates/koi/src/surfaces/https/coordinator.rs#L94) [surfaces/https/coordinator.rs:284](../../../crates/koi/src/surfaces/https/coordinator.rs#L284) [surfaces/https/coordinator.rs:357](../../../crates/koi/src/surfaces/https/coordinator.rs#L357) [surfaces/https/mod.rs:56](../../../crates/koi/src/surfaces/https/mod.rs#L56) [certmesh/node/journal.rs:320](../../../crates/koi/src/certmesh/node/journal.rs#L320) [certmesh/transport/link_task.rs:209](../../../crates/koi/src/certmesh/transport/link_task.rs#L209)

**Trace.** Install authority A, then B for the same domain. A successful wake can skip issuance. A quiet 30-day leaf has no renewal deadline here. On rename, a still-bound listener can populate new URLs while waiting for matching authority. This is a code-path finding, not an elapsed 30-day trial.

**Enforce.** Key the active chain by authority fingerprint, name set and generation. Schedule renewal before the earliest chain expiry, with bounded retry. Check the new chain before swapping. Publish bound, serving-current-name and degraded separately. Withdraw invalid advertisements when the old chain stops matching.

### I09. Normalization must preserve routing intent

**Operations and enforcement.** Map, unmap, load persisted routes, auto-project offers, sort and select a prefix, derive discovery aliases. **Runtime** reservations and precedence. **Conventional** uniqueness after normalization. [wire/lib.rs:73](../../../crates/koi-wire/src/lib.rs#L73) [surfaces/https/route_store.rs:47](../../../crates/koi/src/surfaces/https/route_store.rs#L47) [surfaces/https/route_store.rs:84](../../../crates/koi/src/surfaces/https/route_store.rs#L84) [surfaces/https/route_store.rs:175](../../../crates/koi/src/surfaces/https/route_store.rs#L175) [surfaces/https/reconcile.rs:67](../../../crates/koi/src/surfaces/https/reconcile.rs#L67)

**Trace.** `My App` and `my-app` produce the same label. A second map replaces the first. With automatic candidates, order decides the winner and withdrawal can switch upstream without a name change.

**Enforce.** Require canonical operator keys, make replacement explicit with an expected current version, expose conflicting automatic candidates, and require a stable tie-break policy. Preserve built-in then operator precedence.

### I10. A durable state directory must have one serial order of acknowledged updates

**Operations and enforcement.** Serve with or without Certmesh, attach or reattach stores, parallel processes, embedded instances, offline membership changes and every snapshot read–modify–write. **Runtime** locks per object and a membership lock when Certmesh is enabled. **Conventional** single writer for the full directory. [surfaces/cli/serve.rs:73](../../../crates/koi/src/surfaces/cli/serve.rs#L73) [kernel/persist.rs:90](../../../crates/koi/src/kernel/persist.rs#L90) [network/dns.rs:98](../../../crates/koi/src/network/dns.rs#L98) [network/dns.rs:146](../../../crates/koi/src/network/dns.rs#L146) [kernel/mod.rs:96](../../../crates/koi/src/kernel/mod.rs#L96) [surfaces/https/route_store.rs:47](../../../crates/koi/src/surfaces/https/route_store.rs#L47)

**[Probe](probes.rs#L196).** Two independent zones attach to the same empty temporary directory. A saves `one`, B saves `two`. Both return success. Reload contains only `two`. This exercises two store objects, not two live daemon processes.

**Enforce.** Make acquisition of a process-wide and OS-backed exclusive writer handle part of opening any writable state directory. Pass the handle to all mutations, including offline tools. Use generation-checked transactions if simultaneous writers are required. Make attachment single-use.

### I11. At most one participant may be empowered to make the next operator change

**Operations and enforcement.** Promote, delegate, receive, acknowledge, persist release, reclaim, retry, crash, restart, recover. **Runtime** expected peer and key checks plus local durable sequencing. **Conventional** exclusivity across hosts. The documented protocol favors recoverability across interruption. [certmesh/node/governance.rs:226](../../../crates/koi/src/certmesh/node/governance.rs#L226) [certmesh/node/governance.rs:288](../../../crates/koi/src/certmesh/node/governance.rs#L288) [certmesh/node/operator.rs:172](../../../crates/koi/src/certmesh/node/operator.rs#L172) [certmesh/node/operator.rs:215](../../../crates/koi/src/certmesh/node/operator.rs#L215) [certmesh/node/governance.rs:428](../../../crates/koi/src/certmesh/node/governance.rs#L428) [SECURITY.md:106](../../../SECURITY.md#L106)

**Trace.** The receiver journals the operator key. The response is lost before the sender journals release. Both can retain the same key. Key possession and unique authority now differ. Reclaim has a comparable gap.

**Enforce.** Journal a transfer ID, expected roster hash, participants and phases. Freeze ordinary signing before export, make transfer retries idempotent, and expose a recovery-required state on uncertainty. Prefer a successor key authorized by a signed transition that fences the old signer. A local transaction cannot ensure exclusive cross-host authority during partition.

## Coverage, side effects and loss of evidence

### I12. A complete empty inventory must mean a successful observation of emptiness

**Operations and enforcement.** Drop-in attach, enumeration, read, parse, file cap, deletion, watcher recovery, mDNS disable, bind failure and link reselection. **Runtime** mDNS raw coverage and logging for some errors. **Absent** completeness signal in the drop-in loader. mDNS raw records and the learned-offer owner have different coverage paths. [workloads/dropin.rs:169](../../../crates/koi/src/workloads/dropin.rs#L169) [workloads/dropin.rs:281](../../../crates/koi/src/workloads/dropin.rs#L281) [network/mdns.rs:35](../../../crates/koi/src/network/mdns.rs#L35) [network/mdns.rs:118](../../../crates/koi/src/network/mdns.rs#L118) [network/mod.rs:65](../../../crates/koi/src/network/mod.rs#L65)

**[Probe](probes.rs#L142).** A missing directory returns the same vector as a readable empty directory. The watcher submits the vector and sets Available even after attach failure. A partially readable directory can silently withdraw a subset.

**Enforce.** Return complete, partial or unavailable with per-file errors. Only infer deletion from a complete scan. Retain last-known facts with explicit stale coverage, separately suspending publication where appropriate. Propagate mDNS observation coverage to derived inventory.

### I13. Coverage may only improve on evidence adequate for the claim

**Operations and enforcement.** Owner coverage patch, OCI disconnect, Kubernetes poll failure and recovery, replacement, owner deletion, aggregation and federation. **Runtime** nonavailable owners force stale endpoints. Only Unavailable contributes to degraded aggregate coverage. Restoring identical offers reactivates matching unexpired observations. [kernel/intent.rs:459](../../../crates/koi/src/kernel/intent.rs#L459) [kernel/intent.rs:736](../../../crates/koi/src/kernel/intent.rs#L736) [kernel/intent.rs:936](../../../crates/koi/src/kernel/intent.rs#L936) [kernel/intent.rs:1023](../../../crates/koi/src/kernel/intent.rs#L1023) [surfaces/cli/federated.rs:52](../../../crates/koi/src/surfaces/cli/federated.rs#L52)

**[Stale probe](probes.rs#L98) and [recovery probe](probes.rs#L286).** One stale owner yields a stale endpoint in an Available table. Unavailable followed by the same replacement can restore ready without a post-outage sample. The latter is permitted by TTL reuse but cannot establish a fresh check.

**Enforce.** Encode a complete coverage reduction including Stale and aggregate contributing reasons. Give observation sessions a generation. State explicitly which observations survive gaps and require a new sample when continuity is unknown.

### I14. A reconciler's applied snapshot must be the last snapshot accepted by the ledger

**Operations and enforcement.** OCI list and event relist, mDNS cache projection, drop-in reload, door advertisement, operator-route and mesh-route replacement and withdrawal. **Runtime** ledger rejects invalid or oversized sets. **Absent** acknowledgement handling in several producers. The coordinator caches desired vectors after ignoring errors. [workloads/oci.rs:805](../../../crates/koi/src/workloads/oci.rs#L805) [workloads/oci.rs:858](../../../crates/koi/src/workloads/oci.rs#L858) [network/mdns.rs:767](../../../crates/koi/src/network/mdns.rs#L767) [workloads/dropin.rs:299](../../../crates/koi/src/workloads/dropin.rs#L299) [surfaces/https/coordinator.rs:74](../../../crates/koi/src/surfaces/https/coordinator.rs#L74) [surfaces/https/coordinator.rs:179](../../../crates/koi/src/surfaces/https/coordinator.rs#L179) [surfaces/https/coordinator.rs:216](../../../crates/koi/src/surfaces/https/coordinator.rs#L216)

**Trace.** Fill the owner budget, then add a mapped route needing a new owner. The mapping can be committed and SNI updated while the health offer is rejected. Freeing capacity leaves the desired vector unchanged, so a subsequent pass can skip the retry. OCI likewise returns success on a rejected replacement.

**Enforce.** Use a common fallible reconciliation helper. Advance the applied generation only after acknowledgement, expose errors and retry unchanged desired work. Relist on undecodable lifecycle events. Distinguish durable intent acceptance from downstream activation.

### I15. A reported adapter snapshot must have a defined commit boundary

**Operations and enforcement.** Kubernetes list, replace, readiness chunking, shutdown cancellation, concurrent polls and retry. **Runtime** one owner replacement and individual batches, **absent** cross-request atomicity despite the bridge comment. Stale reports can be skipped with a successful revision response. [k8s/lib.rs:370](../../../crates/koi-k8s/src/lib.rs#L370) [k8s/lib.rs:425](../../../crates/koi-k8s/src/lib.rs#L425) [wire/client.rs:179](../../../crates/koi-wire/src/client.rs#L179) [wire/lib.rs:53](../../../crates/koi-wire/src/lib.rs#L53) [surfaces/http/mod.rs:597](../../../crates/koi/src/surfaces/http/mod.rs#L597) [kernel/intent.rs:491](../../../crates/koi/src/kernel/intent.rs#L491)

**Trace.** Replace 513 offers. The first 512 reports succeed and the last request fails. Readers can see the replacement and one chunk. Unavailability reporting covers fetch failure, not this interrupted upload.

**Enforce.** Stage bounded chunks under a poll ID and expected owner version, then atomically activate the validated set with counts for accepted, obsolete and rejected reports. Until then mark coverage incomplete throughout upload and reconcile after cancellation.

### I16. Owner lifetime and withdrawal must have a single accountable publisher

**Operations and enforcement.** Start, heartbeat, lifecycle reconnect, owner reuse, delayed empty replacement, client crash, daemon restart, CLI child exit and bridge shutdown. **Runtime** expiry only for Lease. Session and Durable are owner-replaced in memory. **Conventional** unique writer and cleanup. [wire/session.rs:29](../../../crates/koi-wire/src/session.rs#L29) [surfaces/cli/run.rs:65](../../../crates/koi/src/surfaces/cli/run.rs#L65) [k8s/lib.rs:282](../../../crates/koi-k8s/src/lib.rs#L282) [k8s/lib.rs:452](../../../crates/koi-k8s/src/lib.rs#L452) [kernel/intent.rs:31](../../../crates/koi/src/kernel/intent.rs#L31) [SECURITY.md:89](../../../SECURITY.md#L89)

**Trace.** Publisher B replaces A under the same owner. A's delayed shutdown clears B's offers. A forced exit without cleanup instead leaves session offers until replacement or daemon restart. A same-instance reconnect may skip an unchanged nonlease publication.

**Enforce.** Fence writers with a session ID and conditional replacement or withdrawal. Use renewed leases for external publishers, explicit replay for persistent intent and bounded cleanup on shutdown. Never infer persistence from the lifetime string alone.

### I17. The attention table must equal the latest union of provider slices

**Operations and enforcement.** Coverage, sustained health alarms and Certmesh projections all call the same merger. **Runtime** mutexes protect the slice map and the table separately. **Absent** serialization of merge through publish. [kernel/store.rs:163](../../../crates/koi/src/kernel/store.rs#L163) [kernel/intent.rs:172](../../../crates/koi/src/kernel/intent.rs#L172) [kernel/intent.rs:984](../../../crates/koi/src/kernel/intent.rs#L984) [certmesh/projection.rs:48](../../../crates/koi/src/certmesh/projection.rs#L48)

**Trace.** A computes [A] then releases the slice lock. B computes and publishes [A,B]. A publishes [A]. The map still contains B but readers lose it until another publication. The table revision increases during this regression.

**Enforce.** Hold one writer guard through merge and publication, or compare a captured slice generation at commit and discard outdated results. Test with barriers between merge and publish.

### I18. Validated warning evidence must survive rejection of the proposed state

**Operations and enforcement.** Applying a roster or compact proof, receiving peer updates, restoring local memory and projecting attention. **Runtime** the pure store can set a retired-recovery warning before returning an error. The daemon stages on a clone and propagates that error before committing it. **Absent** distinct alarm commit and journal field. [roster/roster/store.rs:88](../../../crates/koi-roster/src/roster/store.rs#L88) [roster/roster/store.rs:229](../../../crates/koi-roster/src/roster/store.rs#L229) [roster/roster/store.rs:360](../../../crates/koi-roster/src/roster/store.rs#L360) [roster/roster/store.rs:598](../../../crates/koi-roster/src/roster/store.rs#L598) [certmesh/transport/renewal.rs:41](../../../crates/koi/src/certmesh/transport/renewal.rs#L41) [certmesh/transport/mod.rs:398](../../../crates/koi/src/certmesh/transport/mod.rs#L398)

**Trace.** A verified historical-key conflict sets the candidate's flag and returns an error. The live roster correctly stays unchanged. The flag on the discarded clone cannot drive live attention. This finding concerns observability only.

**Enforce.** Return validated audit events independently of adoption. Deduplicate, persist and publish only authenticated warnings without committing rejected membership state.

### I19. A sustained failure must have an explicit time or sampling contract

**Operations and enforcement.** Probe start, retry, delayed completion, cancellation, success, generation replacement, evidence expiry and tick. **Runtime** episodes are pruned on evidence loss and cleared by success. The tracker advances on failed arrivals. **Absent** grace deadline in the scheduler. [kernel/intent.rs:110](../../../crates/koi/src/kernel/intent.rs#L110) [kernel/intent.rs:131](../../../crates/koi/src/kernel/intent.rs#L131) [kernel/intent.rs:161](../../../crates/koi/src/kernel/intent.rs#L161) [network/health.rs:91](../../../crates/koi/src/network/health.rs#L91)

**[Probe](probes.rs#L237).** A failed health report remains valid for 30 seconds. At 11 seconds a tick raises nothing despite the 10-second grace. Another failure then raises attention.

**Enforce.** If the contract is elapsed time, add the next episode deadline to the scheduler and revalidate evidence on wake. If confirmation requires a second sample, expose that pending condition and bound the resampling delay.

### I20. OS trust and DNS status must identify the exact desired configuration checked

**Operations and enforcement.** LAN change, posture update, join, leave, rename, root change, route changes, hosts edit, native reload, repair and drift audit. **Runtime** serialized worker, root and hosts readback, retry and periodic audits. **Absent** a full desired generation in Observed. The coordinator checks the link for posture but copies trust status directly. [surfaces/https/worker.rs:6](../../../crates/koi/src/surfaces/https/worker.rs#L6) [surfaces/https/worker.rs:199](../../../crates/koi/src/surfaces/https/worker.rs#L199) [surfaces/https/worker.rs:355](../../../crates/koi/src/surfaces/https/worker.rs#L355) [surfaces/https/coordinator.rs:54](../../../crates/koi/src/surfaces/https/coordinator.rs#L54) [surfaces/https/dns_sync.rs:142](../../../crates/koi/src/surfaces/https/dns_sync.rs#L142)

**Trace.** A is applied. B changes route records on the same LAN. Before the worker finishes, B's route list can be paired with A's successful split-DNS status. This can be transient even when convergence works.

**Enforce.** Report desired and applied generations over link, space, root digest, records and native mode. Mark mismatches pending and tie repair replies to a specific generation. Keep installation, native resolution and client TLS reachability as separate facts.

### I21. Host integration may modify only owned content and must preserve concurrent external edits

**Operations and enforcement.** Automatic apply, repair, managed block removal, departure and installer cleanup racing a native editor. **Runtime** validated fenced rendering, comparison after open, Windows writer exclusion, sync and readback. **Conventional** coordination on Unix. The shared file is updated in place. [platform/common.rs:537](../../../crates/koi/src/platform/common.rs#L537) [platform/common.rs:609](../../../crates/koi/src/platform/common.rs#L609) [platform/departure.rs:48](../../../crates/koi/src/platform/departure.rs#L48)

**Trace.** A Unix editor writes an unrelated line after Koi's comparison and before Koi's rewrite. Koi can overwrite that line and verify its own bytes. Interruption between write and truncate also leaves an uncertain file.

**Enforce.** Prefer an OS-owned drop-in. Where the shared file is necessary, coordinate with platform writers, preserve metadata, journal the preimage and verify file identity and content at commit. Use atomic replacement only where compatible with mounts and ownership. Surface ambiguous outcomes.

### I22. A certificate export is complete only when the intended pair is published and reload is acknowledged

**Operations and enforcement.** Issue, write key, write chain, rollback, reload, periodic renewal and one-shot sync. **Runtime** per-file replacement, a sync lock and attempted rollback. **Absent** pairwise crash atomicity and a durable pending reload. Reload errors are logged. [surfaces/cli/companion.rs:263](../../../crates/koi/src/surfaces/cli/companion.rs#L263) [surfaces/cli/companion.rs:326](../../../crates/koi/src/surfaces/cli/companion.rs#L326) [surfaces/cli/cert_sync.rs:89](../../../crates/koi/src/surfaces/cli/cert_sync.rs#L89) [surfaces/cli/cert_sync.rs:124](../../../crates/koi/src/surfaces/cli/cert_sync.rs#L124)

**Trace.** The new files are valid, but the reload command exits unsuccessfully. One-shot sync can succeed. The next inspection can defer work because the files already look current. A crash between the two writes can also leave a mixed pair.

**Enforce.** Stage a versioned directory, verify certificate and key together, switch a single reference, persist pending reload and retry independently of renewal. Return failure to one-shot callers until the requested reload succeeds.

### I23. Revocation status must describe the identity and evidence actually checked

**Operations and enforcement.** Issue a machine authority or leaf, remove a member, advance a roster or recovery epoch, generate a CRL, lookup a key or serial, present HTTPS status. **Runtime** removal-list lookup and derived key serials. **Absent** proof of issuance for an arbitrary serial. The status flag follows web-root availability. [certmesh/revocation.rs:39](../../../crates/koi/src/certmesh/revocation.rs#L39) [certmesh/revocation.rs:89](../../../crates/koi/src/certmesh/revocation.rs#L89) [certmesh/revocation.rs:116](../../../crates/koi/src/certmesh/revocation.rs#L116) [certmesh/node/authority.rs:177](../../../crates/koi/src/certmesh/node/authority.rs#L177) [surfaces/https/coordinator.rs:361](../../../crates/koi/src/surfaces/https/coordinator.rs#L361) [SECURITY.md:124](../../../SECURITY.md#L124)

**Trace.** With an empty removal list, an unknown serial yields `good`. That establishes absence from the lookup set only. A later unrelated roster change supplies a new signed timestamp rather than a historical removal time. Member-link withdrawal and browser acceptance have different lifetimes.

**Enforce.** Name the current result as roster removal status. Return unknown for untracked serials. For certificate status, durably index actual issuer, issued serial, subject key, epoch and revocation time. Use per-issuer monotonic CRL numbers and separate availability from client enforcement.

## Identity, ordering and publication

### I24. A delayed goodbye must not erase a newer service binding

**Operations and enforcement.** mDNS receipt, TTL-zero goodbye, refresh, cache expiry, sibling withdrawal and link replacement. **Runtime** old address deletion checks the address. SRV and PTR deletion use interface and instance alone. [network/mdns.rs:250](../../../crates/koi/src/network/mdns.rs#L250) [network/mdns.rs:284](../../../crates/koi/src/network/mdns.rs#L284) [network/mdns.rs:317](../../../crates/koi/src/network/mdns.rs#L317) [network/mdns.rs:758](../../../crates/koi/src/network/mdns.rs#L758)

**[Probe](probes.rs#L219).** Announce A, replace it with B under the same instance at a different IP and port, then deliver A's goodbye. B disappears.

**Enforce.** Match SRV target and port before deletion. Process related records as one update. For ambiguous PTR goodbyes, use a short revalidation interval and query before discarding a refreshed binding.

### I25. Every exposed row key must uniquely identify its logical object for the intended lifetime

**Operations and enforcement.** Build service, endpoint, evidence and offer IDs, deduplicate, add or expire siblings, remove and re-add, refresh keyed views and route demand. **Runtime** collision checks at offer replacement and duplicate rejection in diffing. **Conventional** delimiter safety and key stability. [wire/offer.rs:227](../../../crates/koi-wire/src/offer.rs#L227) [kernel/intent.rs:257](../../../crates/koi/src/kernel/intent.rs#L257) [kernel/intent.rs:361](../../../crates/koi/src/kernel/intent.rs#L361) [kernel/intent.rs:535](../../../crates/koi/src/kernel/intent.rs#L535) [kernel/query.rs:502](../../../crates/koi/src/kernel/query.rs#L502)

**Trace.** A single endpoint uses `owner::stable`. Adding a second address switches the first key to `offer:<endpoint>`. Removing or expiring its sibling switches it back. A keyed client sees delete/insert for a surviving endpoint. The admission checks protect simultaneous conflicts, not historical identity.

**Enforce.** Use typed tuples internally and an injective versioned wire encoding. Derive every offer key from its endpoint regardless of sibling count. Preserve legacy IDs explicitly during migration and property-test arbitrary names and cardinality changes.

### I26. Only a changed published table should advance its revision

**Operations and enforcement.** Replace, renew, tick, duplicate reports in a batch, coverage change and provider publication. **Runtime** equality checks on normal publications. **Conventional** proof of difference on `publish_known_changed`. The route wake counter is separately incremented by `poke`. [kernel/store.rs:62](../../../crates/koi/src/kernel/store.rs#L62) [kernel/intent.rs:555](../../../crates/koi/src/kernel/intent.rs#L555) [kernel/intent.rs:660](../../../crates/koi/src/kernel/intent.rs#L660) [surfaces/https/mod.rs:141](../../../crates/koi/src/surfaces/https/mod.rs#L141)

**[Probe](probes.rs#L258).** With a fixed clock, start at success and report failure then the identical success in one batch. Final evidence and coverage equal the baseline while its revision advances.

**Enforce.** Coalesce per-slot updates first, compare final touched rows and coverage, and make the fast publication API private to validated deltas. Keep occurrence events and wake counters separate.

### I27. A multi-table answer must not claim a single instant unless it has one

**Operations and enforcement.** Full reconciliation, incremental reports, roster projection, status counts, route construction, peer lookup and causal explanation. **Structural** immutable per-table snapshots. **Absent** common commit across tables. The global counter advances before each individual swap. [kernel/store.rs:85](../../../crates/koi/src/kernel/store.rs#L85) [kernel/intent.rs:964](../../../crates/koi/src/kernel/intent.rs#L964) [certmesh/projection.rs:48](../../../crates/koi/src/certmesh/projection.rs#L48) [surfaces/http/peers.rs:33](../../../crates/koi/src/surfaces/http/peers.rs#L33) [kernel/query.rs:260](../../../crates/koi/src/kernel/query.rs#L260)

**Trace.** A reader runs after new evidence is swapped but before endpoints and services update. The ID can be the same while readiness belongs to different publications. A second global counter read alone cannot exclude this interval.

**Enforce.** Swap one immutable bundle per causally related group or use a writer-bracketed sequence with reader retries. Include the decision generation in derived answers. Preserve independent table revisions for incremental consumers.

### I28. Late watchers must receive the latest state and incremental edits must start from their accepted baseline

**Operations and enforcement.** Publish with no receivers, subscribe, coalesce, reconnect, change coverage, reject an edit or exceed a query bound. **Structural** retained watch storage, **runtime** initial mark, baseline reset and error handling. [kernel/store.rs:85](../../../crates/koi/src/kernel/store.rs#L85) [kernel/query.rs:490](../../../crates/koi/src/kernel/query.rs#L490) [kernel/query.rs:603](../../../crates/koi/src/kernel/query.rs#L603) [kernel/query.rs:644](../../../crates/koi/src/kernel/query.rs#L644) [surfaces/http/sse.rs:32](../../../crates/koi/src/surfaces/http/sse.rs#L32) [wire/client/sse.rs:34](../../../crates/koi-wire/src/client/sse.rs#L34)

**Control.** Publish twice with zero subscribers, then subscribe. Expect the second value. A coverage transition must reset the keyed baseline. Skipped global revisions need not mean lost edits.

**Enforce.** Encapsulate state senders to require retaining writes, version the subscription separately from table revisions and compare randomized watch reconstructions with fresh queries after every reset.

### I29. Activity sequence, replay order and live emission must agree

**Operations and enforcement.** Every concurrent activity record, ring eviction, subscription and lag. **Runtime** atomic sequence allocation, locked ring, bounded broadcast and explicit lag. **Absent** ordering across allocation, insertion and send. [kernel/activity.rs:41](../../../crates/koi/src/kernel/activity.rs#L41) [kernel/intent.rs:409](../../../crates/koi/src/kernel/intent.rs#L409)

**[Probe](probes.rs#L170).** Pause the first producer during string conversion after it reserves sequence 1. Record 2 and resume 1. The ring contains [2,1]. A separate scheduling gap exists between insertion and send.

**Enforce.** Prepare payloads first. Serialize sequence assignment, ring update and synchronous broadcast together. If events must describe mutation order, enqueue them while committing the originating mutation.

### I30. UDP is an occurrence stream with a distinct lifetime per binding

**Operations and enforcement.** Listen, subscribe, send, receive, filter, drop, fatal socket error, rebind, lag and shutdown. **Structural** generation handle per binding. **Runtime** shared registry lock, per-receiver sequence, limits and explicit gaps. [network/udp.rs:82](../../../crates/koi/src/network/udp.rs#L82) [network/udp.rs:112](../../../crates/koi/src/network/udp.rs#L112) [network/udp.rs:225](../../../crates/koi/src/network/udp.rs#L225) [network/udp.rs:302](../../../crates/koi/src/network/udp.rs#L302)

**Control.** Deliver two identical datagrams, then drop the last subscriber while a new listener starts. Both occurrences should survive, and an old handle must not retire its replacement. Binding changes can change facts. Payload receipt alone must not.

**Enforce.** Keep a single receive owner. Expose a binding incarnation alongside the sequence for clients spanning reconnects. Retain the last-drop and lag tests.

### I31. Capacity must apply to every path that creates a retained slot

**Operations and enforcement.** Offer replacement, owner coverage update, withdrawal, lease expiry, evidence insertion, refresh and expiry. **Runtime** 256-owner and 2,048-offer checks on replacement and 512 reports per HTTP batch. **Absent** equivalent owner admission at coverage creation and a per-endpoint observer budget here. [kernel/intent.rs:18](../../../crates/koi/src/kernel/intent.rs#L18) [kernel/intent.rs:339](../../../crates/koi/src/kernel/intent.rs#L339) [kernel/intent.rs:459](../../../crates/koi/src/kernel/intent.rs#L459) [kernel/intent.rs:549](../../../crates/koi/src/kernel/intent.rs#L549) [wire/lib.rs:53](../../../crates/koi-wire/src/lib.rs#L53)

**Trace.** Setting Available on a previously unseen owner inserts an empty default slot before returning for equality. The slot counts toward later admissions despite no visible change.

**Enforce.** Centralize slot allocation and accounting, avoid materializing default no-ops, bound retained observation cardinality and age, and reclaim empty available owners. Return a typed capacity result everywhere.

### I32. Wire URLs must round-trip the original endpoint address and port

**Operations and enforcement.** Offer submission, mDNS IPv6 discovery, service URL construction, probe formatting and URL consumers. **Runtime** probes format parsed IPs as sockets. **Absent** IPv6 authority formatting in the ledger. [kernel/intent.rs:798](../../../crates/koi/src/kernel/intent.rs#L798) [network/health.rs:173](../../../crates/koi/src/network/health.rs#L173)

**[Probe](probes.rs#L131).** The endpoint `::1` on 8000 becomes `http://::1:8000`. The intended URL is `http://[::1]:8000`.

**Enforce.** Share one typed authority formatter, with separate validated handling for DNS hostnames. Round-trip IPv4, IPv6 and hostnames through the client parser.

### I33. DNS answers must honor both owner precedence and the requesting client's view

**Operations and enforcement.** Operator put/delete, certmesh, floating and offer replacement, zone attach, suffix change, UDP/TCP and local resolver queries. **Runtime** precedence per name and type, scope filtering and loopback substitution. **Conventional** agreement with hosts and other resolvers. [network/dns.rs:98](../../../crates/koi/src/network/dns.rs#L98) [network/dns.rs:251](../../../crates/koi/src/network/dns.rs#L251) [network/dns.rs:396](../../../crates/koi/src/network/dns.rs#L396) [network/dns.rs:477](../../../crates/koi/src/network/dns.rs#L477) [surfaces/https/reconcile.rs:311](../../../crates/koi/src/surfaces/https/reconcile.rs#L311)

**Trace.** Put a higher-precedence address at a local route name. The effective table can contain that address while local DNS returns loopback because substitution follows precedence. Reopening old qualified records under a changed zone can append the new suffix. Floating selection deliberately falls back to declared candidates if none is ready. Its helper alone does not establish a live producer.

**Enforce.** Persist explicit zone identity and relative versus absolute names. Validate names for wire serialization at admission. Expose the effective client-specific answer, its provenance and conflicts separately from the stored row. Test local, LAN and hosts results independently.

### I34. Discovery evidence can propose a route but cannot establish peer identity

**Operations and enforcement.** Receive mDNS, select LAN, publish offers, reconnect, change DHCP address, ingest gossip, rename, join, drop or refuse a link, select aliases, generate SSH config. **Runtime** announcement filtering, roster labels, proof-aware ranking and joined-address gating in DNS. **Conventional** consistent reuse across consumers. [kernel/discovery.rs:12](../../../crates/koi/src/kernel/discovery.rs#L12) [surfaces/https/reconcile.rs:279](../../../crates/koi/src/surfaces/https/reconcile.rs#L279) [surfaces/https/reconcile.rs:352](../../../crates/koi/src/surfaces/https/reconcile.rs#L352) [surfaces/https/reconcile.rs:489](../../../crates/koi/src/surfaces/https/reconcile.rs#L489) [surfaces/cli/ssh_config.rs:49](../../../crates/koi/src/surfaces/cli/ssh_config.rs#L49)

**Trace.** A listed peer has a remembered address while disconnected. An advertised hint can remain visible and SSH generation accepts a nonempty link address without the joined/proven filter. Strict host-key checking is still enabled. The DNS selector requires a joined proven link, with a special case when the joined address is unusable as a LAN address.

**Enforce.** Carry distinct candidate, authenticated and currently proven address types keyed by machine and link generation. Reuse a single eligibility predicate for destinations claimed as proven. Keep hints visible as hints and fall back to a canonical hostname for SSH.

### I35. Explanations and federated results must state exactly what was observed

**Operations and enforcement.** Name lookup, route selection, local or remote explain, active check, peer enumeration, paging, merge, aggregation and formatting. **Runtime** route and endpoint identity, peer filtering, per-shard coverage and paging revision checks. **Conventional** interpretation of the eligible set. [kernel/query.rs:236](../../../crates/koi/src/kernel/query.rs#L236) [surfaces/explain.rs:159](../../../crates/koi/src/surfaces/explain.rs#L159) [surfaces/http/peers.rs:138](../../../crates/koi/src/surfaces/http/peers.rs#L138) [surfaces/cli/federated.rs:52](../../../crates/koi/src/surfaces/cli/federated.rs#L52) [surfaces/cli/federated.rs:134](../../../crates/koi/src/surfaces/cli/federated.rs#L134)

**Control and trace.** A healthy sibling must not explain an unhealthy selected endpoint. DNS configuration alone cannot prove client connectivity. A listed but non-callable peer is filtered before federation, so all attempted shards can succeed with fewer sources than roster members. Unknown readiness may permit an attempt.

**Enforce.** Include eligible, excluded, failed and successful source counts with reasons and per-shard versions. Keep advertisement, membership, call eligibility, readiness and active probe results distinct in every format.

## Trust boundaries and durable controls

### I36. Listener authority must bound every request and every derived answer

**Operations and enforcement.** Operator and Pond binding, workload bridge setup, Host and Origin validation, token authentication, query compilation, watch, explain, MCP delegation and mutation dispatch. **Runtime** loopback constraint, middleware, per-request extractor, role and owner checks, sealed row and column rules. **Structural** row types identify their source. **Conventional** trusted in-process callers can construct contexts. [surfaces/http/mod.rs:63](../../../crates/koi/src/surfaces/http/mod.rs#L63) [surfaces/http/mod.rs:397](../../../crates/koi/src/surfaces/http/mod.rs#L397) [surfaces/http/middleware.rs:72](../../../crates/koi/src/surfaces/http/middleware.rs#L72) [kernel/grant.rs:129](../../../crates/koi/src/kernel/grant.rs#L129) [kernel/grant.rs:224](../../../crates/koi/src/kernel/grant.rs#L224) [kernel/mod.rs:259](../../../crates/koi/src/kernel/mod.rs#L259)

**Control.** A Pond inventory query only sees eligible LAN discovery rows. A workload batch containing one unauthorized observation must leave the entire request unchanged. Strict workload authentication and the shared bridge are distinct deployment choices.

**Enforce.** Keep raw store mutation private, issue capabilities only through trusted constructors and test all source, output, projection and mutation combinations under every listener. Apply visibility before aggregation as in I05.

### I37. Revoking a credential must have a defined effect on already-open operations

**Operations and enforcement.** Token creation, persistence, revoke, expiration, request authentication, SSE subscription, UDP listen and retry. **Runtime** token digests, expiry and per-request validation. **Conventional** lifetime of a previously admitted stream. [kernel/workload_tokens.rs:35](../../../crates/koi/src/kernel/workload_tokens.rs#L35) [kernel/workload_tokens.rs:116](../../../crates/koi/src/kernel/workload_tokens.rs#L116) [surfaces/http/middleware.rs:154](../../../crates/koi/src/surfaces/http/middleware.rs#L154) [surfaces/http/sse.rs:62](../../../crates/koi/src/surfaces/http/sse.rs#L62) [surfaces/http/sse.rs:204](../../../crates/koi/src/surfaces/http/sse.rs#L204)

**Trace.** Admit a watch, then revoke its grant. A fresh request has to reauthenticate. A previously captured context has no live grant expiry or cancellation handle in this path. Request admission and continuous authorization provide different guarantees.

**Enforce.** Explicitly define revocation latency. Give long-lived operations a grant ID, expiry timer and cancellation receiver and terminate them when the grant changes. Test both existing and new subscriptions.

### I38. Onboarding consent must remain distinct from membership

**Operations and enforcement.** LAN selection, posture classification, trust changes, door advertisement, timed window, incoming invitation, prepare join, knock, admission and replay. **Runtime** posture and mode checks on automatic onboarding, persisted asking state, request verification and signed admission. **Conventional** operator verification of intended network and machine. [surfaces/https/coordinator.rs:54](../../../crates/koi/src/surfaces/https/coordinator.rs#L54) [certmesh/node/onboarding.rs:260](../../../crates/koi/src/certmesh/node/onboarding.rs#L260) [certmesh/node/ceremonies.rs:168](../../../crates/koi/src/certmesh/node/ceremonies.rs#L168) [certmesh/node/ceremonies.rs:282](../../../crates/koi/src/certmesh/node/ceremonies.rs#L282) [roster/join.rs:174](../../../crates/koi-roster/src/join.rs#L174)

**Control.** An accepted invitation can leave the machine asking with no signed membership. A discovered name alone cannot make that machine a member. A posture signal only gates onboarding.

**Enforce.** Use distinct typed states for discovered, asking, admitted and joined. Bind automatic consent to the current LAN generation and expiry, and recheck at durable admission.

### I39. A signed membership transition must preserve the trusted anchor, order and removal memory

**Operations and enforcement.** Found, join, admit, remove, rename, change duties, recover, apply direct roster or compact proof, restore journal and receive peer synchronization. **Runtime** pin, signatures, rank, epoch and checkpoint verification, removal memory and explicit recovery rules. **Conventional** continuity of local durable history. [roster/roster/store.rs:97](../../../crates/koi-roster/src/roster/store.rs#L97) [roster/roster/store.rs:197](../../../crates/koi-roster/src/roster/store.rs#L197) [roster/roster/store.rs:318](../../../crates/koi-roster/src/roster/store.rs#L318) [roster/roster/store.rs:823](../../../crates/koi-roster/src/roster/store.rs#L823) [certmesh/node/journal.rs:75](../../../crates/koi/src/certmesh/node/journal.rs#L75)

**Control.** Reoffering an older rank cannot replace a newer held roster. A listed key still remembered as removed does not regain active membership merely by reappearing. Restoring an older complete directory may discard later local knowledge.

**Enforce.** Keep one verified transition API with an opaque validated result. Include removal memory in restart and compact-proof equivalence tests. For rollback detection, compare against an independently retained checkpoint. Do not assume a full linear log of every intermediate roster.

### I40. A renewal authorizes only its current roster for a bounded local interval, subject to the explicit zero-keeper rule

**Operations and enforcement.** Keeper duty change, signing, receipt, replay, forwarding, restoration, clock jump, partition, expiry and route use. **Runtime** current hash, keeper membership, time tolerance, monotonic stamp selection, journal commit and live rechecks. [roster/roster/store.rs:433](../../../crates/koi-roster/src/roster/store.rs#L433) [certmesh/transport/renewal.rs:85](../../../crates/koi/src/certmesh/transport/renewal.rs#L85) [certmesh/transport/renewal.rs:113](../../../crates/koi/src/certmesh/transport/renewal.rs#L113) [certmesh/transport/mod.rs:233](../../../crates/koi/src/certmesh/transport/mod.rs#L233)

**Control.** A stamp for the prior hash cannot renew the replacement. With active keepers the default freshness window is 24 hours. The zero-keeper case is explicitly unbounded. A partition with a keeper can renew its last known state. Freshness cannot prove global convergence.

**Enforce.** Surface bounded, unbounded, skew and stale explicitly. Require an explicit policy decision before entering unbounded mode. Test expiry, wake, future timestamps and partitions independently of web certificate lifetimes.

### I41. Approval must authorize exactly the reviewed transition

**Operations and enforcement.** Enable, confirm or disable optional approval, preview, admit, rename, remove, change duties, delegate and retry after a failed save. **Runtime** when enabled, the reviewed roster and proposal hashes must match, and replay state is staged with the mutation. **Absent** a universal multi-keeper quorum requirement. The standalone verifier is a library capability. [certmesh/node/approval.rs:123](../../../crates/koi/src/certmesh/node/approval.rs#L123) [certmesh/node/approval.rs:180](../../../crates/koi/src/certmesh/node/approval.rs#L180) [certmesh/node/membership.rs:22](../../../crates/koi/src/certmesh/node/membership.rs#L22) [certmesh/node/governance.rs:75](../../../crates/koi/src/certmesh/node/governance.rs#L75) [roster/quorum.rs:168](../../../crates/koi-roster/src/quorum.rs#L168)

**Control.** Review against roster R, then change the roster before applying the review. The old approval should fail. A build containing quorum verification gives no assurance that daemon governance invokes it.

**Enforce.** Pass a non-reusable verified proposal object into the commit path. If quorum is a deployment requirement, persist the policy and enforce it at every applicable transition. Keep recovery semantics explicit.

### I42. Only an authenticated, current connection may own live peer state

**Operations and enforcement.** Dial, accept, negotiate, proof exchange, control RPC, simultaneous connection replacement, gossip, stamps, address persistence, disconnect, removal and resume. **Runtime** peer TLS and ALPN, signed mode and roles, matching connection IDs and link synchronization. Ordinary frames are bounded at 256 KiB, proof frames at 1 MiB in the applicable exchanges. [certmesh/transport/channel.rs:100](../../../crates/koi/src/certmesh/transport/channel.rs#L100) [certmesh/transport/handshake.rs:82](../../../crates/koi/src/certmesh/transport/handshake.rs#L82) [certmesh/transport/handshake.rs:293](../../../crates/koi/src/certmesh/transport/handshake.rs#L293) [certmesh/transport/wire.rs:156](../../../crates/koi/src/certmesh/transport/wire.rs#L156) [certmesh/transport/link_task.rs:168](../../../crates/koi/src/certmesh/transport/link_task.rs#L168) [certmesh/transport/link_task.rs:284](../../../crates/koi/src/certmesh/transport/link_task.rs#L284) [certmesh/node/journal.rs:299](../../../crates/koi/src/certmesh/node/journal.rs#L299)

**Control.** End old connection A after replacement B joins. A must not remove B's routes or mark B disconnected. A signed control exchange must not join live synchronization. A larger valid proof can still fail transport with an older peer.

**Enforce.** Use distinct authenticated control and live-link handles. Require a current connection token for every derived write and cleanup. Preflight encoded proof size before committing roster growth and test mixed-version rejection.

### I43. Application caller identity requires a verified member channel for the exact service

**Operations and enforcement.** Resolve target, select SNI, ordinary proxy, IPC registration and dial, member handshake, handoff, relay, withdrawal, roster change and expiry. **Runtime** member proof and binding, exact route, application acknowledgement, freshness and withdrawal watches. **Conventional** downstream separation of ordinary and member listeners. [network/tls_front.rs:136](../../../crates/koi/src/network/tls_front.rs#L136) [certmesh/route.rs:45](../../../crates/koi/src/certmesh/route.rs#L45) [surfaces/mesh/proof.rs:12](../../../crates/koi/src/surfaces/mesh/proof.rs#L12) [surfaces/mesh.rs:123](../../../crates/koi/src/surfaces/mesh.rs#L123) [surfaces/mesh.rs:213](../../../crates/koi/src/surfaces/mesh.rs#L213) [wire/member/ipc.rs:147](../../../crates/koi-wire/src/member/ipc.rs#L147)

**Control.** Ordinary HTTPS can arrive at an upstream from loopback. This supplies no member principal. A verified application relay tied to a changed roster hash or withdrawn route must stop. Unknown readiness is not proof of successful handoff.

**Enforce.** Represent verified calls as an unforgeable transport-specific application type. Revoke on route incarnation as well as value changes, since a coalesced withdraw and identical re-add may look unchanged. Keep platform-specific IPC lifetime tests.

### I44. Every long-lived transport needs an explicit authorization lifetime

**Operations and enforcement.** Library TCP service registration, ACL evaluation, tunnel open, upstream connect, forwarding, service removal, ACL changes and roster expiry. **Runtime** admission-time membership and ACL evaluation. **Absent** an equivalent to the application relay's ongoing authorization guard in the raw copy loop. [certmesh/transport/tcp_tunnel.rs:96](../../../crates/koi/src/certmesh/transport/tcp_tunnel.rs#L96) [certmesh/transport/tcp_tunnel.rs:195](../../../crates/koi/src/certmesh/transport/tcp_tunnel.rs#L195) [surfaces/mesh.rs:213](../../../crates/koi/src/surfaces/mesh.rs#L213)

**Trace.** An admitted raw relay is copying bytes when its registration changes. Its copy loop observes socket progress only. This library path is separate from CLI member calls. No deployed listener or live traffic was tested.

**Enforce.** Define whether grants last for admission or connection lifetime. For continuous authorization, share revocation and service-generation cancellation with the member relay and recheck before acknowledging connection setup.

### I45. Web signing material must be attributable to the right space, machine and duty

**Operations and enforcement.** Foundation, keeper promotion or demotion, root or machine-authority receipt, journal restore, name change, leaf or CSR issuance and OS trust installation. **Runtime** current keeper and connection, committed or pinned root, verified chain, domain and recipient-duty checks on receipt. **Conventional** legacy first-keeper trust and custody of previously issued material. [certmesh/transport/authority.rs:19](../../../crates/koi/src/certmesh/transport/authority.rs#L19) [certmesh/node/journal.rs:320](../../../crates/koi/src/certmesh/node/journal.rs#L320) [certmesh/node/authority.rs:74](../../../crates/koi/src/certmesh/node/authority.rs#L74) [platform/install.rs:122](../../../crates/koi/src/platform/install.rs#L122) [SECURITY.md:121](../../../SECURITY.md#L121)

**Control.** A renamed member awaiting a matching domain must not issue for its new name using the old machine authority. Removing a keeper cannot recall previously copied signing material.

**Enforce.** Centralize authorization in short-lived issuer handles bound to role, space, permitted names and authority generation. Revalidate restored material before activation, report legacy pinning explicitly and plan rotation for custody changes.

### I46. All listeners for one daemon must agree on issuer identity and each credential's restart behavior

**Operations and enforcement.** Listener startup and teardown, JWT issue and rotation, JWKS fetch, ACME nonce, account, order and finalization, SSH CA creation, client configuration export and restart. **Structural** shared handles per live kernel. **Runtime** private JWT persistence and overlap, ACME staged updates and nonce consumption. SSH CA and serials are process-local. [surfaces/http/mod.rs:120](../../../crates/koi/src/surfaces/http/mod.rs#L120) [certmesh/identity.rs:149](../../../crates/koi/src/certmesh/identity.rs#L149) [wire/jwt.rs:129](../../../crates/koi-wire/src/jwt.rs#L129) [certmesh/acme.rs:109](../../../crates/koi/src/certmesh/acme.rs#L109) [certmesh/acme.rs:456](../../../crates/koi/src/certmesh/acme.rs#L456) [certmesh/ssh_ca.rs:16](../../../crates/koi/src/certmesh/ssh_ca.rs#L16) [surfaces/cli/ssh_config.rs:15](../../../crates/koi/src/surfaces/cli/ssh_config.rs#L15)

**Trace.** Export an SSH CA line, restart and request the CA again. A newly generated issuer changes the trust line. This is consistent with process-local design but incompatible with assuming a durable SSH anchor. Repeated JWT rotation during the previous-key overlap is rejected.

**Enforce.** Publish issuer fingerprints and lifetime semantics. Persist the SSH CA and serial allocator under protected storage if exported trust is intended to survive restarts. Otherwise label it temporary. Test cross-listener identity and restart separately per credential class.

### I47. A rejected durable mutation must be invisible to readers and later saves

**Operations and enforcement.** Route, DNS and view upsert or removal, grant create or revoke, ACME updates, JWT rotation, journal and approval writes, schema migration and restart. **Runtime** candidate staging, serialization, bounded envelopes, sync and atomic per-file replacement when durable state is attached. **Conventional** complete semantic validation on reload. [kernel/persist.rs:115](../../../crates/koi/src/kernel/persist.rs#L115) [kernel/persist.rs:306](../../../crates/koi/src/kernel/persist.rs#L306) [kernel/mod.rs:117](../../../crates/koi/src/kernel/mod.rs#L117) [network/dns.rs:146](../../../crates/koi/src/network/dns.rs#L146) [surfaces/https/route_store.rs:105](../../../crates/koi/src/surfaces/https/route_store.rs#L105) [certmesh/node/journal.rs:276](../../../crates/koi/src/certmesh/node/journal.rs#L276) [certmesh/acme.rs:109](../../../crates/koi/src/certmesh/acme.rs#L109)

**Control.** Make the target a directory in temporary storage. Reject the edit, restore a writable target, save another edit, restart and verify the rejected value never surfaces. A parent sync failure after a committed rename is a durability warning. It cannot safely be handled as a precommit rejection.

**Enforce.** Use one typed stage–validate–persist–publish primitive with distinct rejected, committed and durability-uncertain outcomes. Reject invalid restored entries or surface an explicit degraded state. Test concurrency, restart, locked files and failpoints on both sides of rename.

### I48. Missing, corrupt, sealed and intentionally retired state must remain distinguishable

**Operations and enforcement.** Provision, open, import, migrate, seal, restart, restore, leave and clean up. **Runtime** version and checksum checks, sealed payload authentication, legacy-backup detection, departure checks and cleanup receipts. **Conventional** filesystem confidentiality, backup history and legitimate deletion. [kernel/persist.rs:155](../../../crates/koi/src/kernel/persist.rs#L155) [kernel/persist/private.rs:80](../../../crates/koi/src/kernel/persist/private.rs#L80) [certmesh/node/journal.rs:41](../../../crates/koi/src/certmesh/node/journal.rs#L41) [certmesh/node/journal.rs:180](../../../crates/koi/src/certmesh/node/journal.rs#L180) [platform/departure.rs:48](../../../crates/koi/src/platform/departure.rs#L48) [SECURITY.md:111](../../../SECURITY.md#L111)

**Trace.** A genuinely missing journal with no legacy backup takes the new identity path. A valid older copy can pass integrity checks while losing newer state. A corrupt envelope should stop loading. Default filesystem-only storage requires private directories.

**Enforce.** Maintain explicit provisioning and departure receipts, check ownership and effective permissions before loading secrets, keep independent recovery checkpoints, and keep backups and exported credentials inside the custody boundary.

### I49. Installation scope must bound machine-wide side effects

**Operations and enforcement.** Install, switch profiles, manual serve, restart, select a member runtime, bind management, enable Certmesh, automatic trust, repair, leave and uninstall. **Runtime** launch flags, elevation or validated Unix runtime selection, loopback management and elevated OS worker checks. **Conventional** correct service definitions and ownership. [surfaces/cli/serve.rs:29](../../../crates/koi/src/surfaces/cli/serve.rs#L29) [surfaces/cli/serve.rs:73](../../../crates/koi/src/surfaces/cli/serve.rs#L73) [platform/profile.rs:8](../../../crates/koi/src/platform/profile.rs#L8) [wire/member/ipc.rs:12](../../../crates/koi-wire/src/member/ipc.rs#L12) [surfaces/https/worker.rs:163](../../../crates/koi/src/surfaces/https/worker.rs#L163)

**Control.** A per-user launch with `--no-certmesh` must not join or provision OS trust. A whole-machine profile requiring a token must preserve that requirement on manual restart against its state directory. A configured listener is distinct from a successfully bound one.

**Enforce.** Resolve a typed installation scope once. Require explicit machine capabilities at every privileged adapter and test generated service definitions and effective startup together. Preserve a durable cleanup receipt until native removal is verified.

### I50. Domain separation must survive new dependencies, features and internal shortcuts

**Operations and enforcement.** Add Cargo edges or default features, introduce cross-context imports, move query logic to surfaces, expose raw mutation APIs or embed Kubernetes in the daemon. **Structural** crate boundaries and unsafe-code prohibition. **Runtime in CI** syntax and dependency checks. **Conventional** semantic ownership inside the daemon. [CONTRIBUTING.md:34](../../../CONTRIBUTING.md#L34) [crates/koi/tests/architecture_boundaries.rs:93](../../../crates/koi/tests/architecture_boundaries.rs#L93) [kernel/store.rs:102](../../../crates/koi/src/kernel/store.rs#L102) [kernel/mod.rs:408](../../../crates/koi/src/kernel/mod.rs#L408)

**Control.** A direct sideways import should fail the boundary suite. A surface independently deriving readiness from legal table reads can still pass it, as in I04.

**Enforce.** Narrow published interfaces to typed read snapshots and domain-owned writers. Keep the roster free of I/O dependencies, the wire DTO feature set runtime-free and the Kubernetes adapter outside the daemon. Add semantic equivalence checks alongside import and feature-matrix tests.

## Verification and reuse

On Windows, 157 existing tests passed in the selected groups. The fixture regeneration test was ignored by design. All 16 characterization probes passed, which means they reproduced the current behavior. They deliberately live outside the default suite. After each fix, invert the corresponding assertion into a permanent regression test in the owning crate. The missing-directory probe covers a missing path. Other scan failures were traced in source. The two-writer probe uses two independent stores in one process. No physical LAN, actual clock adjustment, native trust change, long-duration renewal, multi-host interruption or Unix-specific behavior was exercised.

| Existing test group | Passed | Scope |
|---|---:|---|
| koi-daemon | 93 | Architecture, peer wire, contracts, deterministic simulation, HTTP/SSE, ledger, networking, federation, persistence, grants, workload authentication and OCI |
| koi-k8s | 8 | Library, bridge end to end and shutdown |
| koi-roster and koi-wire | 56 | Libraries and integration tests with all features, including vectors, state machines, clients and sessions |

The following PowerShell runs the probes from the repository root. It uses the bridge's existing test dependencies and refuses to overwrite an existing test file.

```powershell
$source = (Resolve-Path 'docs/analysis/invariants-22c303c3/probes.rs').Path
$target = Join-Path (Get-Location) 'crates/koi-k8s/tests/invariants_22c303c3.rs'
$hash = (Get-FileHash -LiteralPath $source).Hash
$created = $false
try {
    [System.IO.File]::Copy($source, $target, $false)
    $created = $true
    cargo test --locked -p koi-k8s --test invariants_22c303c3
    if ($LASTEXITCODE -ne 0) { throw 'Probe run failed' }
} finally {
    if ($created -and (Test-Path -LiteralPath $target) -and
        (Get-FileHash -LiteralPath $target).Hash -eq $hash) {
        Remove-Item -LiteralPath $target
    }
}
```

The existing groups can be repeated independently. The review used cached dependencies with `--offline`.

```powershell
cargo test --locked -p koi-daemon --test kernel_linqr --test persistence --test architecture_boundaries --test verify_grants --test workload_auth --test dst_simulation --test workloads_oci --test contract_conformance --test external_consumer_contract --test peers_and_federated --test network_providers --test certmesh_peer_wire --test http_sse_e2e
cargo test --locked -p koi-k8s --lib --test k8s_bridge_e2e --test shutdown
cargo test --locked -p koi-roster -p koi-wire --all-features --lib --tests
```

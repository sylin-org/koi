# Mission Deslop

**Resident service and application experience · revised 15 December 2026 · source baseline `692483fa5e`**

> Break and rebuild as necessary, aiming for the minimum number of maximally meaningful moving parts.

**An application should be able to ask once, go about its business, and trust Koi to keep its answer or its commitment current.** That should work for months on a machine where nobody opens Koi.

Build the next increment around two independent applications. One offers a service and declares how to tell when it is ready. The other wants to know whether any eligible provider is ready on its network. Neither knows how to keep DNS, discovery, checks and leases in sync. Either may start first. Unplug the network, replace the provider, restart Koi and bring the network back. Both applications recover within their grants. An operator can inspect what happened afterward.

Keep the small tools useful on their own. A container that needs one host UDP socket should pay for that socket and its delivery path. Koi can name a printer without installing anything on it, enrolling it or giving it a proxy.

## Where work resumes

Milestones 1–3 established useful behavior in the development tree. Keep their tests even if the implementation underneath them disappears. [Release readiness](../launch/README.md) and the [launch ledger](../../fleet/launch/LEDGER.md) continue to govern shipped claims.

| Prior work | Keep as a regression test |
| --- | --- |
| **1 · Replacement** | [Runtime origin and scoped checks](../../crates/koi-compose/src/catalog.rs) survive reordering. A new instance, even on the same port, inherits no old success. A durable favorite follows the proven service. A probe path never becomes the app URL. |
| **2 · Endpoint actions** | [Open, Choose and Copy](../ux/action-proof.md) use a current endpoint and generation. Withdrawal invalidates a selection. History remains inspectable. Native, authenticated browser and restricted LAN views respect their authority. |
| **3 · Quiet state** | [Composition](../../crates/koi-compose/src/cores.rs) captures inputs once. Product and catalog revisions change independently. With fixed inputs and no deadline, 21 one-second steps produce zero extra catalog revisions or payloads. Probe expiry and ten-minute history eviction still fire without input. |

**Start at [4 · Ask and watch](#4-ask-and-watch).** Preserve the quiet baseline at 1, 100, 1,000 and 4,096 services. Recheck it as the query path replaces current reads. Installed, independent-client and candidate evidence remain separate.

This sequence replaces the previous milestones 4–9. Ownership and dependency cuts land with the capabilities they simplify. Installed trials can run throughout. Deliberate sharing and trusted HTTPS retain separate acceptance criteria.

## What runs on the host

```text
 CLI · HTTP · IPC · MCP · Rust · first-party UI
                  │
       authenticate and bind caller, scope and lifetime
                  │
           ┌──────┴──────────────┐
      ask / watch           act / maintain
           │                     │
      LinqR questions       admitted intent
           │                     │
           └── resident state ───┘
               ↑             │
           evidence     required work
               │             ↓
             provider operations
      OS · runtimes · existing tools · Koi
```

Preserve [Find, Trust, Connect](../adr/024-public-identity-find-trust-connect.md) in both directions. An app can publish or observe, attest or verify, listen or connect. Maintenance follows the lifetime of the operation. Give each responsibility one owner. Let actual dependencies determine the crate boundaries.

| Owner | Responsibility | What disappears |
| --- | --- | --- |
| **State** | Domain owners supply typed facts. One composition writer publishes a coherent, immutable view of the host. LinqR asks questions over authorized rows. | Parallel inventories, repeated correlation, transport-specific availability judgments |
| **Intent** | The admitting owner keeps the caller, scope, obligations, lifetime and release conditions. Koi observes active demand just as applications observe services. | Per-client setup sequences, unconditional workers, duplicate lists of desired work |
| **Providers** | Each real provider owns its native resources, protocol state, I/O and teardown. Composition chooses a permitted route per operation. | Duplicate listeners, whole-stack restarts and machinery that mirrors every provider behind a generic framework |

Keep [domain ownership](../adr/043-observable-domain-boundaries.md). One logical view can reference immutable domain snapshots. It need not copy every record under a global lock. Keep sockets, keys and protocol handles with their owners. No network I/O while publishing a revision.

### Memory and onboarding

| Lifetime | Keep | Update and forget |
| --- | --- | --- |
| **Durable** | Installation identity, grants, membership, user preferences, explicit persistent intent and ownership receipts | Load on boot. Preserve existing custody and recovery rules. Revalidate before acting. A remembered peer starts with unknown presence. |
| **Warm** | Interfaces, scoped capabilities, participants, services, endpoints and current evidence | Incorporate authorized runtime, OS, discovery, health and trust updates once. Withdraw, expire or mark stale when the source changes. Bound retained history. |
| **Hot** | Active questions, last visible answers, shared browse demand, live resource references | Prepare on demand, share compatible work, invalidate on permission or network change and release on last interest or expiry. Bound retained answers and queues per caller. |
| **In flight** | Datagram and proxy bytes | Deliver directly from the provider with bounded buffering. Keep payloads out of history. A packet never advances the global revision. Preserve equal occurrences. |

On boot, learn the host and available native facilities, restore obligations, start permitted ambient observation and settle. A service with no attached clients still renews identities, serves admitted publications and observes configured sources. Timers follow real deadlines. Inspecting the current inventory must never wake every provider.

Onboarding enriches a participant. An advertisement supplies a scoped claim. A check supplies a result from a particular observer against a particular endpoint generation. An identity binding supplies evidence of who made a claim. Keep the origin, observer, scope, time and validity of each. Never merge solely by display name or address. Network movement invalidates the affected routes and evidence before work resumes. Home grants stay at home.

The catalog becomes a named query over these facts. Start with the existing [catalog snapshot](../../crates/koi-common/src/service.rs) as the input. As sources move behind the question interface, replace each old projection in the same change. Never maintain a second writable catalog.

### The two directions of awareness

An application follows the answer to “which services match?” Koi follows the answer to “which resources must be active to serve admitted work?” Both can use LinqR. Only an authorized owner can turn an answer into an effect.

1. Admit interest before acquiring its resource. A subscription can be pending while a provider starts. Internal bookkeeping watches cannot recursively create demand.
2. Derive the distinct requirements of active sessions, leases and durable obligations. Translate explicit source parameters into resource keys. A predicate over known rows alone grants no permission to open a socket, browse a network or publish a service.
3. Use a suitable existing facility, delegate through a supported interface, or supply the missing operation within granted authority. Apply [gentle participation](../adr/035-gentle-participation.md) and [mDNS provider selection](../adr/039-mdns-control-plane-ownership.md) per operation. Expose a blocked or recovering state when necessary.
4. Report ready after acquisition succeeds. Reconcile affected requirements on changes and deadlines. Release only resources and registrations Koi owns whose last requirement ended. A lost provider leaves valid intent pending. One-shot sends never replay as maintenance.

## Build order

| Milestone | Dependency | What can a consumer delete? |
| --- | --- | --- |
| **4 · Ask and watch** | 1–3 | Polling, inventory assembly and client-side answer comparison |
| **5 · Borrow a provider** | 4 for shared invocation and observation | Per-app socket and browse supervision |
| **6 · Delegate participation** | 4 and 5 | Publication, readiness, renewal and cleanup choreography |
| **7 · Operate and explain** | Read paths from 4, ownership evidence from 5–6 | Separate troubleshooting logic in each interface |

Test each capability from an application as it lands. Start operator explanations as soon as milestone 4 has a real answer. A second device can exercise every usable increment. No crate reshuffle or UX redesign blocks the first headless consumer.

### 4. Ask and watch

**First merge.** Start in [koi-compose](../../crates/koi-compose/src/catalog.rs). Use `ServiceCatalogRuntime::watch_status()` with a controlled clock. Project a compact queryable row per current service endpoint with its service ID, endpoint ID, generation, declared type, network scope and relevant evidence. Preserve a service with no current endpoint in the service view. Count distinct service IDs for this fixture, even when a service has multiple addresses. Keep this first change in process. Leave transports, indexing, provider startup and the UI alone.

Use the same saved question against a snapshot and its successors. Return the initial answer, including an empty one, then only meaningful changes. Subscribe and read the initial value from the same revisioned source so a concurrent update cannot fall between them. Compare the caller's visible answer in stable order. Keep timestamps and source revision bookkeeping out of equality unless requested. Report changes in coverage separately. A failed source must be distinguishable from a successful empty search.

**The first regression fixture** uses an application-defined service type, two providers on the main network and a third outside the caller's scope. “Inference” is fixture data. Readiness comes from a declared signal for the current binding. A bare mDNS claim proves advertisement only. Wait for the reader after each row so this test measures answer equality. Test coalescing independently.

| Stimulus while discovery is available | Any ready? | Provider count | Visible endpoints |
| --- | --- | --- | --- |
| A announced, readiness unknown | false | 0 | empty |
| A ready on 8000 | true | 1 | A:8000 |
| A replaces 8000 with 8001 and fresh readiness in one revision | unchanged | unchanged | A:8001 |
| Identical evidence, unrelated printer or hidden provider changes | unchanged | unchanged | unchanged |
| B ready on 8080 | unchanged | 2 | A:8001, B:8080 |
| A loses readiness | unchanged | 1 | B:8080 |
| B withdraws | false | 0 | empty |

Assert the emitted sequences. Existence yields `false → true → false`, count yields `0 → 1 → 2 → 1 → 0`, and the endpoint watch yields six answers. Also split replacement and readiness across revisions. The new target must wait for fresh evidence. Repeat with two addresses on A, loss of discovery, a grant withdrawn mid-watch and a daemon restart.

**Use [LinqR](https://github.com/sylin-org/LinqR) deliberately.** Pin one tested version across the selected crates and lockfile. The local `0.2.0-rc.2` experiment demonstrated the answer sequences over synthetic rows. It did not exercise Koi. Keep local checkout paths out of the build.

- Use `linqr` questions over typed in-memory rows. Re-evaluate on relevant revisions and compare the final authorized projection. `Changes` can suppress equal answers. Use `watch_on` only with a source that reads the latest revision on each signal.
- Use `linqr-wire` at the boundary for supported filters, fields, ordering and bounds. Koi grants access to the source. Seal mandatory row scope and permitted field use before filtering, ordering, counting or paging. Bound answer size, query cost and active watches. Never share cached answers across differing grants.
- Measure before indexing. `Router::route_cdc` can classify individual before/after pairs under a filter. Ordered windows, aggregates and projections still need whole-answer semantics. `Feed` fits occurrences in arrival order. Folding announcement arrivals cannot maintain a mutable topology.
- Keep application-specific fields out of the model. Carry the declared service type independently of presentation categories. Replace protocol-name guesses that promote a service to an application capability or assume how to open it. Require evidence for the destination.

**Next cut.** Put the same bounded operation behind [HTTP and SSE](../../crates/koi-serve/src/catalog.rs) and the [Rust client](../../crates/koi-client/src/lib.rs). Migrate the catalog read and watch to a default question. Use the existing [automation projection](../../crates/koi-serve/src/inventory.rs) for its remaining fields. Delete duplicate filtering and availability decisions as callers switch. Move CLI, IPC, MCP and embedded entry points onto the same typed operations one at a time. Each adapter advertises only what it can deliver. A channel without open-ended streams can offer a bounded read or explicitly decline a watch.

**Pass when** an external process on a headless host gets the same permitted answer as an in-process caller. Reconnect from one snapshot after a lost stream or changed epoch. Suppressed source revisions are normal. Use a delivery sequence if detecting gaps in deltas. Slow state readers may coalesce to the latest full answer. Revocation stops delivery. Snapshot reads cause no provider I/O. Measure idle wakeups, time to first answer, retained memory and evaluations per relevant change against milestone 3.

### 5. Borrow a provider

Separate response delivery from responsibility. A bounded refresh can wait for an answer. A registration can return immediately and outlive the requester. Watching a catalog can end without withdrawing anything. Every channel binds the authenticated caller, granted scope, deadline and cancellation before invoking the operation. Keep typed Rust calls and ordinary functions. A general command bus adds no value here.

**First prove UDP.** Build on [UdpRuntime](../../crates/koi-udp/src/lib.rs) and its [binding owner](../../crates/koi-udp/src/binding.rs). Replace the app's bind, subscribe, heartbeat and unbind sequence for a session watch with one operation. Preserve explicit lease and send use cases. A receive subscription grants no send rights.

Koi's first standing question is “which distinct UDP bindings do admitted subscriptions and leases require?” Key the answer by granted local address, network, port, socket options and sharing authority. Compare it with the handles actually held. A filter on incoming messages belongs to delivery. Changing that filter must leave the underlying binding alone.

| Transition | Observable result |
| --- | --- |
| No demand → A watches host UDP 2030 | Acquire once. Attach delivery before acknowledging readiness. Failed acquisition has a reason and leaves no orphan. |
| B requests a permitted filtered view of the same binding | One receive loop. Two independent readers. Reject incompatible sharing without disturbing A. |
| Two byte-identical datagrams arrive | Both reach every matching healthy reader. A slow reader gets an explicit gap or termination. No catalog change per packet. |
| A disconnects, then B disconnects | Keep the binding for B, then join and release it unless an independent lease remains. |
| Acquisition races cancellation, expiry, shutdown or network loss | Settle every waiter, preserve surviving obligations and prevent late callbacks from reviving a retired generation. |

**Then prove discovery.** A snapshot reads warm state. An authorized refresh can request a bounded browse of a named type on an eligible interface. A live source watch holds interest. Route these through the existing [DiscoveryHub](../../crates/koi-mdns/src/discovery.rs). Many consumers share compatible browsing and receive their own answers. Dropping the last transient consumer leaves standing obligations intact. Remove duplicate browse loops and independent caches in callers.

**Pass when** the two cases work through a real host provider with no UI. Demonstrate a constrained application using the host's permitted network perspective. Stop and restore a native provider. Preserve pending interest and avoid duplicate publication. Repeatedly attach and detach consumers. Active questions, queues, tasks and handles must return to the standing baseline. Only bounded warm evidence may remain. Extract shared Rust mechanics only where both cases require the same behavior.

### 6. Delegate participation

Take the lifetime expressed by [participate()](../../crates/koi-embedded/src/handle.rs) to a non-Rust application. Let an app describe an existing listener, a service type, its audience, a readiness signal and a lifetime in one request. Let an opted-in runtime supply equivalent intent for an unchanged app. The listener stays with its owner. An embedded caller can still ask Koi to own a listener. Announce only an established, permitted destination.

- **One host.** Build on [RunningCores](../../crates/koi-compose/src/cores.rs). Make starting a host and attaching to one explicit. Closing a client releases only its session. Daemon shutdown requires a distinct administrative operation. Retire the automatic backend switch, duplicate handles and repeated shutdown calls as callers move.
- **One owner per commitment.** Reconcile from the latest admitted intent and observed state. Preserve the [mDNS registry](../../crates/koi-mdns/src/registry.rs), identity journal and serialized platform changes. The [runtime orchestrator](../../crates/koi-compose/src/orchestrator.rs) contributes intent. Remove its parallel decisions about derived work as the common path takes over. Allow session, renewable lease or explicit durable ownership. Record durable effects before acknowledging completion.
- **Independent capabilities.** Publication may need an address and an advertisement. A requested check needs a target. An exact-name trusted route also needs the authorized name, suitable identity and listener. Acquire only the dependencies requested. Existing resolvers, proxies and authorities keep their jobs. Joining a trust group confers no application permission.
- **One release result.** Settle accepted work even after the requester disappears. Roll back partial acquisitions in dependency order, report unresolved effects and retry only safe reconciliation. Replace the duplicated [Health](../../crates/koi-health/src/lib.rs) and [DNS](../../crates/koi-dns/src/runtime.rs) lifecycle machinery one at a time. Exercise stop, terminal shutdown, panic and cancellation on both Tokio runtime flavors.

**Pass when** an app can offer and consume a service without embedding Koi or administering the daemon. Run consumer-first and publisher-first. Move networks, restart Koi, replace the app, lose a reply and withdraw. Reattach transient callers explicitly through their clients. Restore durable work without resurrecting expired sessions. Prove normal access from a second client before claiming peer reachability.

**Cut dependencies as ownership moves.** Keep contracts plain, provider types local and serving dependencies at the edges. Fold useful embedded hosting into composition and retire redundant facades. Extend the [external consumer builds](../../scripts/check-lean-embedded.sh) for a client without server engines, standalone discovery without unrelated engines or UI, and one fully assembled daemon. Check outside workspace feature unification. Remove source-scanning exceptions once Cargo enforces the boundary. Measure build time and artifact size on the same host.

### 7. Operate and explain

The operator, an application and an agent should be able to answer “what changed, what is Koi doing for me, and what requires my attention?” from the same permitted evidence. Start with a port replacement, unavailable discovery, failed readiness and a contested binding. Return the observer, endpoint generation, last valid evidence, current obligation, provider, reason and permitted next step. Compare CLI, HTTP, both MCP transports and the inspector for equivalent callers. Stop translating typed failures into strings before they reach the caller.

Keep [one Rust renderer](../../crates/koi-ui/src/lib.rs) and [the current navigation](../adr/047-one-interface-built-in-presenter.md) while proving the tasks. Replace the previous plan's navigation rebuild with these changes inside the existing experience.

- **Services and tray.** Keep the dense list, exact Open or Choose action, pins and compact inspector. Show current, stale, blocked and recovered states. Explain what a check established and from where. Preserve focus, selection, scroll and drafts. Closing the window leaves service work intact.
- **Tools and activity.** Keep mDNS inspection and active discovery directly accessible. Distinguish filtering cached answers from requesting fresh evidence. Show Certmesh identity and renewal in context. Let an authorized operator see why a resource is held and what would release it. Use bounded recent changes with explicit gaps in the inspector. Avoid a second history store.
- **Control.** Offer Check now only when a real bounded operation exists. Show effects, audience and ownership before a change. Keep notifications opt-in and tied to actionable transitions. Native owns OS integration. The authenticated browser uses the same actions. [Pond](../../crates/koi-serve/src/pond.rs) receives only its restricted projection.

**Pass when** a keyboard user can recover a failed service, inspect a live browse, edit a standalone DNS record and operate Certmesh within their role. Exercise narrow screens, enlarged text, 36 rows, live changes while typing and daemon downtime. Verify the [retained tasks](../ux/retained-task-audit.md) and delete redundant action paths in the same slice.

## Evidence and breaking changes

- **At each cut** pair a failing consumer scenario with its fix, the path deleted and the regression test. Keep the tree buildable. Update affected decisions, examples, [validation surfaces](../SURFACES.md) and release notes. Use comparisons in tests. Retire superseded production paths as soon as their replacements land.
- **At a contract break** version the affected schema deliberately. Migrate daemon, CLI, clients, MCP, SDKs, embedded examples and desktop together. Old and new peers must reject incompatible mutations with an actionable upgrade path. Keep [frozen protocol labels](../adr/STACK-0001-sylin-stack-canon.md).
- **At a durable change** exercise upgrade, interruption, recovery, rollback and uninstall on disposable copies. Keep a recoverable pre-upgrade copy. Protect settings, preferences, grants, roots, keys and operator-owned infrastructure. Prevent incompatible downgrades from writing new state.
- **Before release** run the [repository checks](../../CONTRIBUTING.md) and the [existing preview gate](../adr/046-container-lan-adoption.md) on pinned artifacts. Reverse Windows with Docker Desktop and Linux with Docker Engine as host and independent physical client. Use the [one-label journey](../../CONTAINERS.md). Open the real app, restart, recreate, collide, recover and remove. Include five independent operator attempts on the delivered UI, recording failures and interventions.
- **For deliberate LAN sharing** preview the audience, conflicts and rollback. Require explicit authority to widen a listener's reach. Resume interrupted work by operation ID. Stop reverses only owned effects. Prove a pre-existing operator record survives. For **trusted HTTPS**, separately prove the exact granted name, real listener, ordinary client DNS and TLS validation, renewal, recovery and one existing proxy or resolver integration. A failed trust requirement must never silently downgrade the route.

**Before expanding the first question**, compare the headless consumer's code, idle work and retained memory with the current catalog path. Keep the smallest implementation that delivers the same answers under change. Defer frameworks, indexes and crate extraction until a measured need or an independent consumer justifies them.

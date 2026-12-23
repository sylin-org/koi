# Specialist handoff — verified callers for mapped HTTPS routes

**Status** — [Experimental v1](protected-routes-v1.md) is opt-in and separate from the ordinary proxy, which still offers no caller identity. See the [decision](../adr/050-verified-route-callers.md) and [browser results](../analysis/2026-12-23/verified-callers-browser.md). Keep sensitive consumers off the route until the remaining release checks pass.

## Outcome

An application behind Koi should be able to tell whether a request originated on this machine, on another current member of this space, or elsewhere. The application owns the decision to allow a particular resource or operation. The same rule must work for ordinary browsers, command-line clients, and long-running streams.

| Origin established by Koi | Consumer with Local policy | Consumer with Mesh policy |
| --- | --- | --- |
| Local request from this host | Allow | Allow |
| Another verified machine in this space | Deny | Allow |
| Guest, unknown caller, other space, stale or removed member | Deny | Deny |

A member needs no instance of the consuming application on the viewing machine. Mesh membership identifies a machine. It grants no extra application-specific rights such as configuration changes.

## Evidence and scope

In a two-machine check, the upstream application classified a remote HTTPS request as local. The application saw the proxy's connection to loopback. The same ambiguity affects reads, writes, and streams.

- [TLS front door](../../crates/koi/src/network/tls_front.rs) — `TlsRouteTable::resolve` distinguishes loopback from other peers. `bind_sni_router` uses server authentication only. `proxy_tls_connection` connects to the upstream and copies bytes bidirectionally. No original caller verdict crosses that connection.
- [HTTPS coordinator](../../crates/koi/src/surfaces/https.rs) — the built-in Operator/Pond split already uses separate upstreams. Explicitly mapped routes use one upstream. Preserve the built-in split and opaque forwarding for ordinary routes.
- [Current authentication matrix](../../SECURITY.md) — Certmesh peer authentication and browser HTTPS are separate connections. A trusted web certificate establishes the server's identity. A matching address, SNI, route, DNS suffix or request header cannot establish the client's membership.

## Implementation sequence

1. **Decide how a browser proves membership.** Start with [ADR-048 §12](../adr/048-certmesh-signed-roster.md) and the [stack integration rules](../adr/STACK-0001-sylin-stack-canon.md). Compare the deferred member tunnel with client authentication supported by the target browsers. Document how the proof binds the actual connection to an active machine key in the same fresh roster, how ordinary browsers obtain it, and what changes are required on both hosts. Demonstrate one genuine browser connection before committing to the transport. Never send application traffic over the current unencrypted peer link. Record a new decision if reopening the deferred tunnel.
2. **Classify the original connection.** Normalize IPv4 and IPv6. Preserve local origin only when established at the first trusted boundary. A local proxy relaying a remote connection must retain its remote classification. Unknown evidence grants at most unverified network access. Enforce roster freshness, expiry and revocation on reuse and long streams. State and test a maximum delay for terminating a revoked session.
3. **Deliver a trustworthy result.** Specify a versioned, opt-in route contract. A useful starting point is distinct protected upstream channels for local, member and unverified traffic. Choose a mechanism that prevents callers from choosing their own channel. If using metadata instead, authenticate the handoff and bind it to the intended route and connection. Ignore client-supplied identity headers. A missing or unsupported contract must leave a protected route unavailable or unprivileged, even during upgrade or rollback. A generic raw loopback upstream is unsafe for that fallback.
4. **Integrate without coupling.** Compose the trust decision in `surfaces`. Keep `network` independent of `certmesh` and consumer names. Cover route registration, persistence, reload and removal. Report the negotiated mode and coarse failure reason through the versioned API. Keep keys, proofs, request bodies and media out of telemetry.

## Acceptance gates

- Drive a real TLS listener and mapped test upstream. Record the observed origin and access result for every table row. Include a member without the consuming application installed, a guest trusting the web root, and a removed member reconnecting from its former address.
- Ensure a caller cannot change the verdict through host or forwarding headers. Check direct access to the upstream, missing proof, wrong space, stale roster, unsupported versions and a proxy restart. Preserve ordinary routes and the existing Operator/Pond boundary.
- Exercise keep-alive, SSE and multipart responses end to end. Confirm prompt first bytes, bounded buffering, disconnect cleanup and revocation during a stream. Use synthetic content. Verify that the member-only route fails closed during mixed-version rollouts.
- Run the workspace gates in [CONTINUATION.md](../../CONTINUATION.md), including architecture tests. Update the authentication matrix, route API, and status documentation with observed behavior. Return a sanitized transcript from two hosts plus an unverified client, the versioned registration and verification contract, and a rollout and rollback procedure to the consuming team.

**Release condition** — The consumer must demonstrate both a denied Local-only request from a genuine member and a successful Mesh request from that same member, with an outsider denied in both cases. Successful HTTPS or a healthy upstream alone does not satisfy the gate.

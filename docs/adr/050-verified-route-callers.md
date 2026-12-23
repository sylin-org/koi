# ADR-050 · Verified callers for protected routes

**2026-12-23 · Experimental decision. Production approval remains open.**

[ADR-048 §12](048-certmesh-signed-roster.md#12-deferred) deferred a member tunnel. Reopen it for explicitly protected routes only. Keep ordinary mapped HTTPS opaque and keep the built-in Operator/Pond split. [STACK-0001](STACK-0001-sylin-stack-canon.md) places application authorization with the consumer. Koi supplies evidence of a machine on a connection. It cannot decide which resource a user may read or change.

## Choice

A browser on the viewing machine reaches its own Koi. That Koi opens a dedicated TLS 1.3 connection to the destination Koi. Both prove possession of their machine keys for this connection and route before either sends application bytes. A viewer needs Koi and its normal space enrollment. It needs no application installation or user certificate. The destination needs the protected route and a consumer that accepts a private handoff. A guest with only the web root has no member path. Continue serving existing public routes to such devices.

Browser client certificates could remove the viewing proxy. That approach would require provisioning a browser-accessible credential, binding it to the current machine key and space, handling selection across browsers and command-line clients, and enforcing current membership on resumed connections and open streams. We did not test client-certificate provisioning. The tunnel keeps signing inside the service and lets both ends enforce roster changes. It adds an extra local endpoint and two data-path processes. The [experiment](../design/verified-route-callers-result.md) tested Chrome with an ephemeral loopback HTTP URL and a TLS hop between machines. Production still needs a trusted local HTTPS origin for each route, browser isolation and protection against cross-origin requests, DNS rebinding and relays. A loopback origin alone cannot distinguish a local proxy forwarding remote traffic.

## Verification rules

1. Use a distinct protocol and listener with no legacy fallback. Disable early application data. Check the route hostname and server chain. The existing Certmesh TCP peer link carries no application traffic.
2. Resolve both keys from the independently pinned, fresh local roster. Require both active, the target authorized for the exact route, and an identical signed roster hash. Reject missing evidence, divergence, clock skew, unbounded freshness and removal. The experiment pins a disposable genesis through a separate authenticated test controller. A deployed verifier must never learn its pin from an incoming tunnel.
3. The experiment signs a role-specific statement containing the roster hash, ordered machine IDs, canonical route and the 32-byte [TLS exporter channel binding](https://www.rfc-editor.org/rfc/rfc9266.html#section-2). Each party verifies its peer on that TLS connection. Use the existing labeled signing API. Recheck on every connection, including TLS resumption. Before standardizing the wire format, review protocol separation, framing, size limits, route generation and simultaneous reconfiguration.
4. Once classified, a connection can only keep its class or close. A tunnel arriving from a loopback forwarder is still remote. Headers, source addresses, SNI, DNS and API health supply no membership. Reserve Local for a separately authenticated local channel. A network connection without proof is denied before the protected upstream.
5. Cancel open connections on either endpoint's membership change, expiry, route withdrawal or generation change. Target at most **one second after local adoption or expiry**, including an idle keep-alive or a blocked writer. Apply changes at both ends and recheck immediately before forwarding. A disconnected host cannot know about an unseen removal. No wall-clock bound on roster propagation is implied.

## Integration boundary

Keep TLS and cancellable byte transfer in `network`, membership decisions in `certmesh`, and composition, persistence and API negotiation in `surfaces`. An application must bind a single immutable caller class to the accepted private connection before HTTP parsing and apply it to every handler and stream. Never promote a legacy upstream, including after restart or rollback. A tagged route must be unavailable on a daemon without this contract.

The [prototype handoff](../design/verified-route-callers-result.md) records the initial proposal. The [experimental implementation](../design/protected-routes-v1.md) uses an administrator-owned manifest because the Operator HTTP listener cannot authenticate the requesting process. Its local browser entry requires a separate random capability. The target checks Linux peer credentials and negotiates an immutable connection class on a dedicated Unix socket. The ordinary route API continues to report verification as unsupported.

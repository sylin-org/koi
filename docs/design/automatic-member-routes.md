# Automatic calls between Certmesh members

Koi discovers a service and proves the calling machine. The service decides what that machine can do. The same daemon can call peers and receive calls at the same time. There is no viewer inventory or additional user credential for this path.

For a compatible application such as S², install the machine services, join Certmesh and publish the usual LAN HTTPS route. Local calls stay in the application. A request through another machine always arrives as a member. Direct browser HTTPS continues to use the ordinary mapped upstream, which cannot vouch for the calling machine. A browser application must authenticate its own local user before acting on their behalf.

## Outbound application

1. Select the expected machine from Koi's verified inventory. The /v1/query machines table supplies machine_key_id. Use the exact fqdn from the corresponding mesh_routes entry in /v1/certmesh/https-info. The ID is a public machine identifier. Resolve it from the signed roster and keep it fixed through the call.
2. Open the local IPC endpoint below. Send one ASCII line with single spaces and LF (no CR). Replace the angle-bracket fields. Require an exact echo of the line prefixed with READY and a space.
3. Send HTTP/1.1 to that authority, using the exact FQDN as Host. The stream can carry long-running responses. Close it to cancel. Use a fresh connection for each target. On timeout, EOF or failure, report that target as unavailable. Never retry on ordinary HTTPS with different privileges.

~~~text
KOI/2 connect <fqdn> <target_id>
READY KOI/2 connect <fqdn> <target_id>
~~~

## Receiving application

Keep the ordinary route LAN-visible and open the separate local service endpoint. Use a lowercase DNS label for the prefix. Koi reserves the label koi. A local-only route cannot receive a member call. The service receives the following line after mutual proof. Check the endpoint, exact authority, own ID and both 64-character lowercase hex IDs before acknowledging.

~~~text
KOI/2 member <fqdn> <caller_id> <target_id>
READY KOI/2 member <fqdn> <caller_id> <target_id>
~~~

The preface is limited to 416 bytes including LF. Keep the caller fixed for the connection. Enforce Host and application policy for every request. Reject conflicting identity headers. The following bytes are a stream from a remote application and remain untrusted. Nothing in HTTP can select Local or override the preface. Close active streams on service withdrawal.

### Unix

An elevated machine daemon owns /var/run/koi-mesh.sock. Any local user with access to that socket can initiate a call as this machine. Verify root ownership and root peer credentials. Avoid mounting the socket into untrusted containers. The receiving service owns /var/run/koi-member-<prefix>.sock, a root-owned stream socket with mode 0600. Both sides check root peer credentials. Removing or replacing this socket ends active calls. The system runtime directory and root processes are trusted.

### Windows

SYSTEM Koi creates the local-only named pipe \\.\pipe\koi-mesh-v1. The default SYSTEM pipe permissions restrict writers to privileged clients. Both roles require a write. Clients must verify the pipe server's SYSTEM identity and Koi executable. Elevated services initiate outbound calls as above. To receive a call, open a pipe and write KOI/2 accept <prefix> followed by LF. Wait for the member preface, replenish the waiting connection and acknowledge on the original pipe. Each waiting pipe accepts one call. Reopen on Koi restart. Up to 32 waiting pipes are shared across services. An unelevated application cannot assume direct write access.

## Transport and failure behavior

The daemon selects the address and port from its own current route table. TLS 1.3 uses the ordinary service SNI and a separate ALPN protocol, koi-mesh/2. Koi checks the web certificate and both roster-bound machine proofs before it sends any application data. Proofs bind the signed roster hash, ordered machine keys, service name, connection and fresh challenge. The application supplies no network address. A DNS, discovery or HTTP header claim alone grants no identity.

No machine role is assigned by the ordinary HTTP proxy. The separate ALPN handler never connects to the ordinary upstream. Older peers without this protocol, absent consumers, invalid proofs and divergent or stale rosters fail closed. Both ends monitor the roster and selected route during streaming. A locally adopted roster change closes existing sessions even for unaffected peers. Reconnect after convergence. There is no promise of immediate revocation on a disconnected machine.

The machine path limits sessions to 128 inbound and 128 outbound with five-second setup deadlines. There are no standing remote application connections. Keep private service endpoints separate from every ordinary upstream. Roll back by stopping the consumer and restoring the previous binaries while retaining the current machine state and roster.

## Upgrading from experimental viewers

Install a consumer with KOI/2 support before retiring its old configuration. Remove `--protected-route` and `--protected-viewer` from service arguments before starting this build. Koi rejects both options and returns 404 for the old status and viewer endpoints. It no longer reads viewer manifests, creates browser origins or accepts viewer tokens. A consumer that requires the old protocol must be upgraded to make verified calls.

Existing automatic member installations need no changes to identity, enrollment or policy. Koi keeps the original signed proof format so both versions can exchange member calls during an upgrade.

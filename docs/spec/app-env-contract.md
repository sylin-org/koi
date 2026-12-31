# App companion environment contract

An application can run on its own and use Koi when available. Start with the lowest tier that meets your needs. Each tier works independently. The [local development guide](../LOCAL-DEV.md) covers setup and the [HTTP API](../API.md) defines the wire formats.

## Environment variables

`koi env` writes assignments to stdout. The parent process decides whether to import them. `koi run` sets variables directly on a child process. Neither command changes the machine environment. Values are strings. Treat missing optional variables as unavailable, and keep the application's own defaults.

| Variable | Set by | Meaning |
| --- | --- | --- |
| `KOI_URL` | Operator, `env`, `run` | Base URL of the daemon API, without `/v1`. The CLI defaults to `http://127.0.0.1:5641`. An explicit `--url` takes precedence. |
| `KOI_DISABLED` | Application operator | Application convention. When set to `1`, skip Koi discovery, registration and retries. The CLI and SDK do not read or set this flag. Implement the check before starting a client. |
| `KOI_SERVICE_NAME` | `run` | Service label and owner of the wrapper's offer. Use a unique, non-reserved DNS label. |
| `KOI_MACHINE` | `env`, online `run` | Local machine name from HTTPS information, falling back to the detected hostname. |
| `KOI_SUFFIX` | `env`, online `run` | Space suffix without a leading dot. The fallback is `internal`. A suffix by itself says nothing about DNS or trust availability. |
| `KOI_PUBLIC_URL` | Online `run` | Expected `https://<service>.<machine>.<suffix>[:port]` when a Web Root is available, otherwise `http://127.0.0.1:<port>`. The route may still be starting or restricted to loopback. |
| `KOI_TOKEN_FILE` | `run --workload-token` or operator | Path to a private file containing a scoped API bearer. Read and trim the file, then pass the value as a bearer to the intended daemon. Never log the contents. |
| `KOI_CA_BUNDLE` | `env`, online `run` with Web Root | Absolute path to the combined PEM file containing native roots and the space Web Root. |
| `NODE_EXTRA_CA_CERTS` | Same | Path to the separate Web Root PEM. Node adds it to its existing trust set at process startup. |
| `SSL_CERT_FILE` | Same | Combined bundle path for clients that use this variable to select their trust store. |
| `REQUESTS_CA_BUNDLE` | Same | Combined bundle path for Python Requests. |
| `CURL_CA_BUNDLE` | Same | Combined bundle path for curl builds that support it. |
| `KOI_JWT_SVID` | `env --svid <workload>` | Short-lived ES256 identity token for the selected audience. Keep it secret. It cannot authorize daemon API calls. |
| `KOI_JWKS_URL` | `env --svid <workload>` | `<KOI_URL>/.well-known/jwks.json` for verifier key discovery. Only accept a key endpoint from trusted configuration. |

The wrapper also sets `HOST=127.0.0.1` and `PORT` to a decimal TCP port. It removes inherited `KOI_TOKEN_FILE`, `KOI_TOKEN`, `KOI_DATA_DIR` and `KOI_PUBLIC_URL` before applying its own settings. Other inherited variables can still be present. An omitted assignment from `koi env` leaves an existing shell value untouched. Use a clean child environment when switching spaces.

## Tier 0 — Zero-code

Run an HTTP server that reads `HOST` and `PORT`, or give the wrapper the fixed port your server already uses.

```sh
koi run api --auto-port --loopback-only --health /healthz -- node server.js
koi run web --port 8000 --loopback-only -- python -m http.server 8000 --bind 127.0.0.1
```

Choose exactly one of `--port` and `--auto-port`. The wrapper probes a free loopback port and releases it before launching the child. The child must bind that port. Without `--loopback-only` the offer requests LAN discovery even though the child binds to loopback.

The wrapper submits a leased offer to `PUT /v1/offers/observation` under a distinct writer ID. It renews every 10 seconds and follows `/v1/lifecycle` to replay after restart. After the child exits, the wrapper attempts withdrawal with the same writer ID and propagates the exit status. If the wrapper disappears, the offer expires after 30 seconds. Another publisher must wait for withdrawal or expiry.

If the initial status request cannot reach Koi, the wrapper warns once and runs the child with its host, port, service name and API URL. There is no background registration in that mode. `--no-koi-fallback` makes startup fail instead. Authentication and registration errors fail startup. With `--workload-token` the online wrapper creates a temporary grant, supplies a private file (Unix mode `0600`), removes it on exit and requests revocation. After a crash or failed revocation, check `koi auth token list` and revoke any surviving grant.

For an existing process manager, use `koi env --format json`, `sh` (default), `pwsh` or `dotenv`. Only import shell output from a trusted local executable. `koi trust bundle` writes PEM to stdout or to `--out <path>`. The companion commands use a local loopback API. For automatic Operator authentication use a numeric loopback URL with an explicit port and set `KOI_DATA_DIR` in the CLI environment.

```sh
koi call api.box /healthz
koi tunnel api.box.internal --listen 127.0.0.1:8081
```

A target can be a full name, `prefix.machine` or an unambiguous service prefix. Both commands require verified peer inventory and a member-enabled service. `call` makes one HTTP/1.1 request. `tunnel` opens a fresh `KOI/2` stream per loopback TCP connection. They fail if the authenticated member path fails. Anyone who can access the tunnel can act as this machine, so close it when done.

## Tier 1 — Declarative

For a server you already manage, place a file such as `api.json` in the daemon's `<data_dir>/routes.d/` directory.

```json
{"name":"api","port":8080,"exposure":"local_only","readiness_path":"/healthz"}
```

The default address is `127.0.0.1` and the default exposure is `lan`. Koi reconciles the directory at startup and on `linqr-fs` events. Remove the file to withdraw its offer. For Docker or Podman, publish a port and set `koi.announce=api` and `koi.health=/healthz`. See the [label reference](../GUIDE.md#docker-and-podman-labels-reference-workloadsoci).

```sh
koi env --format json --resolve api=API_URL --resolve metrics=METRICS_URL
```

Each `--resolve SERVICE=VAR` requires available coverage, exactly one matching service, a nonempty primary URL and at least one endpoint. Failure returns a nonzero status without emitting partial assignments. A resolved URL describes the current inventory. Check readiness separately. Use distinct ASCII shell identifiers and reserve the `KOI_` prefix for Koi.

## Tier 2 — Standard protocols

```sh
koi trust bundle --out ./ca-bundle.pem
koi env --format json --svid worker --aud api
koi auth mint worker --aud api --ttl 300
koi cert sync api --out ./certs --short-lived --once
koi ssh cert --user deploy --pubkey ~/.ssh/id_ed25519.pub --out ./deploy-cert.pub
```

- Use the combined bundle when a library replaces its default roots. `koi env` stages `certs/ca-bundle.pem` and `certs/koi-web-root.pem` under the CLI data directory when a Web Root exists. Re-export after trust changes. A container needs the files mounted at paths it can read.
- `--svid` requests a 300-second JWT. Without `--aud` it targets `koi.<machine>.<suffix>`. `auth mint` requires an audience and prints the token once, or a response object with `--json`. Verify the signature, issuer, audience and time bounds. Refresh before expiry. Avoid saving SVID output in a checked-in dotenv file.
- `koi cert sync` uses loopback ACME v2. It writes `api.crt` (chain) and `api.key` (private key) only when needed. Remove `--once` for [unattended renewal](../GUIDE.md#keep-a-certificate-current). An optional `--reload-cmd` runs after rotation. The default profile lasts up to 48 hours and `--short-lived` selects up to 24 hours. `koi cert issue` always requests a fresh pair.
- `ssh cert` sends a public key to the local OpenSSH CA. The default user certificate lifetime is eight hours. The private key stays with its owner.

## Tier 3 — Native Rust SDK

With the [`koi-wire` client](../../crates/koi-wire/README.md), construct `KoiClient` explicitly from your trusted URL and optional token file. `OfferSession::run_until` accepts a snapshot of offers and readiness reports, reconnects with bounded backoff, renews leases and replays on instance changes. Signal shutdown and await it to confirm withdrawal.

`KoiClient::mesh_peers` returns role-visible inventory. Check coverage, roster freshness, identity and callability before dialing with `koi_wire::member::dial_member`. Use `MemberListener` for the receiving side. The `tls` feature enables HTTPS with caller-supplied trust anchors. The `jwt` feature adds `koi_wire::jwt::Verifier` with a cached JWKS. With default features disabled, DTOs, query types and IPC syntax stay runtime-free.

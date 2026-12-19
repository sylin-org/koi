# CLI reference

The binary is `koi`; its Cargo package is `koi-net`. Bare `koi` shows live status and the command catalog. `koi <domain>` and `koi --help` expose command help. Exact flags come from [cli.rs](../../crates/koi/src/cli.rs) for the running source/version.

## Execution modes

| Command/option | Meaning |
| --- | --- |
| `koi --daemon` | Run the host daemon in the foreground |
| `koi install` | Install/start through the platform service workflow, for this user (`--user`, the default) or the whole machine (`--machine`, needs an administrator) |
| `koi status` | Read the selected daemon's accepted state |
| `--endpoint URL --token TOKEN` | Select and authenticate an explicit daemon |
| `--standalone` | Intentional one-shot local composition when no local service is active |
| `--json` | Machine-readable output; streams use their documented framing |

Normal commands use the healthy local service. An explicit remote endpoint does not inherit the local token. `--standalone` is not a parallel-daemon workaround for a broken installed service.

## Version

`koi version` (and `koi --version`) prints `MAJOR.MINOR.PATCH.N`. The first three numbers are the workspace version without its pre-release part. `N` is the number of commits in the build's history, so it grows with every commit and is the same for the same commit on any machine. A second line gives the commit, the build time, and "uncommitted changes" when the binary was built from a dirty tree; `--json` returns the same fields. Every other surface (`/v1/status`, mDNS TXT `version`, MCP server info, the About screen) reports the same version.

`koi install` checks after restarting the service that the daemon now answering is the build it just staged, and fails if an older process still holds the port.

## Container/LAN workflow

Configure runtime observation with `--runtime auto|docker|podman` (environment `KOI_RUNTIME`). Runtime labels opt in the application and select metadata; use the [runtime guide](../guides/runtime.md) for the complete fixture. Verify the published application from a second device, then stop/recreate it. The current scenario matrix is in [launch readiness](../launch/README.md).

```sh
koi mdns discover _http._tcp
koi mdns subscribe _http._tcp
koi mdns announce "My App" _http._tcp 8080
koi mdns resolve "My App._http._tcp.local."
koi mdns unregister ID
```

`announce` takes positional name, service type and port. The application must already listen on the advertised endpoint. Registration lifetime is described in the [wire protocol](wire-protocol.md).

## Naming and observation

```sh
koi dns status
koi dns serve
koi dns lookup demo.internal
koi dns add demo 192.168.1.42
koi dns list
koi dns remove demo
koi health status
koi health add demo --http http://127.0.0.1:8080/ --interval 30 --timeout 5
koi health watch
koi health log
```

Substitute a real reachable application address. Creating a DNS record does not configure every client's resolver. A local health check does not prove remote reachability.

## Trust and proxy reference

```sh
koi trust install ./root.pem
koi trust list
koi trust remove koi-root
koi proxy status
koi proxy add demo --listen 8443 --backend 127.0.0.1:8080
```

`koi trust` manages CA roots you supply in the OS store; see [trust](../guides/trust.md). The proxy serves an override certificate or a self-signed one; see [proxy](../guides/proxy.md).

## Certmesh

`koi certmesh` founds a mesh, joins one, and approves, removes, recovers and leaves (provisional). Every subcommand talks to the Koi service over the local authority socket: reads for any account, changes for local administration only. `koi certmesh --help` lists them, and the [Certmesh guide](../guides/certmesh.md) walks through each journey with a table of every subcommand.

```sh
sudo koi install --machine
sudo koi certmesh found --name laptop
sudo koi certmesh window open --hours 24
sudo koi certmesh invite nas      # or: invite all, one string for every machine
sudo koi certmesh admit
sudo koi certmesh remove nas --preview
sudo koi certmesh recover --name laptop2
sudo koi certmesh leave
```

`koi install` asks whether Koi is for this user (`--user`, the default) or for the whole machine (`--machine`); with no terminal to ask it installs nothing, and `--force` takes the default without asking. Chosen without administrator rights, the whole machine runs again through the system's prompt (UAC on Windows, `sudo` or `pkexec` on Linux) with the same flags. `--join STRING|-` joins a mesh once installed, and the join string never goes on the elevated command line. `--no-firewall` skips the firewall step. See [installation](../guides/install-and-service.md).

## Interfaces and advanced tools

`koi launch` opens the operator interface. `koi mcp serve` serves MCP over stdio. UDP, trust-store and Pond commands are available through their domain help; see the [reference cards](cards/index.md). Advanced capabilities are retained independently of preview acceptance requirements.

## Listener configuration

| Option | Environment | Default |
| --- | --- | --- |
| `--port` | `KOI_PORT` | 5641 |
| `--http-bind` | `KOI_HTTP_BIND` | loopback |
| `--dns-port` | `KOI_DNS_PORT` | 53 |
| `--dns-zone` | `KOI_DNS_ZONE` | internal |
| `--dns-qps` | `KOI_DNS_QPS` | 200 per source IP |

Certmesh (provisional) uses `--peer-port` (`KOI_PEER_PORT`, config `peer_port`, default 5642), `--peer-bind` (`KOI_PEER_BIND`, default `0.0.0.0`), `--acme-port` (`KOI_ACME_PORT`, config `acme_port`, default 5643, loopback), `--guest-port` (`KOI_GUEST_PORT`, config `guest_port`, default 5646) and `--no-certmesh` (`KOI_NO_CERTMESH`). Each listens only when its condition holds; see [ports](ports.md) and the [Certmesh guide](../guides/certmesh.md).

`--http-bind` accepts `loopback`, `bridge`, a specific IP or `0.0.0.0`. Exposure does not remove authentication or add encryption. `--announce-http` advertises; it does not change a bind address. Capability `--no-*` flags disable the corresponding adapter/domain; inspect current help for the full set. See [ports](ports.md) and [security](security-model.md).

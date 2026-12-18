# Integrate Koi into a Rust application

Use koi-embedded when a concrete application needs Koi's discovery or lifecycle
interfaces in-process. The host-service HTTP path is often simpler for a first
container integration; choose embedding when the application should own runtime
and state. This is optional for the [operator trial](../../CONTAINERS.md).

Pin the chosen crate/source version and exercise the application across startup,
reconnect, shutdown and peer access. Published rc.2 dependency examples are not
proof of current development API or installed-client behavior. See
[release readiness](../launch/README.md).

## Quick start

```rust
use koi_embedded::Builder;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let koi = Builder::new().build()?;
    let handle = koi.start().await?;

    // Your app logic here.

    handle.shutdown().await?;
    Ok(())
}
```

The builder supplies its configured defaults. Select the capabilities the
application actually needs; runtime observation is opt-in for embedding:

```rust
let koi = Builder::new()
    .mdns(true)
    .dns_enabled(true)
    .health(false)
    .proxy(false)
    .udp(false)
    .build()?;
```

---

## Cargo features: lean builds

There are **two independent axes** for trimming Koi, and they do different things:

- **Runtime toggles** (the `Builder` above) decide which capabilities *run*. Everything
  is still *compiled* — you just don't start it.
- **Cargo features** (this section) decide which optional, heavy, version-locked
  *dependencies* are *compiled at all*. Use these to shrink build time and the dependency
  closure for a deployment that will never use a given backend.

Three dependencies are gated behind **default-on** features. The dependency snippets below
use `1.0.0-rc.2`, the last published prerelease. Current repository source is
`1.0.0-dev.0`; use a workspace/path dependency when validating that development line. In
both cases the default build includes all three and you only opt *out*:

| Feature | Default | Compiles in | With it **off** |
| --- | --- | --- | --- |
| `docker` | on | `bollard` Docker/Podman client (and its `=`-pinned `bollard-stubs`) | the runtime adapter is present, but the Docker/Podman/Auto backend resolves to `BackendUnavailable` |
| `keyring` | on | OS credential store (Keychain / Windows Cred Manager / Linux **Secret Service + D-Bus**) | the vault uses its passphrase backend |
| `qr` | on | `qrcode` + the `image` PNG codec (QR rendering) | QR renderers return the `otpauth://` URI as text (still scannable / typeable) |

`full = ["docker", "keyring", "qr"]` is a convenience umbrella for "everything".

### Recipes

```toml
# Default — every backend (unchanged; the batteries-included path)
koi-embedded = "1.0.0-rc.2"

# Lean — drop bollard, the OS-keychain / Secret-Service / D-Bus stack, and the image
# codec. Ideal for a headless container that only needs discovery / DNS / health.
koi-embedded = { version = "1.0.0-rc.2", default-features = false }

# À la carte — start lean and re-arm only what you need
koi-embedded = { version = "1.0.0-rc.2", default-features = false, features = ["docker"] }

# Everything, explicitly
koi-embedded = { version = "1.0.0-rc.2", features = ["full"] }
```

A common reason to go lean is the **bollard version lock**: `bollard-stubs` pins with an
exact `=` version, so if *your* app also uses `bollard` and the defaults compile koi's
copy, you are pinned to koi's bollard line. `default-features = false` removes koi's
bollard entirely so you own your version; add `features = ["docker"]` back only if you
want koi's Docker backend too (and can share the version).

### What a feature-off build does at runtime

No call sites change — the APIs stay; only the behavior degrades gracefully:

- **`docker` off** — if you enabled the runtime adapter (`Builder::runtime_auto()` /
  `.runtime(kind)`), starting it yields a `RuntimeError::BackendUnavailable` whose message
  names the missing `docker` feature. Runtime is opt-in at runtime anyway
  (`KoiConfig.runtime_enabled` defaults to `false`), so a build that never enables it is
  unaffected.
- **`keyring` off** — `handle.vault()` still opens, using its passphrase backend; no OS
  keychain is touched.
- **`qr` off** — QR renderers return the `otpauth://` URI as text instead of a
  rendered QR (still scannable / typeable into an authenticator app).

### Verify your build is lean

From your own crate:

```bash
cargo tree -e normal | grep -E ' (bollard|keyring-core|image|qrcode) '   # empty == lean
```

> The standalone `koi` binary always ships every backend — these features are a
> `koi-embedded` (library) concern only. See
> [ADR-014](../adr/014-optional-backend-features.md) for the design and the full list of
> behavioral trade-offs.

---

## DNS configuration

```rust
let koi = Builder::new()
    .dns(|cfg| cfg.zone("internal").port(5353))
    .dns_auto_start(true)
    .build()?;
```

---

## Capability handles

Each domain is exposed as a typed handle. Use these for in-process control without HTTP round-trips.

```rust
let handle = koi.start().await?;

// mDNS
let mdns = handle.mdns()?;
let browse = mdns.browse("_koi._tcp").await?;
let _registration = mdns.register(koi_mdns::protocol::RegisterPayload {
    name: "my-service".to_string(),
    service_type: "_koi._tcp".to_string(),
    port: 51515,
    ip: Some("127.0.0.1".to_string()),
    lease_secs: Some(30),
    txt: Default::default(),
}).await?;

// DNS
let dns = handle.dns()?;
let _ = dns.add_entry(koi_embedded::DnsEntry {
    name: "my-service.internal".to_string(),
    ip: "127.0.0.1".to_string(),
    ttl: None,
})?;

// Health
let health = handle.health()?;
health
    .add_check(koi_health::HealthCheck {
        name: "my-tcp".to_string(),
        kind: koi_health::ServiceCheckKind::Tcp,
        target: "127.0.0.1:1234".to_string(),
        interval_secs: 5,
        timeout_secs: 2,
    })
    .await?;

// Proxy
let proxy = handle.proxy()?;
let _ = proxy.upsert(koi_proxy::ProxyEntry {
    name: "my-proxy".to_string(),
    listen_port: 18080,
    backend: "http://127.0.0.1:18081".to_string(),
    allow_remote: false,
})
.await?;

// UDP
let udp = handle.udp()?;
let binding = udp.bind(koi_udp::UdpBindRequest {
    port: 9999,
    addr: "0.0.0.0".to_string(),
    lease_secs: 300,
    // 0.0.0.0 is non-loopback, so this is required; loopback binds default to false.
    allow_remote: true,
    broadcast: false,
}).await?;
let _bytes_sent = udp.send(&binding.id, koi_udp::UdpSendRequest {
    dest: "127.0.0.1:9998".to_string(),
    payload: base64::engine::general_purpose::STANDARD.encode(b"hello"),
}).await?;
udp.unbind(&binding.id).await?;
```

The handle itself exposes the composition-owned latest value:

```rust
let current = handle.status()?;            // cheap Arc clone; no I/O or await
let mut changes = handle.watch_status()?;  // current value + coalesced future changes

while changes.changed().await.is_ok() {
    let latest = changes.borrow_and_update().clone();
    // Reconcile your view from `latest`; do not reconstruct it from events.
}
```

Commands, state, and events are deliberately separate. `handle.events()?` carries
best-effort semantic facts for reactions and activity displays. A lagged receiver, or a
`KoiEvent::StatusInvalidated`, means “reread `handle.status()`”; it is never permission to
guess missed state.
Likewise, `mdns.browse(type).recv().await?` yields either `Some(KoiBrowseItem::Event)`, a
complete `Some(KoiBrowseItem::Snapshot)` replacement after lag, or `None` on clean EOF.
Remote connection, read, JSON, and protocol failures remain typed errors rather than looking
like an empty result or clean EOF.

---

## HTTP adapter (optional)

The embedded HTTP adapter is **off by default** (`http(false)`); a library normally
drives the cores directly via the typed handles above. Turn it on with `.http(true)` to
serve the same `koi-serve` router the daemon uses — `/v1/status`, the domain routes, and
(when enabled) the dashboard and OpenAPI docs.

```rust
let koi = Builder::new()
    .http(true)
    .http_port(8080)        // fixed port; pass 0 for an OS-assigned ephemeral one
    .dashboard(true)        // GET /            embedded HTML dashboard
    .mdns_browser(true)     // GET /mdns-browser network browser (requires mDNS)
    .api_docs(true)         // GET /docs        Scalar UI + /openapi.json
    .build()?;
let handle = koi.start().await?;
```

### Ephemeral (free) port

Pass `http_port(0)` and Koi binds an OS-assigned free port. Read the actual port back from
the handle after `start()` — this is the supported way to run on a free port without
racing to pick one yourself:

```rust
let koi = Builder::new().http(true).http_port(0).build()?;
let handle = koi.start().await?;

let port = handle.bound_http_port().expect("HTTP enabled");   // u16
let addr = handle.http_addr().expect("HTTP enabled");         // SocketAddr
```

Both return `None` when HTTP is disabled or the handle is in remote mode.

### Secure by default

The HTTP adapter binds **loopback (`127.0.0.1`) by default**, so only local processes
reach it and mutations need no token. Exposing it to the LAN is an explicit, fail-closed
opt-in:

- `announce_http(true)` advertises this host's `_http._tcp` record and therefore binds
  `0.0.0.0` (all interfaces).
- A `0.0.0.0` bind **requires** a token: `start()` returns
  `KoiError::InsecureConfig` if `announce_http` is set without `http_token(..)` — it fails
  before any core or socket is created.
- `http_token(token)` requires the `x-koi-token` header on every mutation (parity with the
  daemon's DAT). It works on a loopback bind too if you want authenticated local mutations.

```rust
let koi = Builder::new()
    .http(true)
    .announce_http(true)            // binds 0.0.0.0
    .http_token("a-strong-secret")  // required, or start() fails closed
    .build()?;
let handle = koi.start().await?;
```

> The loopback default is the only configuration where embedded HTTP mutations are
> unauthenticated. The moment you set `http_token`, the `x-koi-token` gate is in force.

---

## Certmesh

This build has no Certmesh handle, trusted-service serving or signing
primitives. Certmesh is being rebuilt as an operator-signed roster
([ADR-048](../adr/048-certmesh-signed-roster.md)) and does not found or join a
mesh yet.

---

## Vault

`handle.vault()` opens an encrypted key-value store for general-purpose secret storage. It
uses platform credential binding (keyring) when available with a machine-bound fallback,
and requires a `data_dir` (it returns `KoiError::DisabledCapability` otherwise).

```rust
let koi = Builder::new().data_dir("/var/lib/my-app").build()?;
let handle = koi.start().await?;
let vault = handle.vault()?;
```

---

## Events

Events are push-based via broadcast channels - no polling. You can register a handler or consume as a stream:

```rust
let koi = Builder::new()
    .events(|event| println!("event: {event:?}"))
    .build()?;

let handle = koi.start().await?;
let mut stream = handle.events()?;
while let Some(Ok(event)) = stream.next().await {
    println!("stream: {event:?}");
}
```

---

## In-process adapter validation

The embedded integration example wires HTTP and IPC adapters in-process, exercising the same surface as `tests/integration.ps1` without spawning the binary:

```bash
cargo run -p koi-embedded --example embedded-integration
```

This example exercises adapter behavior in its stated environment. It does not
certify another machine's DNS, browser trust or installed-service lifecycle.

---

## Production tips

- Set `data_dir` to isolate state per process or environment
- Events use broadcast channels; receivers must handle lag and reread authoritative state
- Explicitly enable/disable capabilities to match your deployment
- The facade contains zero domain logic - it composes existing crates

---

## Re-exported types

`koi-embedded` re-exports key types for convenience:

- `KoiConfig`, `ServiceMode`, `DnsConfigBuilder` from `koi-config`
- `KoiEvent` from `koi-embedded::events`
- `KoiHandle`, `MdnsHandle`, `DnsHandle`, `HealthHandle`, `ProxyHandle`
- `Vault`, `VaultError` from `koi-crypto` (for `handle.vault()`)

---

## Integration checklist

- [ ] `Builder::new().build()` succeeds with defaults
- [ ] mDNS register + browse + resolve
- [ ] DNS add/lookup/list/remove
- [ ] Health add/remove checks + snapshot
- [ ] Proxy upsert/list/remove
- [ ] UDP bind/send/recv/heartbeat/unbind
- [ ] HTTP surface validation (including SSE)
- [ ] IPC surface validation (Windows pipe)

See also: `crates/koi-embedded/examples/embedded-integration.rs`

---

## Verify your consumer

Use the crate's tests for regressions and add application-level cases for the
selected capability: start, obtain a usable endpoint, observe from an independent
peer, change/remove state and shut down cleanly. For TLS, verify the intended
client's name/chain/root source. Compile-only results are not installed-platform
acceptance.

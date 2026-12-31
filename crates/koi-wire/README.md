# `koi-wire`

Use the wire types to describe Koi facts and the optional async client to query, publish and watch them. Targets Koi `2.2.0` (Rust 1.92+, Edition 2024) and `linqr-wire 0.3.0`.

## Cargo features

| Build | Available APIs |
| --- | --- |
| `default-features = false` | Runtime-free DTOs for 12 sources, query and offer types, identifiers and `member::Preface` syntax. No Tokio, Hyper, Axum or Reqwest. |
| `client` (default) | `KoiClient`, `OfferSession`, `mesh_peers` and asynchronous member IPC on Unix and Windows. |
| `tls` | Enables `client` and verified HTTPS. Call `with_ca_pem` with trusted PEM bytes. These are the exclusive trust anchors. HTTPS opens a fresh connection per request. |
| `jwt` | Enables `client` and ES256 JWT-SVID verification with AWS-LC and base64. Enable `tls` too for HTTPS key retrieval. |

For a sibling app next to the Koi checkout, use the following dependencies for all examples. Adjust the path for your layout. To use only DTOs, set `default-features = false` and omit the feature list and async dependencies.

```toml
[dependencies]
koi-wire = { version = "2.2.0", features = ["tls", "jwt"] }
linqr-wire = "0.3.0"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
futures-util = "0.3"
serde_json = "1"
```

`KoiClient::new` takes a base URL. It does not read process variables or token files. For a scoped bearer, read the private file named by `KOI_TOKEN_FILE` and pass its trimmed contents to `with_token`. Send it only to the intended API listener. See the [app environment contract](../../docs/spec/app-env-contract.md).

## Example: query, watch, publish offers, and batch readiness

```rust,no_run
use futures_util::StreamExt;
use koi_wire::{
    ExposurePolicy, KoiClient, Lifetime, Locality, OfferSpec, QueryOutput, QueryRequest,
    ReadinessMode, ReadinessReport, ReplaceOffersRequest, Source,
};
use linqr_wire::{WireFilter, WireOp, WireQuery};
use serde_json::Value;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = KoiClient::new("http://127.0.0.1:5641");

    let client = match std::env::var_os("KOI_TOKEN_FILE") {
        Some(path) => client.with_token(std::fs::read_to_string(path)?.trim().to_owned()),
        None => client,
    };

    // 1. Check daemon status
    let status = client.status().await?;
    println!("Koi {} rev {}", status.version, status.revision);

    // 2. Register an offer under your own owner namespace
    client
        .replace_offers(&ReplaceOffersRequest {
            owner: "my-tool".into(),
            offers: vec![OfferSpec {
                stable_id: "api".into(),
                generation: "v1".into(),
                service_name: "my-api".into(),
                kind: "_http._tcp".into(),
                host: "dev-box".into(),
                address: "127.0.0.1".into(),
                port: 8080,
                locality: Locality::Loopback,
                network_scope: "lan".into(),
                scheme: "http".into(),
                project: "demo".into(),
                exposure: ExposurePolicy::LocalOnly,
                lifetime: Lifetime::Session,
                lease_ttl_ms: None,
                readiness: ReadinessMode::Reported,
                origin: "app".into(),
            }],
        })
        .await?;

    // 3. Report readiness in a batch (automatically chunked at MAX_READINESS_BATCH_SIZE = 512)
    client
        .report_readiness_batch(&[ReadinessReport {
            endpoint_id: "ep:my-tool:api:127.0.0.1:8080".into(),
            generation: "v1".into(),
            observer: "my-tool".into(),
            kind: "http".into(),
            ok: true,
            detail: "200 OK".into(),
            ttl_ms: 60_000,
        }])
        .await?;

    // 4. Query ready endpoints using a typed linqr-wire filter
    let req = QueryRequest {
        source: Source::Endpoints,
        output: QueryOutput::Rows,
        query: WireQuery {
            filter: Some(WireFilter::Predicate {
                field: "ready".into(),
                op: WireOp::Eq,
                value: Some(Value::Bool(true)),
            }),
            ..Default::default()
        },
    };
    let answer = client.ask(&req).await?;
    println!("Ready endpoints (rev {}): {}", answer.revision, answer.value);

    // 5. Run a causal explanation
    let explanation = client.explain("my-api").await?;
    println!("{}: {}", explanation.target, explanation.verdict);

    // 6. Stream live changes over SSE
    let mut stream = client.watch(&req).await?;
    if let Some(update) = stream.next().await {
        let next = update?;
        println!("Watch snapshot rev {}", next.revision);
    }

    client.replace_offers(&ReplaceOffersRequest {
        owner: "my-tool".into(),
        offers: Vec::new(),
    }).await?;
    Ok(())
}
```

Additional `KoiClient` methods include `set_owner_coverage`, `put_dns_record`, `listen_udp`, `send_udp`, and `watch_activity`. See [docs/API.md](../../docs/API.md) for the full wire contract.

`watch` returns snapshot answers. Clients that need keyed change data capture can use [`POST /v1/watch?delta=true`](../../docs/API.md#keyed-change-streams) directly.

## Keep a registration alive

Give each session its own owner. The closure returns the entire desired offer set and any readiness reports. Use an empty report vector when Koi handles health checks. The default heartbeat is three seconds. Choose an interval shorter than all leases and evidence lifetimes.

```rust,no_run
use koi_wire::{ClientError, KoiClient, OfferSession, OfferSpec, ReadinessReport};

async fn publish(
    client: KoiClient,
    snapshot: impl FnMut() -> (Vec<OfferSpec>, Vec<ReadinessReport>),
    stop: impl Future<Output = ()>,
) -> Result<(), ClientError> {
    OfferSession::new(client, "worker").run_until(snapshot, stop).await
}
```

The session follows /v1/lifecycle. It sends a complete snapshot on every heartbeat and reconnect through PUT /v1/offers/observation. Upgrade the daemon before the client. An older daemon cannot commit this operation. A session converts unleased offers to leases lasting three heartbeats. Each run uses a distinct writer ID. A competing writer must wait for withdrawal or expiry. Signal the stop future and await completion to confirm cleanup.

Each snapshot includes at most 2,048 offers and a single current report per reported endpoint. A report carries the producer generation from that snapshot. The daemon rejects missing, duplicate or mismatched reports before replacing the inventory. For separate readiness submissions, use the current endpoint generation returned by a query or watch. Reusing an endpoint, changing its check or recovering after lost coverage can change the published generation even when the producer reuses its own generation.

## Member IPC

Look up a service prefix, reject stale or incomplete inventory and select the exact verified name and key. The following example connects, completes the authenticated handshake and closes without sending application data.

```rust,no_run
use koi_wire::{Coverage, KoiClient, TrustState, member};

async fn connect(client: &KoiClient) -> Result<(), Box<dyn std::error::Error>> {
    let view = client.mesh_peers("api").await?;
    if view.roster_stale || view.coverage != Coverage::Available {
        return Err("peer inventory unavailable".into());
    }
    let peer = view.peers.iter().find(|p| {
        !p.is_local && p.fqdn == "api.box.internal"
            && p.trust_state == TrustState::Verified && p.member_callable
    }).ok_or("no verified route")?;
    let stream = member::dial_member(&peer.fqdn, &peer.machine_key_id).await?;
    drop(stream);
    Ok(())
}
```

On Unix, `MemberListener::bind_unix("api")` creates a root-owned socket with mode `0600`. On Windows, `MemberListener::bind_windows("api")` maintains four pending accept registrations. The default pipe opener checks the server process, installation path and SYSTEM identity. Use `dial_with` or Windows `MemberListener::bind_with` for a custom opener that authenticates the daemon before returning the stream.

Call `listener.accept(fqdn, own_key_id).await` to receive a stream and verified caller ID. The listener checks the bounded preface, name, target and caller before acknowledging. Authorize each caller in your application. Ordinary HTTPS carries no member identity. See the [protocol walkthrough](../../docs/API.md#building-a-verified-member-consumer).

## Verify a JWT-SVID

Configure the issuer and key endpoint independently of the incoming token. Keep the verifier across requests to reuse the JWKS cache. Local HTTP key retrieval requires a literal loopback IP. For a remote issuer use HTTPS and a trusted root.

```rust,no_run
use koi_wire::{ClientError, KoiClient, jwt::{VerifiedSvid, Verifier}};

async fn verify(token: &str, root: &[u8]) -> Result<VerifiedSvid, ClientError> {
    let issuer = "https://koi.box.internal";
    let keys = KoiClient::new(issuer).with_ca_pem(root)?;
    let verifier = Verifier::new(keys, issuer);
    verifier.verify(token, "api").await
}
```

The verifier checks the ES256 signature, issuer, SPIFFE subject, audience, expiry and optional `nbf` with 30 seconds of clock tolerance. It returns the subject, issuer, machine, optional workload and machine key ID, and expiry. Decide separately which identities may perform the requested operation.

## Transport limits

`with_timeouts(ClientTimeouts { ..Default::default() })` configures TCP connect (5 s), request through headers (15 s), non-streaming body (15 s) and optional SSE idle deadlines (off by default). A TLS connection includes the handshake in its connect budget. Successful and error bodies have a 16 MiB cap. SSE events have a 4 MiB frame limit and no total lifetime limit. The decoder accepts LF and CRLF, including UTF-8 split across chunks and a trailing event at EOF.

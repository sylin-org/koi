# `koi-wire`

Versioned wire DTOs, `linqr-wire` query contracts, and an optional async HTTP/SSE client (`KoiClient`) for Koi's `/v1/` runtime API.

- Workspace version: `2.0.0-rc.1` (not yet published to crates.io; use a path or git dependency).
- Rust: `1.92+` (Edition 2024), `#![forbid(unsafe_code)]`.

## Cargo features

- `client` (enabled by default): compiles `KoiClient` and `ClientError` (`tokio`, `hyper`, `hyper-util`, `http-body-util`, `futures-util`).
- `tls` enables the client and verified HTTPS via `tokio-rustls`. Supply your private trust anchors with `KoiClient::new("https://koi.host.internal").with_ca_pem(&pem_bytes)?`. The caller obtains that PEM through a trusted channel. HTTPS uses a fresh connection per request.
- Wire types only (zero `tokio`/`hyper` dependencies): disable default features:

```toml
[dependencies]
koi-wire = { path = "../koi/crates/koi-wire", default-features = false }
```

With the async client enabled (default):

```toml
[dependencies]
koi-wire = { path = "../koi/crates/koi-wire" }
linqr-wire = "=0.2.0-rc.2"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
futures-util = "0.3"
```

## Example: query, watch, publish offers, and batch readiness

```rust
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

    Ok(())
}
```

Additional `KoiClient` methods include `set_owner_coverage`, `put_dns_record`, `listen_udp`, `send_udp`, and `watch_activity`. See [docs/API.md](../../docs/API.md) for the full wire contract.

## Transport limits

`with_timeouts(ClientTimeouts { ..Default::default() })` configures TCP connect (5 s), request through headers (15 s), non-streaming body (15 s) and optional SSE idle deadlines (off by default). A TLS connection includes the handshake in its connect budget. Successful and error bodies have a 16 MiB cap. SSE events have a 4 MiB frame limit and no total lifetime limit. The decoder accepts LF and CRLF, including UTF-8 split across chunks and a trailing event at EOF.

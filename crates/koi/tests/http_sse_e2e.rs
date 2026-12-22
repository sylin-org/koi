use futures_util::StreamExt;
use koi::kernel::Kernel;
use koi::kernel::grant::CallerContext;
use koi::surfaces::http;
use koi_wire::{
    ClientError, ExposurePolicy, KoiClient, Lifetime, Locality, OfferSpec, QueryOutput,
    QueryRequest, ReadinessMode, ReadinessReport, ReplaceOffersRequest, Source, StepStatus,
};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

#[tokio::test]
async fn http_sse_watch_explain_and_pond_isolation_end_to_end() {
    let kernel = Kernel::new();
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    // Start both management (operator) and Pond (read-only) listeners on the same Kernel!
    let mgmt = http::bind_and_serve(bind, kernel.clone(), CallerContext::local_operator())
        .await
        .expect("bind mgmt");
    let pond = http::bind_and_serve(bind, kernel.clone(), CallerContext::pond_read_only())
        .await
        .expect("bind pond");

    let client = KoiClient::new(format!("http://{}", mgmt.addr));
    let pond_client = KoiClient::new(format!("http://{}", pond.addr));

    // 1. Open live SSE watch on services count.
    let mut watch = client
        .watch(&QueryRequest {
            source: Source::Services,
            output: QueryOutput::Count,
            query: Default::default(),
        })
        .await
        .expect("open watch");

    let first = tokio::time::timeout(Duration::from_secs(2), watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first.value, json!(0));

    // 2. Admit a loopback-bound container offer via HTTP API.
    client
        .replace_offers(&ReplaceOffersRequest {
            owner: "oci:docker".into(),
            offers: vec![OfferSpec {
                stable_id: "demo-web".into(),
                generation: "cid-111".into(),
                service_name: "demo-web".into(),
                kind: "_http._tcp".into(),
                host: "devbox".into(),
                address: "127.0.0.1".into(),
                port: 8080,
                locality: Locality::Loopback,
                network_scope: "lan".into(),
                scheme: "http".into(),
                project: "demo".into(),
                exposure: ExposurePolicy::LocalOnly,
                lifetime: Lifetime::Session,
                readiness: ReadinessMode::Http {
                    path: "/healthz".into(),
                },
                origin: "docker".into(),
            }],
        })
        .await
        .expect("replace offers");

    let second = tokio::time::timeout(Duration::from_secs(2), watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(second.value, json!(1));

    // 3. Verify `explain` reports loopback warning + waiting readiness before probe arrives.
    let before_probe = client.explain("demo-web").await.expect("explain");
    assert!(before_probe.found);
    assert!(
        before_probe
            .steps
            .iter()
            .any(|s| s.layer == "endpoint" && s.status == StepStatus::Warn)
    );
    assert!(
        before_probe
            .steps
            .iter()
            .any(|s| s.layer == "readiness" && s.status == StepStatus::Waiting)
    );

    // 4. Report readiness for exact generation and re-explain.
    client
        .report_readiness(&ReadinessReport {
            endpoint_id: "ep:oci:docker:demo-web:127.0.0.1:8080".into(),
            generation: "cid-111".into(),
            observer: "host-http".into(),
            kind: "http".into(),
            ok: true,
            detail: "GET /healthz -> 200".into(),
            ttl_ms: 30_000,
        })
        .await
        .expect("report readiness");

    let after_probe = client.explain("demo-web").await.expect("explain ready");
    assert!(
        after_probe
            .verdict
            .starts_with("Ready at http://127.0.0.1:8080")
    );
    assert!(
        after_probe
            .steps
            .iter()
            .any(|s| s.layer == "readiness" && s.status == StepStatus::Ok)
    );

    // 5. Pond listener hides Docker offer and rejects mutations with HTTP 403.
    let pond_count = pond_client
        .ask(&QueryRequest {
            source: Source::Services,
            output: QueryOutput::Count,
            query: Default::default(),
        })
        .await
        .expect("pond count");
    assert_eq!(pond_count.value, json!(0));

    let err = pond_client
        .replace_offers(&ReplaceOffersRequest {
            owner: "evil".into(),
            offers: vec![],
        })
        .await
        .expect_err("pond must reject mutations");
    assert!(matches!(err, ClientError::Api { status: 403, .. }));

    mgmt.shutdown().await;
    pond.shutdown().await;
}

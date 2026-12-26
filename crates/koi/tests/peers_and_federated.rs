#![forbid(unsafe_code)]
use koi::{
    certmesh::{CertmeshNode, FoundSpaceRequest},
    kernel::{Kernel, grant::CallerContext, persist::StateDir},
    network::dns::DnsZone,
    surfaces::{
        http::{self, HttpProviders},
        https::HttpsPondHandle,
    },
};
use koi_wire::{Coverage, KoiClient, OfferSpec, ReadinessReport, ReplaceOffersRequest, TrustState};
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc, time::Duration};

const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
fn publish(kernel: &Kernel, n: u16) {
    let offers = (0..n)
        .map(|i| OfferSpec {
            stable_id: format!("app-{i}"),
            service_name: format!("app-{i}"),
            generation: "v1".into(),
            kind: "_http._tcp".into(),
            host: "box".into(),
            address: "127.0.0.1".into(),
            port: 8000 + i,
            locality: koi_wire::Locality::Loopback,
            network_scope: "lan".into(),
            scheme: "http".into(),
            readiness: koi_wire::ReadinessMode::Reported,
            project: String::new(),
            origin: "app".into(),
            exposure: if i == 0 {
                koi_wire::ExposurePolicy::LocalOnly
            } else {
                koi_wire::ExposurePolicy::LanDiscoverable
            },
            lifetime: koi_wire::Lifetime::Session,
            lease_ttl_ms: None,
        })
        .collect();
    kernel
        .replace_offers(
            &CallerContext::local_operator(),
            ReplaceOffersRequest {
                owner: "apps".into(),
                offers,
            },
        )
        .expect("publish");
}
fn found(kernel: &Arc<Kernel>, dir: &std::path::Path) -> Arc<CertmeshNode> {
    let state = Arc::new(StateDir::open(dir).expect("dir"));
    let node = CertmeshNode::start(LOCAL, "box", kernel.clone(), Some(state)).expect("start");
    node.found_space(FoundSpaceRequest {
        name: "fixture".into(),
        suffix: "internal".into(),
        machine_name: Some("box".into()),
        mode: koi_roster::RosterMode::Manual,
        recovery_words: None,
    })
    .expect("found");
    node
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_views_match_generation_and_hide_private_routes() {
    let tmp = tempfile::tempdir().expect("temp");
    let kernel = Kernel::new();
    let node = found(&kernel, tmp.path());
    publish(&kernel, 2);
    let hp = HttpsPondHandle::new();
    let providers = HttpProviders {
        https_pond: Some(hp.clone()),
        certmesh_node: Some(node.clone()),
        ..Default::default()
    };
    let op = http::bind_and_serve_with_providers(
        LOCAL,
        kernel.clone(),
        providers.clone(),
        CallerContext::local_operator(),
    )
    .await
    .expect("operator");
    let pond = http::bind_and_serve_with_providers(
        LOCAL,
        kernel.clone(),
        providers,
        CallerContext::pond_read_only(),
    )
    .await
    .expect("pond");
    let client = KoiClient::new(format!("http://{}", op.addr));
    let lan = KoiClient::new(format!("http://{}", pond.addr));
    let mut info = hp.subscribe_info();
    hp.arm(
        Some(LOCAL),
        Some(pond.addr),
        node.clone(),
        DnsZone::new("internal", kernel.clone()),
        kernel.clone(),
    );
    tokio::time::timeout(
        Duration::from_secs(10),
        info.wait_for(|i| i.active && i.routes.iter().any(|r| r.prefix == "app-1")),
    )
    .await
    .expect("active")
    .expect("route");
    assert!(client.mesh_peers("../invalid").await.is_err());
    assert!(
        client
            .request_bytes("GET", "/v1/peers/UPPER", None, None)
            .await
            .is_err()
    );
    let private = client.mesh_peers("app-0").await.expect("owned");
    assert!(!private.roster_stale);
    assert_eq!(private.coverage, Coverage::Available);
    assert_eq!(private.peers[0].machine_key_id, node.local_key_id().0);
    assert_eq!(private.peers[0].trust_state, TrustState::Verified);
    assert!(
        lan.mesh_peers("app-0")
            .await
            .expect("redacted")
            .peers
            .is_empty()
    );
    let endpoint = koi_wire::endpoint_id_for("apps", "app-1", "127.0.0.1", 8001);
    kernel
        .report_readiness(
            &CallerContext::local_operator(),
            ReadinessReport {
                endpoint_id: endpoint,
                generation: "v1".into(),
                observer: "app".into(),
                kind: "http".into(),
                ok: true,
                detail: "private".into(),
                ttl_ms: 30_000,
            },
        )
        .expect("report");
    let public = lan.mesh_peers("app-1").await.expect("visible");
    assert_eq!(public.peers[0].fqdn, "app-1.box.internal");
    assert_eq!(public.peers[0].endpoint_ready, Some(true));
    let text = json!(public).to_string();
    for forbidden in ["127.0.0.1", "8001", "upstream", "private", "endpoint_id"] {
        assert!(!text.contains(forbidden), "{text}");
    }
    hp.shutdown().await;
    op.shutdown().await;
    pond.shutdown().await;
    node.shutdown().await;
}

async fn ask(addr: SocketAddr, args: &[&str]) -> Value {
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_koi"))
        .env_remove("KOI_DATA_DIR")
        .args([
            "--url",
            &format!("http://{addr}"),
            "ask",
            "--mesh",
            "endpoints",
        ])
        .args(args)
        .output()
        .await
        .expect("CLI");
    assert!(
        out.status.success(),
        "{args:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("json")
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn complete_paging_global_sort_projection_and_measures() {
    let tmp = tempfile::tempdir().expect("temp");
    let kernel = Kernel::new();
    let node = found(&kernel, tmp.path());
    publish(&kernel, 270);
    let op = http::bind_and_serve_with_providers(
        LOCAL,
        kernel,
        HttpProviders {
            certmesh_node: Some(node.clone()),
            ..Default::default()
        },
        CallerContext::local_operator(),
    )
    .await
    .expect("bind");
    let rows = ask(
        op.addr,
        &[
            "orderby",
            "port",
            "select",
            "service_name",
            "skip",
            "260",
            "take",
            "2",
        ],
    )
    .await;
    assert_eq!(rows["failures"], json!([]), "{rows}");
    assert_eq!(
        rows["value"],
        json!([{"service_name":"app-260"},{"service_name":"app-261"}])
    );
    assert_eq!(ask(op.addr, &["count"]).await["value"], 270);
    assert_eq!(ask(op.addr, &["--output", "exists"]).await["value"], true);
    assert_eq!(
        ask(op.addr, &["groupby", "kind", "aggregate", "count"]).await["value"][0]["count"],
        270
    );
    let measures = json!({"total":{"op":"sum","field":"port"},"lo":{"op":"min","field":"port"},"hi":{"op":"max","field":"port"}});
    let result = ask(op.addr, &["aggregate", &measures.to_string()]).await;
    assert_eq!(
        result["value"],
        json!({"total":2196315,"lo":8000,"hi":8269})
    );
    op.shutdown().await;
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_failure_is_named_and_local_result_survives() {
    use axum::{
        Json, Router,
        routing::{get, post},
    };
    let listener = tokio::net::TcpListener::bind(LOCAL).await.expect("listen");
    let addr = listener.local_addr().expect("addr");
    let service=Router::new()
        .route("/v1/query",post(||async{Json(json!({"revision":1,"coverage":{"state":"available"},"value":4}))}))
        .route("/v1/peers/koi",get(||async{Json(json!({"prefix":"koi","local_machine":"box","suffix":"internal","roster_stale":false,"coverage":{"state":"available"},"peers":[{
            "machine_key_id":"a".repeat(64),"machine_name":"other","is_local":false,"fqdn":"koi.other.internal","https_url":"https://koi.other.internal","endpoint_ready":null,"trust_state":"verified","member_callable":true
        }]}))}))
        .route("/v1/certmesh/web-root",get(||async{"invalid root"}));
    let task = tokio::spawn(async move { axum::serve(listener, service).await.expect("serve") });
    let value = ask(addr, &["count"]).await;
    assert_eq!(value["value"], 4);
    assert_eq!(value["coverage"]["state"], "stale");
    assert_eq!(value["failures"][0]["peer"], "koi.other.internal");
    assert!(
        value["failures"][0]["error"]
            .as_str()
            .is_some_and(|e| e.contains("trust"))
    );
    task.abort();
}

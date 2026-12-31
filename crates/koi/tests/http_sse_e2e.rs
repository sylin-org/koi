#![allow(clippy::unwrap_used)]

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

#[path = "http_sse/security.rs"]
mod security;

#[test]
fn retired_manifest_flags_do_not_silently_start_an_ordinary_daemon() {
    use clap::{Parser, error::ErrorKind};
    use koi::surfaces::cli::Cli;
    for flag in ["--protected-route", "--protected-viewer"] {
        let err = Cli::try_parse_from(["koi", "serve", flag, "example"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
    }
}

#[tokio::test]
async fn retired_viewer_endpoints_are_absent() {
    use http_body_util::Empty;
    use hyper::{StatusCode, body::Bytes};
    use hyper_util::{client::legacy::Client, rt::TokioExecutor};

    let kernel = Kernel::new();
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    for caller in [
        CallerContext::local_operator(),
        CallerContext::pond_read_only(),
        CallerContext::workload("test", "test:", None),
    ] {
        let server = http::bind_and_serve("127.0.0.1:0".parse().unwrap(), kernel.clone(), caller)
            .await
            .unwrap();
        for endpoint in ["status", "viewers", "viewers/example"] {
            let uri = format!("http://{}/v1/protected-routes/{endpoint}", server.addr);
            let response = client.get(uri.parse().unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
        server.shutdown().await;
    }
}

#[tokio::test]
async fn lifecycle_replays_current_instance_and_distinguishes_restart_from_reconnect() {
    use koi_wire::DaemonLifecycle;
    tokio::time::timeout(Duration::from_secs(8), async {
        let kernel = Kernel::new();
        let server = http::bind_and_serve(
            "127.0.0.1:0".parse().unwrap(),
            kernel.clone(),
            CallerContext::local_operator(),
        )
        .await
        .unwrap();
        let addr = server.addr;
        let client = KoiClient::new(format!("http://{addr}"));
        let status = client.status().await.unwrap();
        let build = status.build.as_ref().expect("daemon build identity");
        assert_eq!(build.arch, std::env::consts::ARCH);
        assert_eq!(build.target, env!("KOI_BUILD_TARGET"));
        assert_eq!(
            build.git_revision.as_deref(),
            option_env!("KOI_GIT_REVISION")
        );
        let mut legacy = serde_json::to_value(&status).unwrap();
        legacy.as_object_mut().unwrap().remove("build");
        let old: koi_wire::DaemonStatus = serde_json::from_value(legacy).unwrap();
        assert!(old.build.is_none());
        let id = status.instance_id;
        assert!(!id.is_empty());
        let ready = DaemonLifecycle::Ready {
            instance_id: id.clone(),
        };
        // A late subscriber still receives the live snapshot, even after noisy activity.
        for i in 0..300 {
            kernel.record_activity("test", "fixture", i.to_string());
        }
        let mut stream = client.watch_lifecycle().await.unwrap();
        assert_eq!(stream.next().await.unwrap().unwrap(), ready);
        drop(stream);
        let mut again = client.watch_lifecycle().await.unwrap();
        assert_eq!(again.next().await.unwrap().unwrap(), ready);
        assert_eq!(kernel.status().revision, status.revision);
        let ((), ()) = tokio::join!(server.shutdown(), async {
            assert_eq!(
                again.next().await.unwrap().unwrap(),
                DaemonLifecycle::Stopping {
                    instance_id: id.clone()
                }
            );
            assert!(again.next().await.is_none());
        });
        let replacement =
            http::bind_and_serve(addr, Kernel::new(), CallerContext::local_operator())
                .await
                .unwrap();
        let mut restarted = client.watch_lifecycle().await.unwrap();
        let new_status = client.status().await.unwrap();
        assert_eq!(new_status.build, status.build);
        let new_id = new_status.instance_id;
        assert_ne!(new_id, id);
        assert_eq!(
            restarted.next().await.unwrap().unwrap(),
            DaemonLifecycle::Ready {
                instance_id: new_id
            }
        );
        drop(restarted);
        replacement.shutdown().await;
        let pond = http::bind_and_serve(addr, Kernel::new(), CallerContext::pond_read_only())
            .await
            .unwrap();
        assert!(matches!(
            client.watch_lifecycle().await,
            Err(ClientError::Api { status: 403, .. })
        ));
        pond.shutdown().await;
    })
    .await
    .expect("lifecycle transitions must not stall shutdown");
}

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
                lease_ttl_ms: None,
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
            endpoint_id: "ep:oci%3Adocker:demo-web:127.0.0.1:8080".into(),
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

#[tokio::test]
async fn http_api_endpoint_explain_and_operator_route_attribution_end_to_end() {
    use koi::certmesh::{CertmeshNode, FoundSpaceRequest};
    use koi::network::dns::DnsZone;
    use koi::surfaces::http::{HttpProviders, bind_and_serve_with_providers};
    use koi::surfaces::https::{HttpsInfoResponse, HttpsPondHandle, IngressRouteSpec};
    use koi_roster::RosterMode;
    use std::sync::Arc;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let kernel = Kernel::new();
    let dns_zone = DnsZone::new("internal", kernel.clone());
    let certmesh_node = CertmeshNode::start(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        "lab-host",
        kernel.clone(),
        Some(Arc::new(
            koi::kernel::persist::StateDir::open(tmp.path()).unwrap(),
        )),
    )
    .unwrap();
    certmesh_node
        .found_space(FoundSpaceRequest {
            name: "lab".into(),
            suffix: "internal".into(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: Some("lab-host".into()),
        })
        .unwrap();

    let https_pond = HttpsPondHandle::new();
    https_pond.arm(
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5643)),
        certmesh_node.clone(),
        dns_zone.clone(),
        kernel.clone(),
    );

    let mgmt = bind_and_serve_with_providers(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        kernel.clone(),
        HttpProviders {
            dns_zone: Some(dns_zone),
            certmesh_node: Some(certmesh_node.clone()),
            https_pond: Some(https_pond.clone()),
            ..HttpProviders::default()
        },
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let client = KoiClient::new(format!("http://{}", mgmt.addr));

    // 1. Create a healthy operator-mapped route named `grafana` on 127.0.0.1:13000.
    let created = https_pond
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "grafana".into(),
            upstream: "127.0.0.1:13000".into(),
            path: "/healthz".into(),
            loopback_only: true,
        })
        .unwrap();
    assert_eq!(
        created.service_id.as_deref(),
        Some("svc:operator-route:route%3Agrafana")
    );
    assert_eq!(
        created.endpoint_id.as_deref(),
        Some("ep:operator-route:route%3Agrafana:127.0.0.1:13000")
    );

    // 2. Also publish an unhealthy Docker service named `grafana` on 127.0.0.1:13001.
    client
        .replace_offers(&ReplaceOffersRequest {
            owner: "docker".into(),
            offers: vec![OfferSpec {
                stable_id: "ctr-grafana".into(),
                generation: "docker-g1".into(),
                service_name: "grafana".into(),
                kind: "_http._tcp".into(),
                host: "lab-host".into(),
                address: "127.0.0.1".into(),
                port: 13001,
                locality: Locality::Loopback,
                network_scope: "lan".into(),
                scheme: "http".into(),
                project: "monitoring".into(),
                exposure: ExposurePolicy::LanDiscoverable,
                lifetime: Lifetime::Session,
                lease_ttl_ms: None,
                readiness: ReadinessMode::Http {
                    path: "/api/health".into(),
                },
                origin: "docker".into(),
            }],
        })
        .await
        .unwrap();

    // Wait for coordinator to project the operator route offer and reconcile routes.
    let mut route_row = None;
    for _ in 0..40 {
        let info: HttpsInfoResponse = https_pond.info();
        if let Some(r) = info.routes.into_iter().find(|r| r.prefix == "grafana")
            && kernel
                .store()
                .offers
                .snapshot()
                .rows
                .iter()
                .any(|o| o.endpoint_id == "ep:operator-route:route%3Agrafana:127.0.0.1:13000")
        {
            route_row = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let route_row = route_row.expect("operator grafana route projected");
    assert_eq!(route_row.source, "operator");
    assert_eq!(route_row.upstream, "127.0.0.1:13000");
    assert_eq!(
        route_row.service_id.as_deref(),
        Some("svc:operator-route:route%3Agrafana")
    );
    assert_eq!(
        route_row.endpoint_id.as_deref(),
        Some("ep:operator-route:route%3Agrafana:127.0.0.1:13000")
    );

    // 3. Report operator route healthy, Docker grafana unhealthy.
    let op_ep_id = route_row.endpoint_id.as_deref().unwrap();
    let op_gen = kernel
        .store()
        .offers
        .snapshot()
        .rows
        .iter()
        .find(|o| o.endpoint_id == op_ep_id)
        .unwrap()
        .generation
        .clone();
    assert!(
        op_gen.contains("/healthz"),
        "operator route generation must encode health path: {op_gen}"
    );
    client
        .report_readiness(&ReadinessReport {
            endpoint_id: op_ep_id.into(),
            generation: op_gen.clone(),
            observer: "koi.health".into(),
            kind: "http".into(),
            ok: true,
            detail: "GET /healthz -> 200".into(),
            ttl_ms: 60_000,
        })
        .await
        .unwrap();
    client
        .report_readiness(&ReadinessReport {
            endpoint_id: "ep:docker:ctr-grafana:127.0.0.1:13001".into(),
            generation: "docker-g1".into(),
            observer: "koi.health".into(),
            kind: "http".into(),
            ok: false,
            detail: "GET /api/health -> 503".into(),
            ttl_ms: 60_000,
        })
        .await
        .unwrap();

    // 4. Explaining the route by its authoritative endpoint_id reports Ready on 13000!
    let exp_route = client.explain(op_ep_id).await.unwrap();
    assert_eq!(exp_route.target, op_ep_id);
    assert_eq!(exp_route.verdict, "Ready at http://127.0.0.1:13000");

    // A full URL follows the selected route even when the display name is ambiguous.
    for target in [
        route_row.fqdn.to_uppercase() + ".",
        format!("{}/path?private=1#secret", route_row.url),
    ] {
        let by_name = client.explain(&target).await.unwrap();
        assert_eq!(by_name.target, route_row.fqdn);
        assert_eq!(by_name.verdict, exp_route.verdict);
        assert_eq!(by_name.steps[0].layer, "route");
        assert!(
            by_name
                .steps
                .iter()
                .any(|step| step.detail.contains(op_ep_id))
        );
        assert!(!format!("{by_name:?}").contains("private"));
    }
    assert!(
        !client
            .explain("https://grafana.lab-host.internal:1")
            .await
            .unwrap()
            .found
    );
    assert!(client.explain("koi.lab-host.internal").await.unwrap().found);
    assert_explain_parity(&client, mgmt.addr, &route_row.fqdn, op_ep_id).await;

    // 5. Unqualified display-name explain("grafana") is explicitly ambiguous via HTTP API.
    let exp_name = client.explain("grafana").await.unwrap();
    assert!(
        exp_name.verdict.starts_with("Ambiguous target `grafana`"),
        "got: {}",
        exp_name.verdict
    );

    // 6. Changing the mapped route's health path MUST change generation and invalidate readiness!
    https_pond
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "grafana".into(),
            upstream: "127.0.0.1:13000".into(),
            path: "/readyz".into(),
            loopback_only: true,
        })
        .unwrap();

    let mut new_gen = None;
    for _ in 0..40 {
        if let Some(offer) = kernel
            .store()
            .offers
            .snapshot()
            .rows
            .iter()
            .find(|o| o.endpoint_id == op_ep_id && o.generation != op_gen)
        {
            new_gen = Some(offer.generation.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let new_gen = new_gen.expect("health path change must advance offer generation");
    assert!(new_gen.contains("/readyz"), "got: {new_gen}");

    let after_path_change = client.explain(op_ep_id).await.unwrap();
    assert!(
        after_path_change
            .verdict
            .starts_with("Readiness unknown at http://127.0.0.1:13000"),
        "changing health path must invalidate previous readiness: {}",
        after_path_change.verdict
    );

    https_pond.shutdown().await;
    certmesh_node.shutdown().await;
    mgmt.shutdown().await;
}

async fn assert_explain_parity(
    client: &KoiClient,
    addr: SocketAddr,
    fqdn: &str,
    endpoint_id: &str,
) {
    async fn mcp(client: &KoiClient, args: serde_json::Value) -> serde_json::Value {
        let req = json!({"jsonrpc":"2.0","method":"tools/call","id":43,"params":{"name":"koi_explain","arguments":args}});
        let bytes = client
            .request_bytes(
                "POST",
                "/v1/mcp",
                Some(serde_json::to_vec(&req).unwrap()),
                None,
            )
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
    let http = client.explain(fqdn).await.unwrap();
    assert_eq!(http.endpoint_ids, [endpoint_id]);
    let name = fqdn.to_owned();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_koi"))
            .env_remove("KOI_DATA_DIR")
            .args([
                "--url",
                &format!("http://{addr}"),
                "explain",
                "--json",
                &name,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cli: koi_wire::Explanation = serde_json::from_slice(&output.stdout).unwrap();
    let response = mcp(client, json!({"target":fqdn})).await;
    let agent: koi_wire::Explanation =
        serde_json::from_value(response["result"]["structuredContent"].clone()).unwrap();
    let warnings = |e: &koi_wire::Explanation| {
        e.steps
            .iter()
            .filter(|s| matches!(s.layer.as_str(), "resolver" | "client_trust"))
            .cloned()
            .collect::<Vec<_>>()
    };
    assert!(warnings(&http).iter().any(|s| s.layer == "resolver"));
    for actual in [cli, agent] {
        assert_eq!(actual.verdict, http.verdict);
        assert_eq!(actual.endpoint_ids, http.endpoint_ids);
        assert_eq!(warnings(&actual), warnings(&http));
        assert!(actual.steps.iter().all(|s| s.observer != "koi.check"));
    }
    for invalid in [
        "unknown.lab-host.internal",
        "127.0.0.1:1234",
        "https://grafana.lab-host.internal/secret",
        "grafana.lab-host.internal:1",
    ] {
        let response = mcp(client, json!({"target":invalid,"active_check":true})).await;
        assert_eq!(response["result"]["isError"], true, "{response}");
        assert!(matches!(
            client.check_route(invalid).await,
            Err(ClientError::Api { status: 400, .. })
        ));
    }
    let response = mcp(client, json!({"target":fqdn,"active_check":"yes"})).await;
    assert_eq!(response["error"]["code"], -32602);
}

#[tokio::test]
async fn ui_capacity_and_atomic_keyed_sse() {
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, body::Bytes};
    use hyper_util::{client::legacy::Client, rt::TokioExecutor};
    use koi_wire::AttentionRow;
    async fn read_event(
        body: &mut hyper::body::Incoming,
        pending: &mut String,
        name: &str,
    ) -> serde_json::Value {
        loop {
            while let Some(end) = pending.find("\n\n") {
                let event: String = pending.drain(..end + 2).collect();
                if event.starts_with(&format!("event: {name}\n")) {
                    let data = event
                        .lines()
                        .find_map(|line| line.strip_prefix("data: "))
                        .unwrap();
                    return serde_json::from_str(data).unwrap();
                }
            }
            let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            pending.push_str(std::str::from_utf8(frame.data_ref().unwrap()).unwrap());
        }
    }
    let k = Kernel::new();
    let server = http::bind_and_serve(
        "127.0.0.1:0".parse().unwrap(),
        k.clone(),
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let row = |i, summary: &str| AttentionRow {
        attention_id: format!("{i:04}"),
        severity: "warning".into(),
        category: "test".into(),
        subject: "api".into(),
        summary: summary.into(),
        next_action: String::new(),
    };
    k.store()
        .set_attention_slice("fixture", (0..90).map(|i| row(i, "old")).collect());
    let mut ui = client
        .get(
            format!("http://{}/v1/watch/ui", server.addr)
                .parse()
                .unwrap(),
        )
        .await
        .unwrap()
        .into_body();
    let mut pending = String::new();
    for n in [90, 1025] {
        if n > 90 {
            k.store()
                .set_attention_slice("fixture", (0..n).map(|i| row(i, "old")).collect());
        }
        loop {
            let data = read_event(&mut ui, &mut pending, "table").await;
            if data["source"] == "attention" {
                assert_eq!(
                    data["answer"]["value"].as_array().unwrap().len(),
                    n.min(1024)
                );
                assert_eq!(data["total_count"], n);
                assert_eq!(data["truncated"], n > 1024);
                break;
            }
        }
    }
    drop(ui);
    k.store()
        .set_attention_slice("fixture", vec![row(1, "old"), row(2, "old")]);
    let request = Request::post(format!("http://{}/v1/watch?delta=true",server.addr))
        .header("content-type","application/json")
        .body(Full::new(Bytes::from(json!({"source":"attention","query":{"order_by":[{"field":"attention_id","dir":"desc"}]}}).to_string()))).unwrap();
    let response = client.request(request).await.unwrap();
    assert!(response.status().is_success());
    let mut body = response.into_body();
    pending.clear();
    let baseline = read_event(&mut body, &mut pending, "baseline").await;
    assert_eq!(baseline["value"][0]["key"], "0002");
    assert_eq!(baseline["value"][1]["key"], "0001");
    k.store()
        .set_attention_slice("fixture", vec![row(2, "new"), row(3, "new")]);
    let batch = read_event(&mut body, &mut pending, "delta").await;
    let values = batch["value"].as_array().unwrap();
    assert_eq!(values.len(), 3);
    assert_eq!(values[0]["exited"]["key"], "0001");
    assert_eq!(values[1]["modified"]["before"]["row"]["summary"], "old");
    assert_eq!(values[1]["modified"]["after"]["row"]["summary"], "new");
    assert_eq!(values[2]["entered"]["key"], "0003");
    drop(body);
    server.shutdown().await;
}

#![allow(clippy::unwrap_used)]

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use koi::kernel::Kernel;
use koi::kernel::grant::CallerContext;
use koi::surfaces::http;
use koi_k8s::{
    ANNOTATION_ANNOUNCE, ANNOTATION_EXPOSURE, ANNOTATION_SCHEME, ANNOTATION_TYPE, K8sBridge,
    K8sBridgeConfig, K8sEndpoint, K8sEndpointConditions, K8sEndpointSlice, K8sEndpointSliceList,
    K8sObjectMeta, K8sService, K8sServiceList, K8sServicePort, K8sServiceSpec,
};
use koi_wire::{AttentionRow, KoiClient, QueryRequest, ServiceRow, Source, StepStatus};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Clone)]
struct MockK8sState {
    services: Arc<RwLock<K8sServiceList>>,
    slices: Arc<RwLock<K8sEndpointSliceList>>,
}

async fn get_services(State(state): State<MockK8sState>) -> Json<K8sServiceList> {
    Json(state.services.read().expect("services lock").clone())
}

async fn get_endpointslices(State(state): State<MockK8sState>) -> Json<K8sEndpointSliceList> {
    Json(state.slices.read().expect("slices lock").clone())
}

fn make_endpoint_slice(rv: &str, ready_flags: [bool; 2]) -> K8sEndpointSlice {
    let mut labels = BTreeMap::new();
    labels.insert("kubernetes.io/service-name".into(), "demo-api".into());

    K8sEndpointSlice {
        metadata: K8sObjectMeta {
            owner_references: vec![],
            name: "demo-api-xyz".into(),
            namespace: "default".into(),
            uid: "slice-uid-1".into(),
            resource_version: rv.into(),
            annotations: BTreeMap::new(),
            labels,
        },
        ports: vec![koi_k8s::K8sEndpointPort {
            name: Some("http".into()),
            protocol: None,
            port: Some(8000),
        }],
        endpoints: vec![
            K8sEndpoint {
                addresses: vec!["10.244.0.10".into()],
                conditions: K8sEndpointConditions {
                    ready: Some(ready_flags[0]),
                    serving: Some(ready_flags[0]),
                    terminating: Some(false),
                },
            },
            K8sEndpoint {
                addresses: vec!["10.244.0.11".into()],
                conditions: K8sEndpointConditions {
                    ready: Some(ready_flags[1]),
                    serving: Some(ready_flags[1]),
                    terminating: Some(false),
                },
            },
        ],
    }
}

#[tokio::test]
async fn k8s_bridge_reconciles_readiness_and_unavailable_coverage_end_to_end() {
    // 1. Start real Koi HTTP server.
    let kernel = Kernel::new();
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let koi_server = http::bind_and_serve(bind, kernel, CallerContext::local_operator())
        .await
        .expect("bind Koi HTTP server");
    let koi_url = format!("http://{}", koi_server.addr);
    let koi_client = KoiClient::new(&koi_url);

    // 2. Start local Axum mock Kubernetes API server with 2/2 ready pods.
    let mut annotations = BTreeMap::new();
    annotations.insert(ANNOTATION_ANNOUNCE.into(), "true".into());
    annotations.insert(ANNOTATION_TYPE.into(), "_http._tcp".into());
    annotations.insert(ANNOTATION_EXPOSURE.into(), "lan".into());
    annotations.insert(ANNOTATION_SCHEME.into(), "http".into());

    let svc = K8sService {
        metadata: K8sObjectMeta {
            owner_references: vec![],
            name: "demo-api".into(),
            namespace: "default".into(),
            uid: "svc-uid-1".into(),
            resource_version: "100".into(),
            annotations,
            labels: BTreeMap::new(),
        },
        spec: K8sServiceSpec {
            service_type: Some("ClusterIP".into()),
            cluster_ip: Some("10.96.10.20".into()),
            ports: vec![K8sServicePort {
                name: Some("http".into()),
                protocol: Some("TCP".into()),
                port: 8080,
                node_port: None,
            }],
        },
        status: None,
    };

    let k8s_state = MockK8sState {
        services: Arc::new(RwLock::new(K8sServiceList { items: vec![svc] })),
        slices: Arc::new(RwLock::new(K8sEndpointSliceList {
            items: vec![make_endpoint_slice("1", [true, true])],
        })),
    };

    let k8s_app = Router::new()
        .route("/api/v1/services", get(get_services))
        .route(
            "/apis/discovery.k8s.io/v1/endpointslices",
            get(get_endpointslices),
        )
        .with_state(k8s_state.clone());

    let k8s_listener = TcpListener::bind(bind).await.expect("bind mock k8s API");
    let k8s_addr = k8s_listener.local_addr().expect("k8s local addr");
    let (k8s_stop_tx, mut k8s_stop_rx) = watch::channel(false);
    let k8s_task = tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app)
            .with_graceful_shutdown(async move {
                let _ = k8s_stop_rx.wait_for(|v| *v).await;
            })
            .await;
    });

    let bridge = K8sBridge::new(K8sBridgeConfig {
        k8s_api_url: format!("http://{k8s_addr}"),
        bearer_token: None,
        namespace: None,
        cluster_name: "homelab".into(),
        koi_url: koi_url.clone(),
        poll_interval: Duration::from_secs(5),
    });

    // Step 1: 2/2 ready pods -> service appears with ready == true and `kubernetes` observer in explain.
    let count = bridge
        .reconcile_once(&koi_client)
        .await
        .expect("reconcile 2/2 ready");
    assert_eq!(count, 1);

    let services_ans = koi_client
        .ask(&QueryRequest::rows(Source::Services))
        .await
        .expect("query services");
    let services: Vec<ServiceRow> =
        serde_json::from_value(services_ans.value).expect("decode ServiceRow list");
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].name, "demo-api");
    assert_eq!(services[0].origin, "kubernetes");
    assert_eq!(services[0].owner, "k8s:homelab");
    assert!(
        services[0].ready,
        "expected service ready when 2/2 pods ready"
    );

    let explanation = koi_client
        .explain("demo-api")
        .await
        .expect("explain demo-api");
    assert!(explanation.found);
    assert!(
        explanation.steps.iter().any(|step| {
            step.layer == "readiness"
                && step.observer == "kubernetes"
                && step.status == StepStatus::Ok
                && step.detail.contains("2/2 pods ready")
        }),
        "expected kubernetes readiness step in explain, got {:?}",
        explanation.steps
    );

    // Step 2: Scale pods down to 0/2 ready -> generation bumps and ready flips to false.
    {
        let mut slices_guard = k8s_state.slices.write().expect("slices lock");
        slices_guard.items = vec![make_endpoint_slice("2", [false, false])];
    }

    let count = bridge
        .reconcile_once(&koi_client)
        .await
        .expect("reconcile 0/2 ready");
    assert_eq!(count, 1);

    let services_ans = koi_client
        .ask(&QueryRequest::rows(Source::Services))
        .await
        .expect("query services after scale down");
    let services: Vec<ServiceRow> =
        serde_json::from_value(services_ans.value).expect("decode ServiceRow list");
    assert_eq!(services.len(), 1);
    assert!(
        !services[0].ready,
        "expected service ready == false when 0/2 pods ready"
    );

    // Step 3: Shut down mock K8s API -> reconcile_once reports Coverage::Unavailable,
    // raising an AttentionRow while preserving the service.
    let _ = k8s_stop_tx.send(true);
    let _ = k8s_task.await;

    let err = bridge
        .reconcile_once(&koi_client)
        .await
        .expect_err("reconcile_once must fail when K8s API is down");
    let _ = err;

    let attention_ans = koi_client
        .ask(&QueryRequest::rows(Source::Attention))
        .await
        .expect("query attention");
    let attention: Vec<AttentionRow> =
        serde_json::from_value(attention_ans.value).expect("decode AttentionRow list");
    assert!(
        attention
            .iter()
            .any(|row| row.category == "coverage" && row.subject == "k8s:homelab"),
        "expected coverage AttentionRow for k8s:homelab, got {attention:?}"
    );

    let services_ans = koi_client
        .ask(&QueryRequest::rows(Source::Services))
        .await
        .expect("query services after K8s shutdown");
    let services: Vec<ServiceRow> =
        serde_json::from_value(services_ans.value).expect("decode ServiceRow list");
    assert_eq!(services.len(), 1, "service must be preserved while stale");
    assert_eq!(services[0].name, "demo-api");
    assert_eq!(services[0].condition, "stale");
    assert!(!services[0].ready);

    koi_server.shutdown().await;
}

#[tokio::test]
async fn k8s_bridge_batches_readiness_reports_and_enforces_batch_limits() {
    use koi_wire::{MAX_READINESS_BATCH_SIZE, ReadinessReport};

    let kernel = Kernel::new();
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let koi_server = http::bind_and_serve(bind, kernel, CallerContext::local_operator())
        .await
        .expect("bind Koi HTTP server");
    let koi_url = format!("http://{}", koi_server.addr);
    let koi_client = KoiClient::new(&koi_url);

    // Build 64 annotated Kubernetes Services + EndpointSlices.
    const SERVICE_COUNT: usize = 64;
    let mut services = Vec::with_capacity(SERVICE_COUNT);
    let mut slices = Vec::with_capacity(SERVICE_COUNT);
    for i in 0..SERVICE_COUNT {
        let name = format!("svc-{i:03}");
        let mut annotations = BTreeMap::new();
        annotations.insert(ANNOTATION_ANNOUNCE.into(), "true".into());
        annotations.insert(ANNOTATION_TYPE.into(), "_http._tcp".into());
        annotations.insert(ANNOTATION_EXPOSURE.into(), "lan".into());
        annotations.insert(ANNOTATION_SCHEME.into(), "http".into());
        services.push(K8sService {
            metadata: K8sObjectMeta {
                owner_references: vec![],
                name: name.clone(),
                namespace: "default".into(),
                uid: format!("uid-{i}"),
                resource_version: "10".into(),
                annotations,
                labels: BTreeMap::new(),
            },
            spec: K8sServiceSpec {
                service_type: Some("ClusterIP".into()),
                cluster_ip: Some(format!("10.96.0.{}", 10 + i)),
                ports: vec![K8sServicePort {
                    name: Some("http".into()),
                    protocol: Some("TCP".into()),
                    port: 8080,
                    node_port: None,
                }],
            },
            status: None,
        });
        let mut labels = BTreeMap::new();
        labels.insert("kubernetes.io/service-name".into(), name.clone());
        slices.push(K8sEndpointSlice {
            metadata: K8sObjectMeta {
                owner_references: vec![],
                name: format!("{name}-slice"),
                namespace: "default".into(),
                uid: format!("slice-uid-{i}"),
                resource_version: "1".into(),
                annotations: BTreeMap::new(),
                labels,
            },
            ports: vec![koi_k8s::K8sEndpointPort {
                name: Some("http".into()),
                protocol: None,
                port: Some(8000),
            }],
            endpoints: vec![K8sEndpoint {
                addresses: vec![format!("10.244.0.{}", 10 + i)],
                conditions: K8sEndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                },
            }],
        });
    }

    let k8s_state = MockK8sState {
        services: Arc::new(RwLock::new(K8sServiceList { items: services })),
        slices: Arc::new(RwLock::new(K8sEndpointSliceList { items: slices })),
    };
    let k8s_app = Router::new()
        .route("/api/v1/services", get(get_services))
        .route(
            "/apis/discovery.k8s.io/v1/endpointslices",
            get(get_endpointslices),
        )
        .with_state(k8s_state);
    let k8s_listener = TcpListener::bind(bind).await.expect("bind mock k8s API");
    let k8s_addr = k8s_listener.local_addr().expect("k8s local addr");
    let (k8s_stop_tx, mut k8s_stop_rx) = watch::channel(false);
    let k8s_task = tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app)
            .with_graceful_shutdown(async move {
                let _ = k8s_stop_rx.wait_for(|v| *v).await;
            })
            .await;
    });

    let bridge = K8sBridge::new(K8sBridgeConfig {
        k8s_api_url: format!("http://{k8s_addr}"),
        bearer_token: None,
        namespace: None,
        cluster_name: "batch-lab".into(),
        koi_url: koi_url.clone(),
        poll_interval: Duration::from_secs(5),
    });

    let rev_before = koi_client.status().await.unwrap().revision;
    let count = bridge.reconcile_once(&koi_client).await.unwrap();
    assert_eq!(count, SERVICE_COUNT);
    let rev_after = koi_client.status().await.unwrap().revision;

    // One replace_offers pass (<= 4 table publishes) + ONE batched readiness pass
    // (<= 3 table publishes) = <= 7 total table revisions, instead of 64 * 3 = 192+!
    let rev_delta = rev_after - rev_before;
    assert!(
        rev_delta <= 7,
        "expected batched reconcile in <= 7 table revisions for {SERVICE_COUNT} services, got {rev_delta}"
    );

    let services_ans = koi_client
        .ask(&QueryRequest::rows(Source::Services))
        .await
        .unwrap();
    let rows: Vec<ServiceRow> = serde_json::from_value(services_ans.value).unwrap();
    assert_eq!(rows.len(), SERVICE_COUNT);
    assert!(rows.iter().all(|s| s.ready));

    // Verify client-side chunking handles batches larger than MAX_READINESS_BATCH_SIZE cleanly.
    let big_batch: Vec<ReadinessReport> = (0..(MAX_READINESS_BATCH_SIZE + 17))
        .map(|i| ReadinessReport {
            endpoint_id: format!("ep:k8s:batch-lab:nonexistent-{i}:10.0.0.1:80"),
            generation: "g1".into(),
            observer: "kubernetes".into(),
            kind: "k8s_endpointslice".into(),
            ok: true,
            detail: "ignored unknown".into(),
            ttl_ms: 30_000,
        })
        .collect();
    let rev_after_chunked = koi_client.report_readiness_batch(&big_batch).await.unwrap();
    assert_eq!(rev_after_chunked, rev_after);

    // Verify HTTP endpoint rejects an unchunked oversize batch (> MAX_READINESS_BATCH_SIZE) with 400.
    let raw_http =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http::<http_body_util::Full<hyper::body::Bytes>>();
    let oversize_req = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri(format!("{koi_url}/v1/evidence/readiness/batch"))
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(http_body_util::Full::new(hyper::body::Bytes::from(
            serde_json::to_vec(&big_batch).unwrap(),
        )))
        .unwrap();
    let oversize_resp = raw_http.request(oversize_req).await.unwrap();
    assert_eq!(oversize_resp.status(), hyper::StatusCode::BAD_REQUEST);

    let _ = k8s_stop_tx.send(true);
    let _ = k8s_task.await;
    koi_server.shutdown().await;
}

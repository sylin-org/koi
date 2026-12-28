#![allow(clippy::unwrap_used)]

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use futures_util::StreamExt;
use hyper::body::Bytes;
use koi::kernel::Kernel;
use koi::kernel::grant::CallerContext;
use koi::workloads::{OciConfig, OciContainer, OciEndpoint, OciPort, OciWatcher};
use koi_wire::{
    AttentionRow, Coverage, EndpointRow, OfferRow, QueryRequest, ReadinessReport, ServiceRow,
    Source,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

#[derive(Clone)]
struct MockOciState {
    containers: Arc<Mutex<Vec<OciContainer>>>,
    request_log: Arc<Mutex<Vec<String>>>,
    event_clients: Arc<Mutex<Vec<mpsc::UnboundedSender<String>>>>,
    closed: Arc<Mutex<bool>>,
}

impl MockOciState {
    fn new(initial: Vec<OciContainer>) -> Self {
        Self {
            containers: Arc::new(Mutex::new(initial)),
            request_log: Arc::new(Mutex::new(Vec::new())),
            event_clients: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(Mutex::new(false)),
        }
    }

    fn set_containers(&self, next: Vec<OciContainer>) {
        *self.containers.lock().expect("containers lock") = next;
    }

    fn emit_event(&self, json_line: &str) {
        let mut clients = self.event_clients.lock().expect("clients lock");
        clients.retain(|tx| tx.send(format!("{json_line}\n")).is_ok());
    }

    fn close_all_streams(&self) {
        *self.closed.lock().expect("closed lock") = true;
        self.event_clients.lock().expect("clients lock").clear();
    }
}

async fn handle_containers(State(state): State<MockOciState>) -> Json<Vec<OciContainer>> {
    state
        .request_log
        .lock()
        .expect("log lock")
        .push("/containers/json".to_owned());
    let snapshot = state.containers.lock().expect("containers lock").clone();
    Json(snapshot)
}

async fn handle_events(State(state): State<MockOciState>) -> Response {
    state
        .request_log
        .lock()
        .expect("log lock")
        .push("/events".to_owned());

    let (tx, rx) = mpsc::unbounded_channel::<String>();
    if !*state.closed.lock().expect("closed lock") {
        state.event_clients.lock().expect("clients lock").push(tx);
    }

    let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let line = rx.recv().await?;
        Some((Ok::<Bytes, Infallible>(Bytes::from(line)), rx))
    });

    Response::builder()
        .header(CONTENT_TYPE, "application/x-ndjson")
        .body(Body::from_stream(body_stream))
        .expect("build events response")
        .into_response()
}

struct MockOciServer {
    addr: SocketAddr,
    state: MockOciState,
    shutdown_tx: Option<watch::Sender<bool>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MockOciServer {
    async fn start(initial: Vec<OciContainer>) -> Self {
        let state = MockOciState::new(initial);
        let app = Router::new()
            .route("/containers/json", get(handle_containers))
            .route("/events", get(handle_events))
            .with_state(state.clone());

        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = TcpListener::bind(bind).await.expect("bind mock oci");
        let addr = listener.local_addr().expect("mock oci addr");
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.changed().await;
                })
                .await;
        });

        Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn disconnect(mut self) {
        self.state.close_all_streams();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

fn compose_web_container(id: &str) -> OciContainer {
    let mut labels = BTreeMap::new();
    labels.insert("koi.announce".into(), "demo-web".into());
    labels.insert("koi.health".into(), "/healthz".into());
    labels.insert("koi.scheme".into(), "http".into());
    labels.insert("com.docker.compose.project".into(), "demo".into());
    labels.insert("com.docker.compose.service".into(), "web".into());

    OciContainer {
        id: id.into(),
        names: Some(vec!["/demo-web-1".into()]),
        state: "running".into(),
        ports: Some(vec![OciPort {
            ip: Some("127.0.0.1".into()),
            private_port: 80,
            public_port: Some(8080),
            port_type: "tcp".into(),
        }]),
        labels: Some(labels),
    }
}

fn ignored_db_container(id: &str) -> OciContainer {
    OciContainer {
        id: id.into(),
        names: Some(vec!["/postgres-unannounced".into()]),
        state: "running".into(),
        ports: Some(vec![OciPort {
            ip: Some("0.0.0.0".into()),
            private_port: 5432,
            public_port: Some(5432),
            port_type: "tcp".into(),
        }]),
        labels: None,
    }
}

async fn wait_for_watch<F>(
    stream: &mut koi::kernel::query::AnswerStream,
    mut predicate: F,
) -> koi_wire::Answer<Value>
where
    F: FnMut(&koi_wire::Answer<Value>) -> bool,
{
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let ans = stream
                .next()
                .await
                .expect("watch stream ended")
                .expect("watch query error");
            if predicate(&ans) {
                return ans;
            }
        }
    })
    .await
    .expect("timed out waiting for expected kernel watch state")
}

#[tokio::test]
async fn oci_watcher_projects_recreates_withdraws_and_preserves_on_disconnect() {
    let server = MockOciServer::start(vec![
        compose_web_container("cid-web-1"),
        ignored_db_container("cid-db-1"),
    ])
    .await;

    let kernel = Kernel::new();
    let op = CallerContext::local_operator();

    let mut services_watch = kernel
        .watch(&op, &QueryRequest::rows(Source::Services))
        .expect("services watch");
    let mut endpoints_watch = kernel
        .watch(&op, &QueryRequest::rows(Source::Endpoints))
        .expect("endpoints watch");
    let mut attention_watch = kernel
        .watch(&op, &QueryRequest::rows(Source::Attention))
        .expect("attention watch");

    let watcher = OciWatcher::spawn(
        "oci:docker",
        OciEndpoint::Tcp(server.addr),
        "devbox",
        kernel.clone(),
        OciConfig {
            origin: "docker".into(),
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(200),
            request_timeout: Duration::from_secs(2),
        },
    );

    // 1. Initial opted-in container appears; non-opted-in container is ignored;
    //    loopback-bound `-p 127.0.0.1:8080:80` has `locality = "loopback"`.
    let svc_ans = wait_for_watch(&mut services_watch, |ans| {
        ans.value.as_array().is_some_and(|rows| rows.len() == 1)
    })
    .await;
    assert_eq!(svc_ans.coverage, Coverage::Available);
    let services: Vec<ServiceRow> = serde_json::from_value(svc_ans.value).unwrap();
    assert_eq!(services[0].name, "demo-web");
    assert_eq!(
        services[0].service_id,
        "svc:oci%3Adocker:compose%3Ademo/web"
    );
    assert_eq!(services[0].project, "demo");
    assert_eq!(services[0].origin, "docker");

    let ep_ans = wait_for_watch(&mut endpoints_watch, |ans| {
        ans.value.as_array().is_some_and(|rows| rows.len() == 1)
    })
    .await;
    let endpoints: Vec<EndpointRow> = serde_json::from_value(ep_ans.value).unwrap();
    assert_eq!(endpoints[0].locality, "loopback");
    assert_eq!(endpoints[0].address, "127.0.0.1");
    assert_eq!(endpoints[0].port, 8080);
    assert_eq!(endpoints[0].generation, "cid-web-1");
    assert!(!endpoints[0].ready);

    let offers_ans = kernel
        .ask(&op, &QueryRequest::rows(Source::Offers))
        .expect("ask offers");
    let offers: Vec<OfferRow> = serde_json::from_value(offers_ans.value).unwrap();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].stable_id, "compose:demo/web");
    assert_eq!(offers[0].exposure, "local_only");

    // Verify subscribe-before-list ordering: `/events` came before `/containers/json`.
    {
        let log = server.state.request_log.lock().expect("log lock");
        assert!(log.len() >= 2);
        assert_eq!(log[0], "/events");
        assert_eq!(log[1], "/containers/json");
    }

    // 2. Report readiness on gen `cid-web-1`, then recreate container with new ID `cid-web-2`
    //    on the same Compose service & port -> preserves `stable_id` / `service_id`,
    //    bumps `generation`, and invalidates old readiness evidence!
    kernel
        .report_readiness(
            &op,
            ReadinessReport {
                endpoint_id: endpoints[0].endpoint_id.clone(),
                generation: "cid-web-1".into(),
                observer: "host-http".into(),
                kind: "http".into(),
                ok: true,
                detail: "GET /healthz -> 200".into(),
                ttl_ms: 30_000,
            },
        )
        .expect("report readiness");

    wait_for_watch(&mut endpoints_watch, |ans| {
        serde_json::from_value::<Vec<EndpointRow>>(ans.value.clone())
            .is_ok_and(|rows| rows.first().is_some_and(|r| r.ready))
    })
    .await;

    server
        .state
        .set_containers(vec![compose_web_container("cid-web-2")]);
    server
        .state
        .emit_event(r#"{"Type":"container","Action":"start","Actor":{"ID":"cid-web-2"}}"#);

    let recreated_ep_ans = wait_for_watch(&mut endpoints_watch, |ans| {
        serde_json::from_value::<Vec<EndpointRow>>(ans.value.clone())
            .is_ok_and(|rows| rows.first().is_some_and(|r| r.generation == "cid-web-2"))
    })
    .await;
    let recreated_eps: Vec<EndpointRow> = serde_json::from_value(recreated_ep_ans.value).unwrap();
    assert_eq!(
        recreated_eps[0].service_id,
        "svc:oci%3Adocker:compose%3Ademo/web"
    );
    assert_eq!(recreated_eps[0].generation, "cid-web-2");
    assert!(
        !recreated_eps[0].ready,
        "old readiness evidence for cid-web-1 must be invalidated on recreate"
    );
    assert_eq!(recreated_eps[0].condition, "found");

    // 3. Container stop event withdraws the offer cleanly.
    server.state.set_containers(vec![]);
    server
        .state
        .emit_event(r#"{"Type":"container","Action":"die","Actor":{"ID":"cid-web-2"}}"#);

    let stopped_ans = wait_for_watch(&mut services_watch, |ans| {
        ans.value.as_array().is_some_and(|rows| rows.is_empty())
    })
    .await;
    assert_eq!(stopped_ans.coverage, Coverage::Available);

    // 4. Bring a container back, then disconnect mock OCI server -> coverage transitions
    //    to Unavailable/Stale and publishes an AttentionRow, WITHOUT deleting retained service!
    server
        .state
        .set_containers(vec![compose_web_container("cid-web-3")]);
    server
        .state
        .emit_event(r#"{"Type":"container","Action":"start","Actor":{"ID":"cid-web-3"}}"#);

    wait_for_watch(&mut services_watch, |ans| {
        ans.value.as_array().is_some_and(|rows| rows.len() == 1)
    })
    .await;

    server.disconnect().await;

    let degraded_svc_ans = wait_for_watch(&mut services_watch, |ans| {
        matches!(
            ans.coverage,
            Coverage::Unavailable { .. } | Coverage::Stale { .. }
        )
    })
    .await;
    let retained_services: Vec<ServiceRow> =
        serde_json::from_value(degraded_svc_ans.value).unwrap();
    assert_eq!(
        retained_services.len(),
        1,
        "disconnect must retain previously known service"
    );
    assert_eq!(retained_services[0].name, "demo-web");
    assert_eq!(retained_services[0].condition, "stale");
    assert!(!retained_services[0].ready);

    let attn_ans = wait_for_watch(&mut attention_watch, |ans| {
        ans.value.as_array().is_some_and(|rows| !rows.is_empty())
    })
    .await;
    let attention_rows: Vec<AttentionRow> = serde_json::from_value(attn_ans.value).unwrap();
    assert!(
        attention_rows
            .iter()
            .any(|row| row.category == "coverage" && row.subject == "oci:docker")
    );

    watcher.shutdown().await;
}

#[tokio::test]
async fn rapid_events_coalesce_to_one_relist() {
    let server = MockOciServer::start(vec![]).await;
    let watcher = OciWatcher::spawn(
        "docker",
        OciEndpoint::Tcp(server.addr),
        "host",
        Kernel::new(),
        OciConfig::default(),
    );
    let count = || {
        server
            .state
            .request_log
            .lock()
            .unwrap()
            .iter()
            .filter(|s| *s == "/containers/json")
            .count()
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        while count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for _ in 0..4 {
        server
            .state
            .emit_event(r#"{"Type":"container","Action":"start"}"#);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(240)).await;
    assert_eq!(count(), 2);
    watcher.shutdown().await;
    server.disconnect().await;
}

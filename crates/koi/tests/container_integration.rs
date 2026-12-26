#![allow(clippy::unwrap_used)]

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use koi::certmesh::{CertmeshNode, FoundSpaceRequest};
use koi::kernel::Kernel;
use koi::kernel::grant::CallerContext;
use koi::network::dns::DnsZone;
use koi::network::udp::UdpHub;
use koi::surfaces::http::{self, HttpProviders};
use koi::surfaces::https::{HttpsInfoResponse, HttpsPondHandle, SystemTrustConfig};
use koi::workloads::{OciConfig, OciContainer, OciEndpoint, OciPort, OciWatcher};
use koi_roster::RosterMode;
use koi_wire::{
    ExposurePolicy, Lifetime, Locality, OfferSpec, QueryOutput, QueryRequest, ReadinessMode,
    ReplaceOffersRequest, ServiceRow, UdpBindingRow,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;

// ---------------------------------------------------------------------------
// Minimal Mock OCI Engine (for deterministic in-process container tests)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockOciState {
    containers: Arc<Mutex<Vec<OciContainer>>>,
    event_clients: Arc<Mutex<Vec<mpsc::UnboundedSender<String>>>>,
}

impl MockOciState {
    fn new(initial: Vec<OciContainer>) -> Self {
        Self {
            containers: Arc::new(Mutex::new(initial)),
            event_clients: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_containers(&self, next: Vec<OciContainer>) {
        *self.containers.lock().expect("containers lock") = next;
    }

    fn emit_event(&self, json_line: &str) {
        let mut clients = self.event_clients.lock().expect("clients lock");
        clients.retain(|tx| tx.send(format!("{json_line}\n")).is_ok());
    }
}

async fn handle_containers(State(state): State<MockOciState>) -> Json<Vec<OciContainer>> {
    Json(state.containers.lock().expect("containers lock").clone())
}

async fn handle_events(State(state): State<MockOciState>) -> Response {
    let (tx, rx) = mpsc::unbounded_channel::<String>();
    state.event_clients.lock().expect("clients lock").push(tx);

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

        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind mock oci");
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

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

struct BackendServer {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl BackendServer {
    async fn start(body: &'static str) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind backend");
        let addr = listener.local_addr().expect("backend addr");
        let (tx, rx) = oneshot::channel::<()>();
        let app = Router::new().route("/", get(move || async move { body }));
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        Self {
            addr,
            shutdown_tx: Some(tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP / TLS helpers
// ---------------------------------------------------------------------------

async fn http_request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.expect("connect http");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string());
    let payload = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Bytes::from(v.to_string())
        }
        None => Bytes::new(),
    };
    let req = builder.body(Full::new(payload)).expect("build request");
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let collected = resp.into_body().collect().await.expect("read body");
    (
        status,
        String::from_utf8_lossy(&collected.to_bytes()).into_owned(),
    )
}

async fn https_get(
    connect_addr: SocketAddr,
    sni_host: &str,
    path: &str,
    root_cert_pem: &str,
) -> String {
    let mut roots = RootCertStore::empty();
    let root_der =
        CertificateDer::from_pem_slice(root_cert_pem.as_bytes()).expect("parse web root PEM");
    roots.add(root_der).expect("add web root cert");

    let client_config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));

    let tcp = TcpStream::connect(connect_addr)
        .await
        .expect("connect tls front door");
    let sni = ServerName::try_from(sni_host.to_owned()).expect("valid SNI");
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .expect("TLS 1.3 handshake must succeed");
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );

    let req = format!("GET {path} HTTP/1.1\r\nHost: {sni_host}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes())
        .await
        .expect("write https req");
    tls.flush().await.expect("flush https req");

    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.expect("read https resp");
    String::from_utf8_lossy(&raw).into_owned()
}

fn make_container(id: &str, name: &str, public_port: u16, labels: &[(&str, &str)]) -> OciContainer {
    OciContainer {
        id: id.to_owned(),
        names: Some(vec![format!("/{name}")]),
        state: "running".to_owned(),
        ports: Some(vec![OciPort {
            ip: Some("0.0.0.0".to_owned()),
            private_port: 8080,
            public_port: Some(public_port),
            port_type: "tcp".to_owned(),
        }]),
        labels: Some(
            labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>(),
        ),
    }
}

async fn wait_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    pred()
}

// ---------------------------------------------------------------------------
// Test 1: Container endpoint route modes (`app.host.internal` vs `host.internal:port`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn container_https_subdomain_and_direct_port_route_modes() {
    let kernel = Kernel::new();
    let dns_zone = DnsZone::new("internal", Arc::clone(&kernel));
    let certmesh = CertmeshNode::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        "devbox".to_owned(),
        Arc::clone(&kernel),
        None,
    )
    .expect("start certmesh node");

    certmesh
        .found_space(FoundSpaceRequest {
            name: "home".to_owned(),
            suffix: "internal".to_owned(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .expect("found space");
    let root_pem = certmesh
        .web_root_pem()
        .expect("web root PEM available after founding");

    // Start two real local HTTP backends standing in for exposed container ports.
    let webapp_backend = BackendServer::start("hello-from-https-subdomain-container").await;
    let direct_backend = BackendServer::start("hello-from-direct-port-container").await;

    // Arm HttpsPondHandle on an ephemeral TLS 1.3 port.
    let https_pond = HttpsPondHandle::new();
    let dummy_op = BackendServer::start("koi-ui").await;
    https_pond.arm_with_trust(
        Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        Some(dummy_op.addr),
        None,
        Arc::clone(&certmesh),
        Arc::clone(&dns_zone),
        Arc::clone(&kernel),
        SystemTrustConfig::default(),
    );

    assert!(
        wait_until(Duration::from_secs(5), || https_pond.info().active).await,
        "TLS front door should activate once Certmesh space is founded"
    );

    // Start mock OCI Engine with two containers:
    //  1) `webapp`: default mode -> auto-projected as `https://webapp.devbox.internal`
    //  2) `rawapi`: `koi.route=port` -> advertised in catalog, kept at `devbox.internal:<port>`
    let mock_oci = MockOciServer::start(vec![
        make_container(
            "cont-webapp-001",
            "webapp",
            webapp_backend.addr.port(),
            &[("koi.announce", "webapp")],
        ),
        make_container(
            "cont-rawapi-002",
            "rawapi",
            direct_backend.addr.port(),
            &[("koi.announce", "rawapi"), ("koi.route", "port")],
        ),
    ])
    .await;

    let watcher = OciWatcher::spawn(
        "docker",
        OciEndpoint::Tcp(mock_oci.addr),
        "devbox",
        Arc::clone(&kernel),
        OciConfig {
            origin: "docker".to_owned(),
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(200),
            request_timeout: Duration::from_secs(2),
        },
    );

    // Wait for `webapp` HTTPS route AND both container services in Kernel.
    assert!(
        wait_until(Duration::from_secs(5), || {
            let info = https_pond.info();
            let has_webapp_route = info
                .routes
                .iter()
                .any(|r| r.fqdn == "webapp.devbox.internal");
            let svcs = kernel.store().services.snapshot();
            let has_rawapi_svc = svcs.rows.iter().any(|s| s.name == "rawapi");
            has_webapp_route && has_rawapi_svc
        })
        .await,
        "OCI watcher should project both containers and HttpsPondHandle should project webapp"
    );

    let info = https_pond.info();
    let tls_addr: SocketAddr = info
        .listen_addr
        .as_deref()
        .expect("listen_addr")
        .parse()
        .expect("parse listen_addr");

    // 1. Verify `webapp` is mapped as `webapp.devbox.internal` AND `rawapi` is NOT mapped on :443.
    let webapp_route = info
        .routes
        .iter()
        .find(|r| r.prefix == "webapp")
        .expect("webapp route present");
    assert_eq!(webapp_route.fqdn, "webapp.devbox.internal");
    assert_eq!(webapp_route.source, "offer:docker");
    assert!(
        !info.routes.iter().any(|r| r.prefix == "rawapi"),
        "koi.route=port container must NOT be proxied under rawapi.devbox.internal"
    );

    // 2. Verify DNS zone has BOTH `webapp.devbox.internal` AND `devbox.internal` (for host.internal:port).
    let dns_snap = kernel.store().dns_records.snapshot();
    let dns_rows = &dns_snap.rows;
    assert!(
        dns_rows.iter().any(|r| r.fqdn == "webapp.devbox.internal"),
        "webapp.devbox.internal must be in local DNS"
    );
    assert!(
        dns_rows.iter().any(|r| r.fqdn == "devbox.internal"),
        "devbox.internal must be in local DNS for host.internal:<port> direct access"
    );
    assert!(
        !dns_rows.iter().any(|r| r.fqdn == "rawapi.devbox.internal"),
        "rawapi.devbox.internal must NOT be added to DNS when koi.route=port"
    );

    // 3. Real TLS 1.3 HTTPS request to `webapp.devbox.internal` succeeds and serves container body!
    let resp = https_get(tls_addr, "webapp.devbox.internal", "/", &root_pem).await;
    assert!(
        resp.contains("200 OK") && resp.contains("hello-from-https-subdomain-container"),
        "unexpected HTTPS response for webapp.devbox.internal: {resp}"
    );

    // 4. Direct host.internal:<exposed_port> access to `rawapi` works using its published port!
    let offers_snap = kernel.store().offers.snapshot();
    let raw_offer = offers_snap
        .rows
        .iter()
        .find(|o| o.service_name == "rawapi")
        .expect("rawapi offer in kernel");
    assert_eq!(raw_offer.port, direct_backend.addr.port());
    assert_eq!(raw_offer.scheme, "direct");
    let (direct_status, direct_body) = http_request(
        SocketAddr::from(([127, 0, 0, 1], raw_offer.port)),
        Method::GET,
        "/",
        None,
    )
    .await;
    assert_eq!(direct_status, StatusCode::OK);
    assert_eq!(direct_body, "hello-from-direct-port-container");

    // 5. Stop both containers -> Koi immediately withdraws offers, HTTPS route, and subdomain DNS.
    mock_oci.state.set_containers(Vec::new());
    mock_oci
        .state
        .emit_event(r#"{"Type":"container","Action":"stop"}"#);

    assert!(
        wait_until(Duration::from_secs(5), || {
            let info = https_pond.info();
            let offers = kernel.store().offers.snapshot();
            !info.routes.iter().any(|r| r.prefix == "webapp")
                && !offers.rows.iter().any(|o| o.owner == "docker")
        })
        .await,
        "stopping containers must withdraw offers and HTTPS routes"
    );

    watcher.shutdown().await;
    https_pond.shutdown().await;
    mock_oci.shutdown().await;
    webapp_backend.shutdown().await;
    direct_backend.shutdown().await;
    dummy_op.shutdown().await;
    certmesh.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 2: Container -> Host Koi visibility, UDP streaming, self-registration & RBAC
// ---------------------------------------------------------------------------

#[tokio::test]
async fn container_host_koi_visibility_udp_stream_and_workload_isolation() {
    let kernel = Kernel::new();
    let dns_zone = DnsZone::new("internal", Arc::clone(&kernel));
    let udp_hub = UdpHub::new(Arc::clone(&kernel));
    let certmesh = CertmeshNode::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        "devbox".to_owned(),
        Arc::clone(&kernel),
        None,
    )
    .expect("start certmesh");
    certmesh
        .found_space(FoundSpaceRequest {
            name: "home".to_owned(),
            suffix: "internal".to_owned(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .expect("found space");

    let https_pond = HttpsPondHandle::new();
    let providers = HttpProviders {
        dns_zone: Some(Arc::clone(&dns_zone)),
        udp: Some(Arc::clone(&udp_hub)),
        certmesh: None,
        certmesh_node: Some(Arc::clone(&certmesh)),
        https_pond: Some(Arc::clone(&https_pond)),
    };

    // Bind a Workload-scoped listener (simulating a container-reachable Koi endpoint).
    let workload_server = http::bind_and_serve_with_providers(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::clone(&kernel),
        providers,
        CallerContext::workload("container-bridge", "container:", None),
    )
    .await
    .expect("bind workload server");

    https_pond.arm_with_trust(
        Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        Some(workload_server.addr),
        None,
        Arc::clone(&certmesh),
        Arc::clone(&dns_zone),
        Arc::clone(&kernel),
        SystemTrustConfig::default(),
    );
    assert!(wait_until(Duration::from_secs(5), || https_pond.info().active).await);

    // 1. Container sees host Koi via `/v1/status`.
    let (st_code, st_body) =
        http_request(workload_server.addr, Method::GET, "/v1/status", None).await;
    assert_eq!(st_code, StatusCode::OK);
    let st_json: Value = serde_json::from_str(&st_body).expect("status json");
    assert_eq!(st_json["api_version"], "v1");

    // 2. Container self-registers an endpoint via `PUT /v1/offers` (scoped to `container:`).
    let container_backend = BackendServer::start("hello-from-self-registered-container").await;
    let offer_req = ReplaceOffersRequest {
        owner: "container:worker".to_owned(),
        offers: vec![OfferSpec {
            stable_id: "worker-http".to_owned(),
            generation: "gen-1".to_owned(),
            service_name: "worker".to_owned(),
            kind: "_http._tcp".to_owned(),
            host: "devbox".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: container_backend.addr.port(),
            locality: Locality::Lan,
            network_scope: "lan".to_owned(),
            scheme: String::new(),
            project: "demo".to_owned(),
            exposure: ExposurePolicy::LanDiscoverable,
            lifetime: Lifetime::Session,
            lease_ttl_ms: None,
            readiness: ReadinessMode::Declared,
            origin: "docker".to_owned(),
        }],
    };
    let (put_code, _) = http_request(
        workload_server.addr,
        Method::PUT,
        "/v1/offers",
        Some(serde_json::to_value(&offer_req).expect("serialize offer")),
    )
    .await;
    assert_eq!(put_code, StatusCode::OK);

    // Verify the self-registered container offer auto-projected into `https://worker.devbox.internal`.
    assert!(
        wait_until(Duration::from_secs(5), || {
            https_pond
                .info()
                .routes
                .iter()
                .any(|r| r.fqdn == "worker.devbox.internal")
        })
        .await,
        "self-registered container offer should auto-project to worker.devbox.internal"
    );

    // 3. Container streams host UDP over HTTP SSE (`POST /v1/udp/listen`) & sends reply (`POST /v1/udp/send`).
    // Pick a free UDP port on loopback so we know the exact bind_addr to send through.
    let probe_sock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("probe udp port");
    let udp_port = probe_sock.local_addr().expect("probe addr").port();
    drop(probe_sock);

    let sse_stream = TcpStream::connect(workload_server.addr)
        .await
        .expect("connect sse");
    let io = TokioIo::new(sse_stream);
    let (mut sse_sender, sse_conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("sse handshake");
    tokio::spawn(async move {
        let _ = sse_conn.await;
    });

    let listen_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/udp/listen")
        .header("host", workload_server.addr.to_string())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            json!({ "bind_addr": "127.0.0.1", "port": udp_port }).to_string(),
        )))
        .expect("udp listen req");
    let sse_resp = sse_sender
        .send_request(listen_req)
        .await
        .expect("send udp listen");
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // Confirm Koi's FactStore immediately shows the active UDP binding with 1 subscriber.
    assert!(
        wait_until(Duration::from_secs(3), || {
            let snap = kernel.store().udp_bindings.snapshot();
            let rows: &[UdpBindingRow] = &snap.rows;
            rows.iter()
                .any(|b| b.port == udp_port && b.subscriber_count == 1)
        })
        .await,
        "udp_bindings table must show active host binding with subscriber_count == 1"
    );

    // External host/LAN peer sends a UDP datagram to the host binding.
    let external_peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind external peer");
    let external_addr = external_peer.local_addr().expect("external addr");
    external_peer
        .send_to(
            b"hello-container-via-koi-udp",
            SocketAddr::from(([127, 0, 0, 1], udp_port)),
        )
        .await
        .expect("send udp to koi");

    // Container reads the live SSE frame and verifies the exact base64 payload.
    let mut sse_body = sse_resp.into_body();
    let mut sse_acc = String::new();
    let received_json: Value = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let frame = sse_body
                .frame()
                .await
                .expect("stream still open")
                .expect("valid frame");
            if let Ok(bytes) = frame.into_data() {
                sse_acc.push_str(&String::from_utf8_lossy(&bytes));
                for line in sse_acc.lines() {
                    if let Some(raw) = line.strip_prefix("data:") {
                        let trimmed = raw.trim();
                        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                            return val;
                        }
                    }
                }
            }
        }
    })
    .await
    .expect("timed out waiting for SSE UDP datagram");

    assert_eq!(received_json["event"], "item");
    let b64 = received_json["data"]["payload_b64"]
        .as_str()
        .expect("payload_b64");
    let decoded = BASE64.decode(b64).expect("decode base64");
    assert_eq!(decoded, b"hello-container-via-koi-udp");

    // Container sends a UDP reply back out via host Koi's `POST /v1/udp/send`.
    let reply_b64 = BASE64.encode(b"pong-from-container-over-koi");
    let (send_code, _) = http_request(
        workload_server.addr,
        Method::POST,
        "/v1/udp/send",
        Some(json!({
            "bind_addr": "127.0.0.1",
            "port": udp_port,
            "target": external_addr.to_string(),
            "payload_b64": reply_b64
        })),
    )
    .await;
    assert_eq!(send_code, StatusCode::OK);

    let mut recv_buf = [0u8; 256];
    let (n, _) = tokio::time::timeout(
        Duration::from_secs(2),
        external_peer.recv_from(&mut recv_buf),
    )
    .await
    .expect("external peer recv timeout")
    .expect("external peer recv");
    assert_eq!(&recv_buf[..n], b"pong-from-container-over-koi");

    // Drop the container's SSE stream -> Koi immediately releases the OS UDP socket!
    drop(sse_body);
    drop(sse_sender);
    assert!(
        wait_until(Duration::from_secs(3), || udp_hub.active_binding_count()
            == 0)
        .await,
        "dropping last UDP subscriber must release OS socket immediately"
    );

    // 4. Security boundary: container `Role::Workload` cannot mutate Certmesh or operator DNS.
    let (cm_code, _) = http_request(
        workload_server.addr,
        Method::POST,
        "/v1/certmesh/invite",
        Some(json!({ "keeper_hints": [] })),
    )
    .await;
    assert_eq!(cm_code, StatusCode::FORBIDDEN);

    let (dns_code, _) = http_request(
        workload_server.addr,
        Method::PUT,
        "/v1/dns/records",
        Some(json!({ "name": "spoof.internal", "rtype": "A", "value": "1.2.3.4", "ttl_secs": 60 })),
    )
    .await;
    assert_eq!(dns_code, StatusCode::FORBIDDEN);

    // And cannot overwrite another owner's offers outside `container:` prefix!
    let bad_offer = ReplaceOffersRequest {
        owner: "docker".to_owned(),
        offers: Vec::new(),
    };
    let (bad_code, _) = http_request(
        workload_server.addr,
        Method::PUT,
        "/v1/offers",
        Some(serde_json::to_value(&bad_offer).expect("bad offer json")),
    )
    .await;
    assert_eq!(bad_code, StatusCode::FORBIDDEN);

    https_pond.shutdown().await;
    workload_server.shutdown().await;
    container_backend.shutdown().await;
    certmesh.shutdown().await;
}

#[tokio::test]
async fn container_bridge_allows_app_owners_and_blocks_reserved_owners() {
    let kernel = Kernel::new();
    let udp_hub = UdpHub::new(Arc::clone(&kernel));
    let providers = HttpProviders {
        dns_zone: None,
        udp: Some(Arc::clone(&udp_hub)),
        certmesh: None,
        certmesh_node: None,
        https_pond: None,
    };

    let bridge = http::bind_and_serve_with_providers(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::clone(&kernel),
        providers,
        CallerContext::container_bridge("container-bridge:docker0"),
    )
    .await
    .expect("bind container bridge");

    // 1. Any non-reserved app owner succeeds without requiring a hardcoded prefix.
    let app_offer = ReplaceOffersRequest {
        owner: "my-game-server".to_owned(),
        offers: vec![OfferSpec {
            stable_id: "lobby".to_owned(),
            generation: "v1".to_owned(),
            service_name: "lobby".to_owned(),
            kind: "_http._tcp".to_owned(),
            host: "stone".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: 19001,
            locality: Locality::Lan,
            network_scope: "lan".to_owned(),
            scheme: "direct".to_owned(),
            project: String::new(),
            exposure: ExposurePolicy::LanDiscoverable,
            lifetime: Lifetime::Session,
            lease_ttl_ms: None,
            readiness: ReadinessMode::Declared,
            origin: "app".to_owned(),
        }],
    };
    let (ok_code, _) = http_request(
        bridge.addr,
        Method::PUT,
        "/v1/offers",
        Some(serde_json::to_value(&app_offer).expect("app offer json")),
    )
    .await;
    assert_eq!(ok_code, StatusCode::OK);

    // 2. Reserved host owners (`docker`, `mdns`, `koi-routes`, `koi-door`) are strictly blocked.
    for reserved in ["docker", "mdns", "koi-routes", "koi-door"] {
        let spoof = ReplaceOffersRequest {
            owner: reserved.to_owned(),
            offers: Vec::new(),
        };
        let (code, _) = http_request(
            bridge.addr,
            Method::PUT,
            "/v1/offers",
            Some(serde_json::to_value(&spoof).expect("spoof json")),
        )
        .await;
        assert_eq!(
            code,
            StatusCode::FORBIDDEN,
            "container bridge must reject reserved owner `{reserved}`"
        );
    }

    // 3. Certmesh admin endpoints remain strictly forbidden.
    let (cm_code, _) = http_request(
        bridge.addr,
        Method::POST,
        "/v1/certmesh/invite",
        Some(json!({ "keeper_hints": [] })),
    )
    .await;
    assert_eq!(cm_code, StatusCode::FORBIDDEN);

    bridge.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 3: Live Real-Docker Container Integration Test (against running host Koi)
//
// Run explicitly on any host with Docker + live Koi (`127.0.0.1:5641`):
//   cargo test -p koi --test container_integration -- --ignored --nocapture
// ---------------------------------------------------------------------------

struct DockerGuard {
    names: Vec<String>,
}

impl DockerGuard {
    fn new() -> Self {
        Self { names: Vec::new() }
    }

    fn track(&mut self, name: impl Into<String>) {
        self.names.push(name.into());
    }
}

impl Drop for DockerGuard {
    fn drop(&mut self) {
        for name in &self.names {
            let _ = Command::new("docker").args(["rm", "-f", name]).output();
        }
    }
}

fn run_docker(args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("failed to execute `docker` CLI");
    assert!(
        out.status.success(),
        "docker {:?} failed (code {:?}):\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live Docker daemon and running host Koi on 127.0.0.1:5641"]
async fn live_docker_container_sees_host_koi_streams_udp_and_routes_both_modes() {
    let host_koi = SocketAddr::from(([127, 0, 0, 1], 5641));
    let mut guard = DockerGuard::new();

    // 0. Sanity-check live host Koi & active Certmesh space.
    let (info_code, info_body) =
        http_request(host_koi, Method::GET, "/v1/certmesh/https-info", None).await;
    assert_eq!(info_code, StatusCode::OK);
    let info: HttpsInfoResponse = serde_json::from_str(&info_body).expect("parse https-info");
    assert!(
        info.active,
        "live host Koi must have an active Certmesh space for HTTPS subdomain routing tests"
    );
    let suffix = info.suffix.clone().expect("active suffix");
    let host_label = info
        .machine_name
        .as_deref()
        .expect("machine_name")
        .trim()
        .to_ascii_lowercase();
    let tls_port = info
        .listen_addr
        .as_deref()
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .map(|a| a.port())
        .unwrap_or(443);

    let (pem_code, web_root_pem) =
        http_request(host_koi, Method::GET, "/v1/certmesh/web-root", None).await;
    assert_eq!(pem_code, StatusCode::OK);

    // Docker Desktop proxies to loopback. The installed operator listener must
    // reject a bridge Host header. Exercise the checkout's actual Workload API
    // on an ephemeral loopback port, leaving the installed mesh in charge of OCI.
    #[cfg(any(windows, target_os = "macos"))]
    let desktop = {
        let kernel = Kernel::new();
        let providers = HttpProviders {
            udp: Some(UdpHub::new(kernel.clone())),
            ..Default::default()
        };
        http::bind_and_serve_with_providers(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            kernel,
            providers,
            CallerContext::container_bridge("desktop-test"),
        )
        .await
        .expect("desktop workload listener")
    };
    #[cfg(any(windows, target_os = "macos"))]
    let workload = desktop.addr;
    #[cfg(not(any(windows, target_os = "macos")))]
    let workload = host_koi;
    let bridge_url = format!("http://host.docker.internal:{}", workload.port());
    // 1. Reach the workload API from a real bridge container.
    let container_status = run_docker(&[
        "run",
        "--rm",
        "--add-host=host.docker.internal:host-gateway",
        "curlimages/curl:latest",
        "-s",
        "-m",
        "5",
        &format!("{bridge_url}/v1/status"),
    ]);
    let status_val: Value =
        serde_json::from_str(&container_status).expect("container received valid Koi status JSON");
    assert_eq!(status_val["api_version"], "v1");
    println!(
        "[OK] 1. Bridge container reached host Koi: version={} machines={} services={}",
        status_val["version"], status_val["counts"]["machines"], status_val["counts"]["services"]
    );

    // 2. Bridge container streams real host UDP via `/v1/udp/listen` SSE and replies via `/v1/udp/send`!
    let udp_port: u16 = 19455;
    let host_peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind host udp peer");
    let host_peer_addr = host_peer.local_addr().expect("host peer addr");

    let udp_container = "koi-live-it-udp";
    guard.track(udp_container);
    let reply_b64 = BASE64.encode(b"pong-from-live-docker-container");
    let container_udp_cmd = format!(
        r#"curl -s -N -m 12 -X POST {bridge_url}/v1/udp/listen \
          -H "Content-Type: application/json" \
          -d '{{"bind_addr":"127.0.0.1","port":{udp_port}}}' | while IFS= read -r line; do
            case "$line" in
              data:*)
                echo "$line"
                curl -s -X POST {bridge_url}/v1/udp/send \
                  -H "Content-Type: application/json" \
                  -d '{{"bind_addr":"127.0.0.1","port":{udp_port},"target":"{host_peer_addr}","payload_b64":"{reply_b64}"}}' >/dev/null
                exit 0
                ;;
            esac
          done"#
    );

    let udp_child = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--name",
            udp_container,
            "--add-host=host.docker.internal:host-gateway",
            "curlimages/curl:latest",
            "sh",
            "-c",
            &container_udp_cmd,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn udp streaming container");

    let mut binding_ready = false;
    for _ in 0..40 {
        let (_, qbody) = http_request(
            workload,
            Method::POST,
            "/v1/query",
            Some(json!({ "source": "udp_bindings", "output": "rows", "query": {} })),
        )
        .await;
        if let Ok(v) = serde_json::from_str::<Value>(&qbody)
            && v["value"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|b| b["port"] == udp_port))
        {
            binding_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        binding_ready,
        "container's POST /v1/udp/listen did not open host UDP port {udp_port}"
    );

    // Host sends a real UDP datagram to 127.0.0.1:19455.
    host_peer
        .send_to(
            b"ping-from-host-to-docker",
            SocketAddr::from(([127, 0, 0, 1], udp_port)),
        )
        .await
        .expect("send host udp ping");

    // Host receives the container's UDP reply sent via `POST /v1/udp/send`!
    let mut rbuf = [0u8; 256];
    let (rn, _) = tokio::time::timeout(Duration::from_secs(6), host_peer.recv_from(&mut rbuf))
        .await
        .expect("timed out waiting for container UDP reply")
        .expect("recv container UDP reply");
    assert_eq!(&rbuf[..rn], b"pong-from-live-docker-container");

    // Verify the container's stdout received the exact base64 of `"ping-from-host-to-docker"`.
    let udp_out = tokio::task::spawn_blocking(move || udp_child.wait_with_output())
        .await
        .expect("join docker udp wait")
        .expect("docker udp output");
    let container_stdout = String::from_utf8_lossy(&udp_out.stdout);
    let expected_ping_b64 = BASE64.encode(b"ping-from-host-to-docker");
    assert!(
        container_stdout.contains(&expected_ping_b64),
        "container SSE output did not contain expected UDP payload b64 `{expected_ping_b64}`: {container_stdout}"
    );
    println!("[OK] 2. Bridge container streamed host UDP over SSE and replied via /v1/udp/send!");

    #[cfg(any(windows, target_os = "macos"))]
    desktop.shutdown().await;

    // 3. Real container Mode A (`app.<host>.<suffix>` HTTPS) + Mode B (`<host>.<suffix>:<port>` direct)!
    let web_name = "koi-live-it-web";
    let direct_name = "koi-live-it-direct";
    guard.track(web_name);
    guard.track(direct_name);

    run_docker(&[
        "run",
        "-d",
        "--rm",
        "--name",
        web_name,
        "-p",
        "18092:8080",
        "--label",
        "koi.announce=itweb",
        "--label",
        "koi.type=_http._tcp",
        "busybox:latest",
        "sh",
        "-c",
        r#"mkdir -p /www && echo "live-https-subdomain-ok" > /www/index.html && exec httpd -f -p 8080 -h /www"#,
    ]);

    run_docker(&[
        "run",
        "-d",
        "--rm",
        "--name",
        direct_name,
        "-p",
        "18093:8080",
        "--label",
        "koi.announce=itdirect",
        "--label",
        "koi.route=port",
        "busybox:latest",
        "sh",
        "-c",
        r#"mkdir -p /www && echo "live-direct-port-ok" > /www/index.html && exec httpd -f -p 8080 -h /www"#,
    ]);

    let expected_web_fqdn = format!("itweb.{host_label}.{suffix}");
    let expected_direct_fqdn = format!("itdirect.{host_label}.{suffix}");
    let host_fqdn = format!("{host_label}.{suffix}");

    let mut routes_ok = false;
    for _ in 0..40 {
        let (_, hbody) = http_request(host_koi, Method::GET, "/v1/certmesh/https-info", None).await;
        let (_, qbody) = http_request(
            host_koi,
            Method::POST,
            "/v1/query",
            Some(json!({ "source": "services", "output": "rows", "query": {} })),
        )
        .await;
        let hinfo: HttpsInfoResponse = serde_json::from_str(&hbody).expect("https-info");
        let qval: Value = serde_json::from_str(&qbody).expect("services query");
        let has_web_route = hinfo.routes.iter().any(|r| r.fqdn == expected_web_fqdn);
        let has_direct_svc = qval["value"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| s["name"] == "itdirect"));
        if has_web_route && has_direct_svc {
            assert!(
                !hinfo.routes.iter().any(|r| r.fqdn == expected_direct_fqdn),
                "koi.route=port container must NOT appear as an HTTPS subdomain route"
            );
            routes_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        routes_ok,
        "host Koi did not auto-project {expected_web_fqdn} + itdirect service"
    );

    // Verify OS DNS resolves `itweb.<host>.<suffix>` AND TLS 1.3 serves exact body!
    let resolved_web: Vec<SocketAddr> =
        tokio::net::lookup_host((expected_web_fqdn.as_str(), tls_port))
            .await
            .expect("OS DNS must resolve itweb.<host>.<suffix>")
            .collect();
    assert!(!resolved_web.is_empty());
    let https_resp = https_get(resolved_web[0], &expected_web_fqdn, "/", &web_root_pem).await;
    assert!(
        https_resp.contains("200 OK") && https_resp.contains("live-https-subdomain-ok"),
        "unexpected TLS 1.3 response from {expected_web_fqdn}: {https_resp}"
    );
    println!(
        "[OK] 3. Live HTTPS subdomain https://{expected_web_fqdn} resolved & served TLS 1.3 200 OK!"
    );

    // Verify OS DNS resolves `<host>.<suffix>:18093` and serves `itdirect` directly!
    let resolved_host: Vec<SocketAddr> = tokio::net::lookup_host((host_fqdn.as_str(), 18093u16))
        .await
        .expect("OS DNS must resolve <host>.<suffix>")
        .collect();
    assert!(!resolved_host.is_empty());
    let (d_code, d_body) = http_request(resolved_host[0], Method::GET, "/", None).await;
    assert_eq!(d_code, StatusCode::OK);
    assert_eq!(d_body.trim(), "live-direct-port-ok");
    println!(
        "[OK] 4. Live direct-port mode http://{host_fqdn}:18093 resolved & served 200 OK (no :443 route)!"
    );

    // 5. Stop both containers and verify Koi withdraws their routes & offers cleanly!
    run_docker(&["rm", "-f", web_name, direct_name]);
    let mut withdrawn = false;
    for _ in 0..30 {
        let (_, hbody) = http_request(host_koi, Method::GET, "/v1/certmesh/https-info", None).await;
        let hinfo: HttpsInfoResponse = serde_json::from_str(&hbody).expect("https-info");
        if !hinfo.routes.iter().any(|r| r.fqdn == expected_web_fqdn) {
            withdrawn = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        withdrawn,
        "stopping containers must withdraw {expected_web_fqdn}"
    );
    println!("[OK] 5. Stopping containers withdrew offers and HTTPS routes cleanly!");
}

// Keep unused-import lints happy if ServiceRow / QueryOutput / QueryRequest are referenced cleanly.
#[allow(dead_code)]
fn _type_anchor(_: ServiceRow, _: QueryOutput, _: QueryRequest) {}

//! Automated disconnected-LAN operational independence verification (loopback integration).
//!
//! Exercises the automatable portion of Koi's 12-step offline lifecycle using two
//! independent daemons (`lab-keeper` and `lab-worker`) with isolated temporary
//! `StateDir`s, loopback TCP/DNS/TLS 1.3 networking, real ML-DSA-65 Certmesh links,
//! live `HealthProber`, and zero external dependencies (no internet, cloud, public
//! DNS, public CA, Docker, Kubernetes, or host OS modifications).
//!
//! Scope note: this is a **loopback integration** verification, not a physical
//! multi-machine or OS-trust-store verification. See
//! `docs/analysis/2026-12-21-operational-integrity/README.md` for the companion
//! physical-machine verification procedure covering OS services, firewalls, and
//! machine-wide uninstall.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::{Router, routing::get};
use koi::certmesh::node::CertmeshNode;
use koi::certmesh::transport::DialOutcome;
use koi::certmesh::{AdmitBatchRequest, FoundSpaceRequest, JoinSpaceRequest, LinkState};
use koi::kernel::Kernel;
use koi::kernel::grant::CallerContext;
use koi::kernel::persist::StateDir;
use koi::network::dns::DnsZone;
use koi::network::health::{HealthConfig, HealthProber};
use koi::platform::common::{splice_managed_hosts_block, strip_managed_hosts_block};
use koi::surfaces::http::{self, BoundServer, HttpProviders};
use koi::surfaces::https::{HttpsPondHandle, IngressRouteRow, IngressRouteSpec, SystemTrustConfig};
use koi_roster::RosterMode;
use koi_wire::KoiClient;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

struct NodeStack {
    kernel: Arc<Kernel>,
    certmesh: Arc<CertmeshNode>,
    https_pond: Arc<HttpsPondHandle>,
    prober: HealthProber,
    http_server: BoundServer,
    client: KoiClient,
}

impl NodeStack {
    async fn boot(name: &str, state_dir: Arc<StateDir>) -> Self {
        let kernel = Kernel::new();
        kernel.attach_state_dir(Arc::clone(&state_dir)).unwrap();
        let dns_zone = DnsZone::new("internal", Arc::clone(&kernel));
        dns_zone.attach_state_dir(Arc::clone(&state_dir)).unwrap();

        let certmesh = CertmeshNode::start(
            loopback_ephemeral(),
            name,
            Arc::clone(&kernel),
            Some(Arc::clone(&state_dir)),
        )
        .expect("start CertmeshNode");

        let https_pond = HttpsPondHandle::new();
        https_pond
            .attach_state_dir(Arc::clone(&state_dir))
            .expect("attach routes state dir");

        let http_server = http::bind_and_serve_with_providers(
            loopback_ephemeral(),
            Arc::clone(&kernel),
            HttpProviders {
                dns_zone: Some(Arc::clone(&dns_zone)),
                certmesh_node: Some(Arc::clone(&certmesh)),
                https_pond: Some(Arc::clone(&https_pond)),
                ..HttpProviders::default()
            },
            CallerContext::local_operator(),
        )
        .await
        .expect("bind operator HTTP API");

        https_pond.arm_with_trust(
            Some(loopback_ephemeral()),
            Some(http_server.addr),
            None,
            Arc::clone(&certmesh),
            Arc::clone(&dns_zone),
            Arc::clone(&kernel),
            SystemTrustConfig::default(),
        );

        let prober = HealthProber::spawn(
            Arc::clone(&kernel),
            HealthConfig {
                interval: Duration::from_millis(80),
                timeout: Duration::from_millis(300),
                evidence_ttl: Duration::from_millis(450),
            },
        );

        let client = KoiClient::new(format!("http://{}", http_server.addr));
        Self {
            kernel,
            certmesh,
            https_pond,
            prober,
            http_server,
            client,
        }
    }

    async fn shutdown(self) {
        self.prober.shutdown().await;
        self.https_pond.shutdown().await;
        self.certmesh.shutdown().await;
        self.http_server.shutdown().await;
    }
}

struct LocalApp {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl LocalApp {
    async fn start(bind: SocketAddr, path: &'static str, body: &'static str) -> Self {
        let listener = TcpListener::bind(bind).await.expect("bind local app");
        let addr = listener.local_addr().expect("local app addr");
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let app = Router::new().route(path, get(move || async move { body }));
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        Self { addr, stop, task }
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

async fn https_get_with_web_root(
    web_root_pem: &str,
    tls_addr: SocketAddr,
    fqdn: &str,
    path: &str,
) -> String {
    let mut roots = RootCertStore::empty();
    let root_der =
        CertificateDer::from_pem_slice(web_root_pem.as_bytes()).expect("parse web root PEM");
    roots.add(root_der).expect("add web root to empty store");
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cfg));

    let tcp = TcpStream::connect(tls_addr)
        .await
        .expect("connect TLS front-door");
    let server_name = ServerName::try_from(fqdn.to_owned()).expect("valid SNI");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("TLS 1.3 handshake verified solely against local Web Root CA");

    let req = format!("GET {path} HTTP/1.1\r\nHost: {fqdn}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.expect("write request");
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.expect("read response");
    String::from_utf8_lossy(&buf).into_owned()
}

async fn wait_for_route(
    https_pond: &HttpsPondHandle,
    prefix: &str,
    expected_upstream: Option<&str>,
) -> (SocketAddr, IngressRouteRow) {
    for _ in 0..80 {
        let info = https_pond.info();
        if info.active
            && let Some(listen) = info.listen_addr.as_deref()
            && let Ok(tls_addr) = listen.parse::<SocketAddr>()
            && let Some(row) = info
                .routes
                .into_iter()
                .find(|r| r.prefix == prefix && expected_upstream.is_none_or(|u| r.upstream == u))
        {
            return (tls_addr, row);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for active TLS route `{prefix}`");
}

async fn wait_for_explain(
    client: &KoiClient,
    target: &str,
    predicate: impl Fn(&koi_wire::Explanation) -> bool,
) -> koi_wire::Explanation {
    let mut last = None;
    for _ in 0..80 {
        let exp = client.explain(target).await.expect("explain");
        if predicate(&exp) {
            return exp;
        }
        last = Some(exp);
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    panic!("timed out waiting for explain `{target}` condition; last={last:?}");
}

#[tokio::test]
async fn disconnected_local_network_full_lifecycle_loopback() {
    // 1. Provision two independent machines with isolated durable StateDirs.
    let tmp_keeper = TempDir::new().unwrap();
    let tmp_worker = TempDir::new().unwrap();
    let dir_keeper = Arc::new(StateDir::open(tmp_keeper.path()).unwrap());
    let dir_worker = Arc::new(StateDir::open(tmp_worker.path()).unwrap());

    let mut keeper = NodeStack::boot("lab-keeper", Arc::clone(&dir_keeper)).await;
    let mut worker = NodeStack::boot("lab-worker", Arc::clone(&dir_worker)).await;

    // 2. Establish a private space on lab-keeper (offline, zero external CA/DNS).
    keeper
        .certmesh
        .found_space(FoundSpaceRequest {
            name: "offline-lab".into(),
            suffix: "internal".into(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: Some("lab-keeper".into()),
        })
        .expect("found offline space");

    let web_root_pem = keeper
        .certmesh
        .web_root_pem()
        .expect("local name-constrained Web Root CA minted");

    // 3. Join lab-worker to lab-keeper over loopback ML-DSA-65 peer link.
    let invite = keeper
        .certmesh
        .open_invite(Vec::new())
        .expect("open invite");
    worker
        .certmesh
        .join_and_knock(JoinSpaceRequest {
            join_string: invite.join_string,
            machine_name: Some("lab-worker".into()),
            address_hint: None,
        })
        .await
        .expect("worker knock");

    // Wait for pending knock to appear on keeper, then admit.
    let mut req_id = None;
    for _ in 0..40 {
        let knocks = keeper.kernel.store().knocks.snapshot();
        if let Some(k) = knocks.rows.first() {
            req_id = Some(k.request_id.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let req_id = req_id.expect("pending knock on keeper");
    keeper
        .certmesh
        .admit_batch(AdmitBatchRequest {
            request_ids: vec![req_id],
        })
        .expect("admit worker");

    assert_eq!(
        worker
            .certmesh
            .sync_with_peer(keeper.certmesh.peer_addr())
            .await
            .expect("sync worker with keeper"),
        DialOutcome::Joined
    );
    assert_eq!(
        worker.certmesh.link_state(&keeper.certmesh.local_key_id()),
        Some(LinkState::Joined)
    );

    // 4. Publish a local HTTP application (app-v1) on lab-worker through Koi.
    let app_v1 = LocalApp::start(loopback_ephemeral(), "/health", "app-v1-ok").await;
    let v1_upstream = app_v1.addr.to_string();
    worker
        .https_pond
        .put_route(IngressRouteSpec {
            prefix: "demo".into(),
            upstream: v1_upstream.clone(),
            path: "/health".into(),
            loopback_only: false,
        })
        .expect("map demo route");

    let (worker_tls_addr, route_v1) =
        wait_for_route(&worker.https_pond, "demo", Some(&v1_upstream)).await;
    let ep_v1 = route_v1
        .endpoint_id
        .clone()
        .expect("authoritative endpoint_id on operator route");
    assert_eq!(route_v1.fqdn, "demo.lab-worker.internal");

    wait_for_explain(&worker.client, &ep_v1, |e| e.verdict.starts_with("Ready")).await;

    // 5. Verify local DNS resolution (zero public DNS) and trusted HTTPS 1.3 from
    //    lab-keeper verified ONLY against the local space Web Root CA.
    let dns_rows = worker.kernel.store().dns_records.snapshot();
    assert!(
        dns_rows
            .rows
            .iter()
            .any(|r| r.fqdn == "demo.lab-worker.internal" && r.rtype == "A"),
        "expected local DNS A record for demo.lab-worker.internal"
    );
    let resp_v1 =
        https_get_with_web_root(&web_root_pem, worker_tls_addr, &route_v1.fqdn, "/health").await;
    assert!(
        resp_v1.contains("200 OK") && resp_v1.contains("app-v1-ok"),
        "unexpected v1 HTTPS response: {resp_v1}"
    );

    // 6. Restart BOTH participants from the same durable StateDirs.
    keeper.shutdown().await;
    worker.shutdown().await;

    keeper = NodeStack::boot("lab-keeper", Arc::clone(&dir_keeper)).await;
    worker = NodeStack::boot("lab-worker", Arc::clone(&dir_worker)).await;

    // Re-establish peer link after restart (ephemeral loopback port changed on keeper).
    assert_eq!(
        worker
            .certmesh
            .sync_with_peer(keeper.certmesh.peer_addr())
            .await
            .expect("re-sync after restart"),
        DialOutcome::Joined
    );
    let restarted_root = keeper
        .certmesh
        .web_root_pem()
        .expect("Web Root CA persisted across restart");
    assert_eq!(restarted_root, web_root_pem);

    let (worker_tls_after_restart, route_after_restart) =
        wait_for_route(&worker.https_pond, "demo", Some(&v1_upstream)).await;
    wait_for_explain(&worker.client, &ep_v1, |e| e.verdict.starts_with("Ready")).await;
    let resp_after_restart = https_get_with_web_root(
        &restarted_root,
        worker_tls_after_restart,
        &route_after_restart.fqdn,
        "/health",
    )
    .await;
    assert!(
        resp_after_restart.contains("200 OK") && resp_after_restart.contains("app-v1-ok"),
        "persisted route must serve HTTPS after dual restart: {resp_after_restart}"
    );

    // 7. Replace the application (app-v1 -> app-v2 on a new port and health path).
    let app_v2 = LocalApp::start(loopback_ephemeral(), "/ready", "app-v2-ok").await;
    let v2_addr = app_v2.addr;
    let v2_upstream = v2_addr.to_string();
    app_v1.stop().await;

    let updated = worker
        .https_pond
        .put_route(IngressRouteSpec {
            prefix: "demo".into(),
            upstream: v2_upstream.clone(),
            path: "/ready".into(),
            loopback_only: false,
        })
        .expect("replace demo route with app-v2");
    let ep_v2 = updated.endpoint_id.clone().expect("v2 endpoint_id");
    assert_ne!(ep_v2, ep_v1);

    let (worker_tls_v2, route_v2) =
        wait_for_route(&worker.https_pond, "demo", Some(&v2_upstream)).await;
    wait_for_explain(&worker.client, &ep_v2, |e| e.verdict.starts_with("Ready")).await;
    let resp_v2 =
        https_get_with_web_root(&restarted_root, worker_tls_v2, &route_v2.fqdn, "/ready").await;
    assert!(
        resp_v2.contains("200 OK") && resp_v2.contains("app-v2-ok"),
        "replaced app must serve v2 body: {resp_v2}"
    );

    // 8 & 9. Interrupt connectivity (stop backend + stop worker daemon), observe accurate
    //        failure diagnostics, then restore both and verify full recovery.
    app_v2.stop().await;
    let failed_exp = wait_for_explain(&worker.client, &ep_v2, |e| {
        e.verdict.starts_with("Not ready") && e.verdict.contains("not_responding")
    })
    .await;
    assert_eq!(failed_exp.target, ep_v2);

    // Bounce worker daemon while backend is restored on the same port.
    worker.shutdown().await;
    let app_v2_restored = LocalApp::start(v2_addr, "/ready", "app-v2-recovered").await;
    worker = NodeStack::boot("lab-worker", Arc::clone(&dir_worker)).await;
    assert_eq!(
        worker
            .certmesh
            .sync_with_peer(keeper.certmesh.peer_addr())
            .await
            .expect("reconnect after interruption"),
        DialOutcome::Joined
    );
    let (worker_tls_recovered, route_recovered) =
        wait_for_route(&worker.https_pond, "demo", Some(&v2_upstream)).await;
    wait_for_explain(&worker.client, &ep_v2, |e| e.verdict.starts_with("Ready")).await;
    let resp_recovered = https_get_with_web_root(
        &restarted_root,
        worker_tls_recovered,
        &route_recovered.fqdn,
        "/ready",
    )
    .await;
    assert!(
        resp_recovered.contains("200 OK") && resp_recovered.contains("app-v2-recovered"),
        "expected recovered HTTPS response: {resp_recovered}"
    );

    // 10 & 11. Explicitly remove the mapping and verify removal survives restart.
    assert!(worker.https_pond.remove_route("demo").expect("unmap demo"));
    worker.shutdown().await;
    worker = NodeStack::boot("lab-worker", Arc::clone(&dir_worker)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        worker.https_pond.operator_route_entries().is_empty(),
        "removed route must stay removed after restart"
    );
    assert!(
        !worker
            .https_pond
            .info()
            .routes
            .iter()
            .any(|r| r.prefix == "demo"),
        "removed route must not reappear in active TLS routes after restart"
    );

    // 12 (automatable slice): Verify fenced hosts cleanup preserves unrelated user entries
    //     on an isolated hosts buffer (never mutating the dev host!).
    let unrelated = "127.0.0.1 localhost\n10.0.0.5 my-nas.home\n";
    let with_koi = splice_managed_hosts_block(
        unrelated,
        "internal",
        &[(
            "demo.lab-worker.internal".to_owned(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )],
    );
    assert!(with_koi.contains("demo.lab-worker.internal"));
    assert!(with_koi.contains("10.0.0.5 my-nas.home"));

    let cleaned = strip_managed_hosts_block(&with_koi, "internal");
    assert!(!cleaned.contains("demo.lab-worker.internal"));
    assert!(cleaned.contains("127.0.0.1 localhost"));
    assert!(cleaned.contains("10.0.0.5 my-nas.home"));

    app_v2_restored.stop().await;
    worker.shutdown().await;
    keeper.shutdown().await;
}

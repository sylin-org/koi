//! Real two-daemon Certmesh integration test exercising live `CertmeshNode`:
//! founding, durable StateDir journal, `koi-join:v1:` invite, automatic TCP
//! knock, batch admission, ML-DSA-65 mutual-auth `Joined` links, name-constrained
//! HTTPS/TLS leaf issuance, member removal, and clean shutdown.

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::{Router, routing::get};
use koi::certmesh::node::CertmeshNode;
use koi::certmesh::transport::DialOutcome;
use koi::certmesh::{
    AdmitBatchRequest, FoundSpaceRequest, JoinSpaceRequest, LinkState, OnboardingPolicy,
    RemoveMemberRequest,
};
use koi::kernel::Kernel;
use koi::kernel::grant::CallerContext;
use koi::kernel::persist::StateDir;
use koi::network::dns::DnsZone;
use koi::network::tls_front::TlsFrontDoor;
use koi::platform::network_posture::OnboardingMode;
use koi::surfaces::http::{self, HttpProviders};
use koi::surfaces::https::{HttpsPondHandle, IngressRouteSpec};
use koi_roster::{JoinString, RosterMode};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

const LEAF_VALIDITY_DAYS: u32 = 30;
const HTTPS_BODY: &str = "nas-mesh-ok";

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[tokio::test]
async fn two_nodes_found_invite_knock_admit_link_https_and_remove() {
    // 1. Start CertmeshNode A ("founder") and CertmeshNode B ("nas") on 127.0.0.1:0 with separate StateDirs.
    let tmp_a = TempDir::new().expect("tempdir A");
    let tmp_b = TempDir::new().expect("tempdir B");
    let dir_a = Arc::new(StateDir::open(tmp_a.path()).expect("open StateDir A"));
    let dir_b = Arc::new(StateDir::open(tmp_b.path()).expect("open StateDir B"));

    let kernel_a = Kernel::new();
    let kernel_b = Kernel::new();

    let node_a = CertmeshNode::start(
        loopback_ephemeral(),
        "founder",
        kernel_a.clone(),
        Some(dir_a.clone()),
    )
    .expect("start node A");
    let node_b = CertmeshNode::start(loopback_ephemeral(), "nas", kernel_b.clone(), Some(dir_b))
        .expect("start node B");

    let a_key_id = node_a.local_key_id();
    let b_key_id = node_b.local_key_id();
    assert_ne!(a_key_id, b_key_id);

    // 2. A calls found_space("Home Lab", "home.internal") -> web_root_pem().is_some() & machines has 1 row.
    let founded = node_a
        .found_space(FoundSpaceRequest {
            name: "Home Lab".to_owned(),
            suffix: "home.internal".to_owned(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .expect("found space on A");
    assert_eq!(founded.epoch, 0);
    assert_eq!(founded.number, 1);

    let root_pem = node_a
        .web_root_pem()
        .expect("founded space must have web root PEM");
    assert!(root_pem.contains("BEGIN CERTIFICATE"));

    let machines_a = kernel_a.store().machines.snapshot();
    assert_eq!(machines_a.rows.len(), 1);
    assert_eq!(machines_a.rows[0].name, "founder");
    assert!(machines_a.rows[0].is_local);

    // 3. A calls open_invite(vec![]) -> koi-join:v1:... carrying A's real TCP peer_addr().
    let invite = node_a.open_invite(Vec::new()).expect("open invite on A");
    assert!(invite.join_string.starts_with("koi-join:v1:"));
    let decoded_join = JoinString::decode(&invite.join_string).expect("decode join string");
    assert!(
        decoded_join
            .keeper_hints
            .iter()
            .any(|hint| hint.0 == node_a.peer_addr().to_string()),
        "join string must carry A's real TCP peer_addr"
    );

    // 4. B calls join_and_knock(join_string) -> B automatically knocks A over real TCP ->
    //    A's Kernel knocks table immediately shows "nas" with evidence_kind == "invite".
    let joined = node_b
        .join_and_knock(JoinSpaceRequest {
            join_string: invite.join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
        .expect("join and knock on B");
    assert_eq!(joined.machine_key_id, b_key_id.0);

    let knocks_a = kernel_a.store().knocks.snapshot();
    assert_eq!(knocks_a.rows.len(), 1);
    assert_eq!(knocks_a.rows[0].request_id, joined.request.request_id);
    assert_eq!(knocks_a.rows[0].requested_name, "nas");
    assert_eq!(knocks_a.rows[0].machine_key_id, b_key_id.0);
    assert_eq!(knocks_a.rows[0].evidence_kind, "invite");

    // 5. A calls admit_batch([request_id]) -> B calls sync_with_peer(A.peer_addr()) ->
    //    BOTH A and B reach LinkState::Joined (address_proven = true) over real ML-DSA-65 TCP.
    let admitted = node_a
        .admit_batch(AdmitBatchRequest {
            request_ids: vec![joined.request.request_id.clone()],
        })
        .expect("admit batch on A");
    assert_eq!(admitted.admitted, 1);
    assert_eq!(admitted.number, 2);
    assert_eq!(kernel_a.store().machines.snapshot().rows.len(), 2);
    assert!(kernel_a.store().knocks.snapshot().rows.is_empty());

    let sync_outcome = node_b
        .sync_with_peer(node_a.peer_addr())
        .await
        .expect("sync B with A");
    assert_eq!(sync_outcome, DialOutcome::Joined);

    assert_eq!(node_a.link_state(&b_key_id), Some(LinkState::Joined));
    assert_eq!(node_b.link_state(&a_key_id), Some(LinkState::Joined));

    let links_a = kernel_a.store().links.snapshot();
    assert_eq!(links_a.rows.len(), 1);
    assert_eq!(links_a.rows[0].peer_key_id, b_key_id.0);
    assert_eq!(links_a.rows[0].state, "joined");
    assert!(links_a.rows[0].address_proven);

    let links_b = kernel_b.store().links.snapshot();
    assert_eq!(links_b.rows.len(), 1);
    assert_eq!(links_b.rows[0].peer_key_id, a_key_id.0);
    assert_eq!(links_b.rows[0].state, "joined");
    assert!(links_b.rows[0].address_proven);

    // 6. A issues a real leaf cert for app.nas.home.internal via issue_member_leaf and verifies live HTTPS.
    let leaf = node_a
        .issue_member_leaf(
            "nas",
            &["app.nas.home.internal".to_owned()],
            LEAF_VALIDITY_DAYS,
        )
        .expect("issue leaf cert for nas");
    assert_eq!(leaf.dns_names, vec!["app.nas.home.internal"]);
    assert!(
        node_a
            .issue_member_leaf(
                "nas",
                &["evil.founder.home.internal".to_owned()],
                LEAF_VALIDITY_DAYS,
            )
            .is_err(),
        "name constraint must reject sibling machine DNS name"
    );

    let backend_listener = TcpListener::bind(loopback_ephemeral())
        .await
        .expect("bind https backend");
    let backend_addr = backend_listener.local_addr().expect("backend addr");
    let (backend_tx, backend_rx) = oneshot::channel::<()>();
    let backend_task = tokio::spawn(async move {
        let app = Router::new().route("/", get(|| async { HTTPS_BODY }));
        let _ = axum::serve(backend_listener, app)
            .with_graceful_shutdown(async move {
                let _ = backend_rx.await;
            })
            .await;
    });

    let front_door = TlsFrontDoor::bind_and_serve(
        loopback_ephemeral(),
        &leaf.full_chain_pem,
        &leaf.key_pem,
        backend_addr,
    )
    .await
    .expect("start tls front door");

    let mut roots = RootCertStore::empty();
    let root_der =
        CertificateDer::from_pem_slice(root_pem.as_bytes()).expect("parse web root cert");
    roots.add(root_der).expect("add web root cert");
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let tcp = TcpStream::connect(front_door.local_addr())
        .await
        .expect("connect tls front door");
    let server_name = ServerName::try_from("app.nas.home.internal".to_owned()).expect("valid SNI");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("tls handshake using node A web root");
    tls.write_all(b"GET / HTTP/1.1\r\nHost: app.nas.home.internal\r\nConnection: close\r\n\r\n")
        .await
        .expect("write https request");
    let mut response_buf = Vec::new();
    tls.read_to_end(&mut response_buf)
        .await
        .expect("read https response");
    let response_text = String::from_utf8_lossy(&response_buf);
    assert!(
        response_text.contains(HTTPS_BODY),
        "unexpected HTTPS response: {response_text}"
    );

    front_door.shutdown().await;
    let _ = backend_tx.send(());
    let _ = backend_task.await;

    // 7. A previews and removes B -> A immediately drops B's link (links count drops to 0),
    //    and B's next sync_with_peer(A.peer_addr()) returns DialOutcome::Refused.
    let preview = node_a
        .preview_removal(&b_key_id.0)
        .expect("preview removal");
    assert_eq!(preview.target_name, "nas");

    let removed = node_a
        .remove_member(RemoveMemberRequest {
            machine_key_id: b_key_id.0.clone(),
        })
        .expect("remove B on A");
    assert_eq!(removed.removed_key_id, b_key_id.0);
    assert_eq!(removed.number, 3);
    assert_eq!(node_a.link_state(&b_key_id), None);
    assert!(kernel_a.store().links.snapshot().rows.is_empty());
    assert_eq!(kernel_a.store().machines.snapshot().rows.len(), 1);

    let refused_outcome = node_b
        .sync_with_peer(node_a.peer_addr())
        .await
        .expect("sync after removal");
    assert_eq!(refused_outcome, DialOutcome::Refused);
    assert_eq!(node_b.link_state(&a_key_id), Some(LinkState::Refused));

    // 8. Cleanly shut down both nodes, and verify durable journal reload on A's StateDir.
    node_b.shutdown().await;
    node_a.shutdown().await;

    let kernel_a2 = Kernel::new();
    let node_a2 = CertmeshNode::start(
        loopback_ephemeral(),
        "ignored-name",
        kernel_a2.clone(),
        Some(dir_a),
    )
    .expect("reload node A from durable journal");
    assert_eq!(node_a2.local_key_id(), a_key_id);
    assert_eq!(node_a2.web_root_pem().as_deref(), Some(root_pem.as_str()));
    assert_eq!(kernel_a2.store().machines.snapshot().rows.len(), 1);
    node_a2.shutdown().await;
}

#[tokio::test]
async fn multi_wave_admission_prunes_knocks_and_propagates_roster_over_live_links() {
    let kernel_a = Kernel::new();
    let kernel_b = Kernel::new();
    let kernel_c = Kernel::new();

    let node_a = CertmeshNode::start(loopback_ephemeral(), "keeper", kernel_a.clone(), None)
        .expect("start keeper");
    let node_b = CertmeshNode::start(loopback_ephemeral(), "wave-one", kernel_b.clone(), None)
        .expect("start wave-one");
    let node_c = CertmeshNode::start(loopback_ephemeral(), "wave-two", kernel_c.clone(), None)
        .expect("start wave-two");

    node_a
        .found_space(FoundSpaceRequest {
            name: "Wave Lab".to_owned(),
            suffix: "wave.internal".to_owned(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .expect("found space");

    // Wave 1: B knocks, is admitted, and opens a live link to A.
    let inv1 = node_a.open_invite(Vec::new()).expect("invite 1");
    let knock_b = node_b
        .join_and_knock(JoinSpaceRequest {
            join_string: inv1.join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
        .expect("B knock");
    node_a
        .admit_batch(AdmitBatchRequest {
            request_ids: vec![knock_b.request.request_id.clone()],
        })
        .expect("admit B");
    assert!(
        kernel_a.store().knocks.snapshot().rows.is_empty(),
        "admitted wave-1 knock must be cleared"
    );
    assert_eq!(
        node_b
            .sync_with_peer(node_a.peer_addr())
            .await
            .expect("sync B"),
        DialOutcome::Joined
    );
    assert_eq!(kernel_b.store().machines.snapshot().rows.len(), 2);

    // Wave 2: C knocks while B's live link is open. Only C should appear in knocks!
    let inv2 = node_a.open_invite(Vec::new()).expect("invite 2");
    let knock_c = node_c
        .join_and_knock(JoinSpaceRequest {
            join_string: inv2.join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
        .expect("C knock");

    let knocks_wave2 = kernel_a.store().knocks.snapshot();
    assert_eq!(
        knocks_wave2.rows.len(),
        1,
        "stale wave-1 knock must not reappear when wave-2 knocks"
    );
    assert_eq!(knocks_wave2.rows[0].requested_name, "wave-two");

    // Admit C -> keeper pushes roster #0.3 over B's live link automatically!
    node_a
        .admit_batch(AdmitBatchRequest {
            request_ids: vec![knock_c.request.request_id.clone()],
        })
        .expect("admit C");
    assert!(kernel_a.store().knocks.snapshot().rows.is_empty());

    // B must automatically adopt roster #0.3 (3 machines, real names) without manual re-sync.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let snap = kernel_b.store().machines.snapshot();
        let rows = &snap.rows;
        if rows.len() == 3
            && rows
                .iter()
                .any(|m| m.name == "wave-two" && m.adopted_number == 3)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "wave-one failed to auto-adopt roster #0.3 over live link; got: {rows:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    node_c.shutdown().await;
    node_b.shutdown().await;
    node_a.shutdown().await;
}

#[tokio::test]
async fn https_pond_activates_on_founding_serves_koi_ui_and_populates_dns() {
    let kernel = Kernel::new();
    let dns_zone = DnsZone::new("koi.internal", Arc::clone(&kernel));
    let node = CertmeshNode::start(loopback_ephemeral(), "founder", Arc::clone(&kernel), None)
        .expect("start node");

    let https_pond = HttpsPondHandle::new();
    let providers = HttpProviders {
        dns_zone: Some(Arc::clone(&dns_zone)),
        udp: None,
        certmesh: None,
        certmesh_node: Some(Arc::clone(&node)),
        https_pond: Some(Arc::clone(&https_pond)),
    };
    let pond_server = http::bind_and_serve_with_providers(
        loopback_ephemeral(),
        Arc::clone(&kernel),
        providers,
        CallerContext::pond_read_only(),
    )
    .await
    .expect("bind pond");

    https_pond.arm(
        Some(loopback_ephemeral()),
        Some(pond_server.addr),
        Arc::clone(&node),
        Arc::clone(&dns_zone),
        Arc::clone(&kernel),
    );

    assert!(!https_pond.info().active);

    node.found_space(FoundSpaceRequest {
        name: "Night Garden".to_owned(),
        suffix: "garden.internal".to_owned(),
        mode: RosterMode::Automatic,
        recovery_words: None,
        machine_name: Some("dev-desktop-01".to_owned()),
    })
    .expect("found space");

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    let info = loop {
        let snap = https_pond.info();
        if snap.active {
            break snap;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "HTTPS Pond did not activate after space founding: {snap:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    };

    assert!(info.web_root_available);
    assert!(
        serde_json::to_value(&info)
            .unwrap()
            .get("web_revocation_available")
            .is_none()
    );
    assert_eq!(info.suffix.as_deref(), Some("garden.internal"));
    assert!(
        info.https_urls
            .iter()
            .any(|u| u.starts_with("https://koi.dev-desktop-01.garden.internal:")),
        "unexpected https_urls: {:?}",
        info.https_urls
    );
    assert!(
        info.routes.iter().any(|r| r.prefix == "koi"
            && r.source == "builtin"
            && r.fqdn == "koi.dev-desktop-01.garden.internal"),
        "expected built-in koi route in routes: {:?}",
        info.routes
    );

    // 1. Verify real TLS 1.3 handshake + GET /ui using the space's name-constrained wildcard Web Root.
    let listen_addr: SocketAddr = info
        .listen_addr
        .as_deref()
        .expect("listen_addr")
        .parse()
        .expect("parse listen_addr");
    let root_pem = node.web_root_pem().expect("web root pem");
    let mut roots = RootCertStore::empty();
    let root_der = CertificateDer::from_pem_slice(root_pem.as_bytes()).expect("parse web root");
    roots.add(root_der).expect("add web root");
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let tcp = TcpStream::connect(listen_addr)
        .await
        .expect("connect https pond");
    let sni = ServerName::try_from("koi.dev-desktop-01.garden.internal".to_owned()).expect("sni");
    let mut tls = connector.connect(sni, tcp).await.expect("tls handshake");
    tls.write_all(
        b"GET /ui HTTP/1.1\r\nHost: koi.dev-desktop-01.garden.internal\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("write GET /ui");
    let mut ui_buf = Vec::new();
    tls.read_to_end(&mut ui_buf).await.expect("read /ui");
    let ui_text = String::from_utf8_lossy(&ui_buf);
    assert!(
        ui_text.starts_with("HTTP/1.1 200"),
        "unexpected response: {ui_text}"
    );
    assert!(ui_text.contains("Koi"), "expected Night-Garden UI HTML");

    // 2. Map a second local app via Koi's own `{prefix}.<host>.<suffix>` SNI machinery!
    let app_listener = TcpListener::bind(loopback_ephemeral())
        .await
        .expect("bind demo app");
    let app_addr = app_listener.local_addr().expect("demo app addr");
    let (app_tx, app_rx) = oneshot::channel::<()>();
    let app_task = tokio::spawn(async move {
        let app = Router::new().route("/", get(|| async { "hello-from-mapped-app" }));
        let _ = axum::serve(app_listener, app)
            .with_graceful_shutdown(async move {
                let _ = app_rx.await;
            })
            .await;
    });

    let mapped = https_pond
        .put_route(IngressRouteSpec {
            mode: Default::default(),
            prefix: "grafana".to_owned(),
            upstream: app_addr.to_string(),
            path: String::new(),
            loopback_only: false,
        })
        .expect("map grafana route");
    assert_eq!(mapped.fqdn, "grafana.dev-desktop-01.garden.internal");

    // Wait briefly for the reactive coordinator to publish the SNI route & DNS record.
    let route_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let snap = https_pond.info();
        if snap.routes.iter().any(|r| r.prefix == "grafana") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < route_deadline,
            "grafana route did not activate"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let tcp_app = TcpStream::connect(listen_addr)
        .await
        .expect("connect grafana over sni");
    let sni_app =
        ServerName::try_from("grafana.dev-desktop-01.garden.internal".to_owned()).expect("sni app");
    let mut tls_app = connector
        .connect(sni_app, tcp_app)
        .await
        .expect("tls handshake for mapped grafana route");
    tls_app
        .write_all(
            b"GET / HTTP/1.1\r\nHost: grafana.dev-desktop-01.garden.internal\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write GET / to grafana");
    let mut app_buf = Vec::new();
    tls_app
        .read_to_end(&mut app_buf)
        .await
        .expect("read grafana");
    let app_text = String::from_utf8_lossy(&app_buf);
    assert!(
        app_text.contains("hello-from-mapped-app"),
        "expected SNI route to proxy to mapped app, got: {app_text}"
    );

    // 3. Verify Pond read-only boundary holds over TLS 1.3 when operator upstream isn't attached.
    let tcp2 = TcpStream::connect(listen_addr).await.expect("connect 2");
    let sni2 = ServerName::try_from("dev-desktop-01.garden.internal".to_owned()).expect("sni2");
    let mut tls2 = connector.connect(sni2, tcp2).await.expect("tls 2");
    tls2.write_all(
        b"POST /v1/certmesh/invite HTTP/1.1\r\nHost: dev-desktop-01.garden.internal\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await
    .expect("write POST");
    let mut mut_buf = Vec::new();
    tls2.read_to_end(&mut mut_buf).await.expect("read POST");
    let mut_text = String::from_utf8_lossy(&mut_buf);
    assert!(
        mut_text.starts_with("HTTP/1.1 403"),
        "Pond over TLS 1.3 must reject mutations with 403, got: {mut_text}"
    );

    // 4. Verify local DNS auto-registered koi, host, and mapped grafana routes.
    let dns_rows = kernel.store().dns_records.snapshot();
    for expected in [
        "koi.dev-desktop-01.garden.internal",
        "dev-desktop-01.garden.internal",
        "grafana.dev-desktop-01.garden.internal",
    ] {
        assert!(
            dns_rows
                .rows
                .iter()
                .any(|r| r.fqdn == expected && r.owner == "certmesh"),
            "expected certmesh DNS row for {expected}, got: {:?}",
            dns_rows.rows
        );
    }

    assert!(https_pond.remove_route("grafana").expect("unmap grafana"));
    let _ = app_tx.send(());
    let _ = app_task.await;

    https_pond.shutdown().await;
    pond_server.shutdown().await;
    node.shutdown().await;
}

#[tokio::test]
async fn one_click_fleet_invite_admits_relaxed_peers_distributes_web_certs_and_gates_ask_and_away()
{
    let kernel_a = Kernel::new();
    let kernel_b = Kernel::new();
    let kernel_c = Kernel::new();
    let kernel_d = Kernel::new();

    let node_a = CertmeshNode::start(loopback_ephemeral(), "keeper", kernel_a.clone(), None)
        .expect("start keeper");
    let node_b = CertmeshNode::start(loopback_ephemeral(), "stone-a", kernel_b.clone(), None)
        .expect("start stone-a");
    let node_c = CertmeshNode::start(loopback_ephemeral(), "laptop-ask", kernel_c.clone(), None)
        .expect("start laptop-ask");
    let node_d = CertmeshNode::start(loopback_ephemeral(), "laptop-cafe", kernel_d.clone(), None)
        .expect("start laptop-cafe");

    // B: Homelab relaxed mode (window_expires_at_ms = 0 proves relaxed mode never expires).
    node_b.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: 0,
    });
    // C: Interactive workstation on private home LAN (ask mode).
    node_c.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Ask,
        home_safe: true,
        window_expires_at_ms: u64::MAX,
    });
    // D: Public / away network (even relaxed mode must stay silent and decline).
    node_d.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: false,
        window_expires_at_ms: u64::MAX,
    });

    node_a
        .found_space(FoundSpaceRequest {
            name: "Home".to_owned(),
            suffix: "internal".to_owned(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .expect("found space");

    let report = node_a
        .invite_and_admit_fleet(
            vec![node_b.peer_addr(), node_c.peer_addr(), node_d.peer_addr()],
            Vec::new(),
        )
        .await
        .expect("invite_and_admit_fleet");

    assert_eq!(report.admitted, vec!["stone-a"]);
    assert_eq!(
        report.awaiting_confirmation,
        vec![node_c.peer_addr().to_string()]
    );
    assert_eq!(report.declined.len(), 1);
    assert!(
        report.declined[0].contains("public or away network"),
        "expected away-network decline, got {:?}",
        report.declined
    );

    // C (ask mode) recorded a clean local confirmation invite with 4-word phrase; D (away) has zero nags.
    let c_invites = node_c.incoming_invites();
    assert_eq!(c_invites.len(), 1);
    assert_eq!(c_invites[0].space_name, "Home");
    assert_eq!(c_invites[0].suffix, "internal");
    assert_eq!(c_invites[0].phrase.split_whitespace().count(), 4);
    assert!(node_d.incoming_invites().is_empty());

    // B (stone-a) must automatically receive its own MachineWebAuthority + public Web Root CA
    // over the joined ML-DSA-65 link and mint its own `koi.stone-a.internal` leaf cert!
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        if let Some(summary) = node_b.space_summary()
            && summary.has_web_root
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "stone-a did not receive MachineWebAuthority over joined ML-DSA-65 link"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    assert_eq!(node_b.web_root_pem(), node_a.web_root_pem());
    let b_leaf = node_b
        .issue_member_leaf(
            "stone-a",
            &[
                "koi.stone-a.internal".to_owned(),
                "*.stone-a.internal".to_owned(),
            ],
            30,
        )
        .expect("stone-a must independently mint its own leaf cert");
    assert!(b_leaf.full_chain_pem.contains("BEGIN CERTIFICATE"));
    assert!(
        node_b
            .issue_member_leaf("stone-a", &["evil.keeper.internal".to_owned()], 30)
            .is_err(),
        "stone-a's MachineWebAuthority must reject sibling machine DNS names"
    );

    node_d.shutdown().await;
    node_c.shutdown().await;
    node_b.shutdown().await;
    node_a.shutdown().await;
}

#[tokio::test]
async fn co_keeper_promotion_operator_delegation_and_graceful_reclaim() {
    let kernel_a = Kernel::new();
    let kernel_b = Kernel::new();

    let node_a = CertmeshNode::start(loopback_ephemeral(), "founder", kernel_a.clone(), None)
        .expect("start founder");
    let node_b = CertmeshNode::start(loopback_ephemeral(), "stone-b", kernel_b.clone(), None)
        .expect("start stone-b");

    node_b.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: 0,
    });

    node_a
        .found_space(FoundSpaceRequest {
            name: "Home".to_owned(),
            suffix: "internal".to_owned(),
            mode: RosterMode::Automatic,
            machine_name: Some("founder".to_owned()),
            recovery_words: None,
        })
        .expect("found space");

    let fleet = node_a
        .invite_and_admit_fleet(
            vec![node_b.peer_addr()],
            vec![node_a.peer_addr().to_string()],
        )
        .await
        .expect("admit stone-b");
    assert_eq!(fleet.admitted, vec!["stone-b".to_owned()]);

    // 1. Promote stone-b to Co-Keeper and verify it receives WebRootBundle over the live link.
    let b_key = node_b.local_key_id().0;
    let promoted = node_a
        .set_member_keeper_duty(&b_key, true)
        .expect("promote stone-b");
    assert!(promoted.is_keeper);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let gov_b = node_b.governance_status();
        if gov_b.is_keeper && gov_b.has_web_root {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "stone-b did not receive Keeper duty + WebRootBundle"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    // 2. Delegate Operator authority from founder to stone-b.
    let delegated = node_a
        .delegate_operator(&b_key, Some(node_b.peer_addr()))
        .await
        .expect("delegate operator");
    assert_eq!(delegated.delegated_to.name, "stone-b");

    let gov_a = node_a.governance_status();
    assert!(!gov_a.has_operator_key);
    assert!(gov_a.delegated_to.is_some());

    let gov_b = node_b.governance_status();
    assert!(gov_b.has_operator_key);
    assert_eq!(
        gov_b.delegated_from.as_deref(),
        Some(node_a.local_key_id().0.as_str())
    );

    // Verify stone-b can now act as Operator (open invite / sign roster change).
    node_b
        .open_invite(vec![node_b.peer_addr().to_string()])
        .expect("delegated operator stone-b must be able to open invites");

    // 3. Gracefully reclaim Operator authority back to founder.
    let reclaimed = node_a
        .reclaim_operator(None)
        .await
        .expect("reclaim operator");
    assert!(reclaimed.has_operator_key);
    assert_eq!(reclaimed.reclaimed_from, "stone-b");

    assert!(node_a.governance_status().has_operator_key);
    assert!(node_a.governance_status().delegated_to.is_none());
    assert!(!node_b.governance_status().has_operator_key);

    node_b.shutdown().await;
    node_a.shutdown().await;
}

#[tokio::test]
async fn encrypted_recovery_qr_card_reclaims_space_in_new_epoch_after_delegate_loss() {
    let kernel_a = Kernel::new();
    let kernel_b = Kernel::new();

    let node_a = CertmeshNode::start(loopback_ephemeral(), "founder", kernel_a.clone(), None)
        .expect("start founder");
    let node_b = CertmeshNode::start(loopback_ephemeral(), "stone-b", kernel_b.clone(), None)
        .expect("start stone-b");

    node_b.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: 0,
    });

    let sheet = koi_roster::RecoverySheet::generate();
    let enc_token =
        koi_roster::encode_encrypted_recovery_token(&sheet, "garden-pass-99").expect("encrypt");
    let card_svg =
        koi::surfaces::https::render_recovery_card_svg("Home", "internal", &enc_token, true)
            .expect("render card svg");
    assert!(card_svg.contains("PASSPHRASE-ENCRYPTED"));
    assert!(card_svg.contains("<svg"));

    node_a
        .found_space(FoundSpaceRequest {
            name: "Home".to_owned(),
            suffix: "internal".to_owned(),
            mode: RosterMode::Automatic,
            machine_name: Some("founder".to_owned()),
            recovery_words: Some(sheet.words().iter().map(|w| (*w).to_owned()).collect()),
        })
        .expect("found space");

    node_a
        .invite_and_admit_fleet(
            vec![node_b.peer_addr()],
            vec![node_a.peer_addr().to_string()],
        )
        .await
        .expect("admit stone-b");

    // Delegate Operator to stone-b, then simulate total loss of stone-b.
    let b_key = node_b.local_key_id().0;
    node_a
        .delegate_operator(&b_key, Some(node_b.peer_addr()))
        .await
        .expect("delegate to stone-b");
    assert!(!node_a.governance_status().has_operator_key);
    node_b.shutdown().await;

    // Wrong passphrase must be rejected cleanly.
    assert!(
        node_a
            .recover_space(koi::certmesh::RecoverSpaceRequest {
                rotate_recovery: false,
                recovery_input: enc_token.clone(),
                passphrase: Some("wrong-passphrase".to_owned()),
                restore_removed_keys: Vec::new(),
            })
            .is_err()
    );

    // Correct passphrase + encrypted QR token starts epoch 1 #1 and restores Operator authority!
    let recovered = node_a
        .recover_space(koi::certmesh::RecoverSpaceRequest {
            rotate_recovery: false,
            recovery_input: enc_token,
            passphrase: Some("garden-pass-99".to_owned()),
            restore_removed_keys: Vec::new(),
        })
        .expect("calm recovery must succeed");
    assert_eq!(recovered.epoch, 1);
    assert!(recovered.number > 1);
    assert!(node_a.governance_status().has_operator_key);
    assert!(node_a.governance_status().is_keeper);
    assert!(node_a.governance_status().delegated_to.is_none());

    node_a
        .open_invite(vec![node_a.peer_addr().to_string()])
        .expect("recovered founder must be able to act as Operator again");

    node_a.shutdown().await;
}

#[tokio::test]
async fn operator_restart_auto_redials_persisted_peers_and_fans_out_new_roster() {
    let tmp_a = TempDir::new().expect("tempdir A");
    let tmp_b = TempDir::new().expect("tempdir B");
    let tmp_c = TempDir::new().expect("tempdir C");
    let dir_a = Arc::new(StateDir::open(tmp_a.path()).expect("dir A"));
    let dir_b = Arc::new(StateDir::open(tmp_b.path()).expect("dir B"));
    let dir_c = Arc::new(StateDir::open(tmp_c.path()).expect("dir C"));

    let kernel_a1 = Kernel::new();
    let kernel_b = Kernel::new();
    let kernel_c = Kernel::new();

    let node_a1 = CertmeshNode::start(
        loopback_ephemeral(),
        "founder",
        kernel_a1,
        Some(dir_a.clone()),
    )
    .expect("start founder");
    let node_b = CertmeshNode::start(
        loopback_ephemeral(),
        "stone-b",
        kernel_b.clone(),
        Some(dir_b),
    )
    .expect("start stone-b");
    let node_c = CertmeshNode::start(loopback_ephemeral(), "bluefin-c", kernel_c, Some(dir_c))
        .expect("start bluefin-c");

    node_b.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: u64::MAX,
    });
    node_c.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: u64::MAX,
    });

    node_a1
        .found_space(FoundSpaceRequest {
            name: "home".to_owned(),
            suffix: "internal".to_owned(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .expect("found space");

    // Admit stone-b on founder #1 -> persists stone-b's address in founder's journal.
    let res1 = node_a1
        .invite_and_admit_fleet(
            vec![node_b.peer_addr()],
            vec![node_a1.peer_addr().to_string()],
        )
        .await
        .expect("admit stone-b");
    assert_eq!(res1.admitted, vec!["stone-b"]);
    assert_eq!(
        node_a1.link_state(&node_b.local_key_id()),
        Some(LinkState::Joined)
    );

    // Shut down founder and restart it cleanly from the same StateDir!
    node_a1.shutdown().await;
    let kernel_a2 = Kernel::new();
    let node_a2 = CertmeshNode::start(loopback_ephemeral(), "founder", kernel_a2, Some(dir_a))
        .expect("restart founder");

    // Restarted founder MUST auto-redial stone-b without any manual sync_with_peer call!
    let mut auto_rejoined = false;
    for _ in 0..40 {
        if node_a2.link_state(&node_b.local_key_id()) == Some(LinkState::Joined) {
            auto_rejoined = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        auto_rejoined,
        "restarted Operator must automatically redial persisted peer stone-b"
    );

    // Now admit bluefin-c (#3) on restarted founder -> stone-b MUST automatically receive #3!
    let res2 = node_a2
        .invite_and_admit_fleet(
            vec![node_c.peer_addr()],
            vec![node_a2.peer_addr().to_string()],
        )
        .await
        .expect("admit bluefin-c");
    assert_eq!(res2.admitted, vec!["bluefin-c"]);

    let mut stone_b_saw_c = false;
    for _ in 0..40 {
        let _ = node_b.governance_status(); // sync runtime state into FactStore
        let machines = kernel_b.store().machines.snapshot();
        if machines.rows.iter().any(|m| m.name == "bluefin-c") {
            stone_b_saw_c = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        stone_b_saw_c,
        "stone-b must automatically receive updated roster #3 containing bluefin-c"
    );

    node_a2.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test]
async fn in_place_machine_rename_reissues_name_constrained_cert_and_handles_os_hostname_drift() {
    let kernel_a = Kernel::new();
    let kernel_b = Kernel::new();

    let node_a = CertmeshNode::start(loopback_ephemeral(), "founder", kernel_a.clone(), None)
        .expect("start founder");
    let node_b = CertmeshNode::start(loopback_ephemeral(), "host-01", kernel_b.clone(), None)
        .expect("start host-01");

    node_b.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: u64::MAX,
    });

    node_a
        .found_space(FoundSpaceRequest {
            name: "home".to_owned(),
            suffix: "internal".to_owned(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: Some("founder".to_owned()),
        })
        .expect("found space");

    let res = node_a
        .invite_and_admit_fleet(
            vec![node_b.peer_addr()],
            vec![node_a.peer_addr().to_string()],
        )
        .await
        .expect("admit host-01");
    assert_eq!(res.admitted, vec!["host-01"]);

    // Wait for host-01 to receive its initial name-constrained MachineWebAuthority.
    let mut initial_auth_ready = false;
    for _ in 0..40 {
        if let Some(s) = node_b.space_summary()
            && s.web_authority_domain.as_deref() == Some("host-01.internal")
        {
            initial_auth_ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        initial_auth_ready,
        "host-01 must receive host-01.internal authority"
    );

    let b_key = node_b.local_key_id().0;

    // 1. DNS-label collision against another active member MUST be rejected.
    assert!(
        node_a
            .rename_member(koi::certmesh::RenameMemberRequest {
                machine_key_id: b_key.clone(),
                new_name: "FOUNDER".to_owned(),
            })
            .is_err(),
        "collision with existing member label must be rejected"
    );

    // 2. Operator renames host-01 -> worker-linux in-place (zero key rotation).
    let renamed = node_a
        .rename_member(koi::certmesh::RenameMemberRequest {
            machine_key_id: b_key.clone(),
            new_name: "worker-linux".to_owned(),
        })
        .expect("in-place rename");
    assert_eq!(renamed.old_name, "host-01");
    assert_eq!(renamed.new_name, "worker-linux");

    // Live ML-DSA-65 link must push both the updated roster AND a fresh
    // name-constrained MachineWebAuthority for `worker-linux.internal`!
    let mut renamed_auth_ready = false;
    for _ in 0..40 {
        if let Some(s) = node_b.space_summary()
            && s.local_machine_name == "worker-linux"
            && s.web_authority_domain.as_deref() == Some("worker-linux.internal")
        {
            renamed_auth_ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        renamed_auth_ready,
        "peer must automatically receive new name-constrained authority for worker-linux.internal"
    );

    // Leaf cert issuance for the new name must succeed, while old name is rejected.
    assert!(
        node_b
            .issue_member_leaf(
                "host-01",
                &[
                    "host-01.internal".to_owned(),
                    "*.host-01.internal".to_owned()
                ],
                7,
            )
            .is_err(),
        "stale name must not sign under updated machine authority"
    );
    let leaf = node_b
        .issue_member_leaf(
            "worker-linux",
            &[
                "worker-linux.internal".to_owned(),
                "*.worker-linux.internal".to_owned(),
            ],
            7,
        )
        .expect("leaf cert must mint under new worker-linux.internal authority");
    assert!(leaf.full_chain_pem.contains("BEGIN CERTIFICATE"));

    // 3. Self-reported OS hostname change (`hostnamectl set-hostname worker-new`)
    //    auto-commits in Automatic mode and re-mints the authority again.
    let changed = node_b
        .reconcile_os_hostname("worker-new")
        .await
        .expect("reconcile os hostname");
    assert!(changed, "OS hostname change must be accepted by operator");

    let mut drift_auth_ready = false;
    for _ in 0..40 {
        if let Some(s) = node_b.space_summary()
            && s.local_machine_name == "worker-new"
            && s.web_authority_domain.as_deref() == Some("worker-new.internal")
        {
            drift_auth_ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        drift_auth_ready,
        "self-reported OS hostname drift must update roster and machine web authority"
    );
    assert_eq!(
        node_b.local_key_id().0,
        b_key,
        "machine key_id must never rotate on rename"
    );

    node_b.shutdown().await;
    node_a.shutdown().await;
}

#[tokio::test]
async fn manual_space_queues_self_reported_hostname_change_until_operator_approves() {
    let kernel_a = Kernel::new();
    let kernel_b = Kernel::new();

    let node_a = CertmeshNode::start(loopback_ephemeral(), "founder", kernel_a.clone(), None)
        .expect("start founder");
    let node_b = CertmeshNode::start(loopback_ephemeral(), "workstation", kernel_b.clone(), None)
        .expect("start workstation");

    node_b.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: u64::MAX,
    });

    node_a
        .found_space(FoundSpaceRequest {
            name: "corp".to_owned(),
            suffix: "internal".to_owned(),
            mode: RosterMode::Manual,
            recovery_words: None,
            machine_name: Some("founder".to_owned()),
        })
        .expect("found manual space");

    node_a
        .invite_and_admit_fleet(
            vec![node_b.peer_addr()],
            vec![node_a.peer_addr().to_string()],
        )
        .await
        .expect("admit workstation");

    // Wait for workstation to join.
    for _ in 0..40 {
        if node_b.space_summary().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // Peer reports an OS hostname change -> Manual space MUST queue it, NOT auto-commit.
    let reported = node_b
        .reconcile_os_hostname("workstation-pro")
        .await
        .expect("reconcile os hostname");
    assert!(reported, "manual space should acknowledge pending rename");

    let gov = node_a.governance_status();
    assert_eq!(gov.pending_renames.len(), 1);
    assert_eq!(gov.pending_renames[0].current_name, "workstation");
    assert_eq!(gov.pending_renames[0].requested_name, "workstation-pro");
    assert_eq!(
        node_b.space_summary().unwrap().local_machine_name,
        "workstation",
        "roster name must remain unchanged until operator approves"
    );

    // Operator approves pending rename -> roster & cert authority cut over immediately!
    let b_key = node_b.local_key_id().0;
    let approved = node_a
        .approve_pending_rename(&b_key)
        .expect("approve pending rename");
    assert_eq!(approved.new_name, "workstation-pro");
    assert!(node_a.governance_status().pending_renames.is_empty());

    let mut cutover = false;
    for _ in 0..40 {
        if let Some(s) = node_b.space_summary()
            && s.local_machine_name == "workstation-pro"
            && s.web_authority_domain.as_deref() == Some("workstation-pro.internal")
        {
            cutover = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        cutover,
        "approving pending rename must re-issue workstation-pro.internal authority"
    );

    node_b.shutdown().await;
    node_a.shutdown().await;
}

#[tokio::test]
async fn node_door_rejects_legacy_plaintext_before_an_invite_handler() {
    use koi::certmesh::transport::WireFrame;
    let node = CertmeshNode::start(loopback_ephemeral(), "outside", Kernel::new(), None).unwrap();
    let mut stream = TcpStream::connect(node.peer_addr()).await.unwrap();
    let payload = serde_json::to_vec(&WireFrame::InviteOffer {
        join_string: "opaque".to_owned().into(),
        space_name: "fixture".into(),
        suffix: "internal".into(),
        keeper_name: "keeper".into(),
    })
    .unwrap();
    let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(&payload);
    stream.write_all(&bytes).await.unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read_u8())
        .await
        .unwrap();
    // A TLS alert or a closed connection, never a length-prefixed JSON reply.
    assert!(response.is_err() || response.unwrap() == 21);
    node.shutdown().await;
}

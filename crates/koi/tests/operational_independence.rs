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
//! `docs/analysis/disconnected-release-drill.md` for the companion
//! physical-machine verification procedure covering OS services, firewalls, and
//! machine-wide uninstall.

#[path = "support/lan.rs"]
mod lan;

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
        Self::boot_with_kernel(name, state_dir, Kernel::new()).await
    }

    async fn boot_with_kernel(name: &str, state_dir: Arc<StateDir>, kernel: Arc<Kernel>) -> Self {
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

        Self::attach(kernel, certmesh, dns_zone, state_dir).await
    }

    async fn attach(
        kernel: Arc<Kernel>,
        certmesh: Arc<CertmeshNode>,
        dns_zone: Arc<DnsZone>,
        state_dir: Arc<StateDir>,
    ) -> Self {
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

// Project only public proof fields from the disposable journal. Never log
// key-bearing fields, even if an assertion fails.
#[derive(serde::Deserialize)]
struct Proof {
    proof_chain: Vec<koi_roster::SignedRoster>,
    memory: Memory,
}
#[derive(serde::Deserialize)]
struct Memory {
    stamps: Vec<koi_roster::SignedStamp>,
}

fn proof(dir: &StateDir) -> Proof {
    dir.read_versioned::<Proof>("certmesh.journal.json", 1)
        .unwrap()
        .unwrap()
        .1
}

async fn wait_for_stamp(dir: &StateDir, now: u64, keeper: &koi_roster::MachineKeyId) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let copy = proof(dir);
            let roster = copy.proof_chain.last().unwrap();
            if let Some(stamp) = copy
                .memory
                .stamps
                .iter()
                .find(|s| s.stamped_at_ms == now && &s.keeper_key_id == keeper)
            {
                assert_eq!(stamp.roster_hash, roster.hash);
                stamp
                    .verify(&roster.body.member(keeper).unwrap().public_key)
                    .unwrap();
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fresh keeper stamp missing from durable proof");
}

async fn move_peer(keeper: &NodeStack, hosts: &std::path::Path, ip: &str) {
    // The only simulated packets are discovery hints. The real coordinator
    // filters them against the signed roster and updates the DNS table.
    let offer = serde_json::from_value(serde_json::json!({
        "owner":"mdns","offers":[{
            "stable_id":"drill","generation":ip,"service_name":"demo--worker",
            "kind":"_koi-route._tcp","host":"worker.local","address":ip,"port":443,
            "locality":"lan","network_scope":"lan","readiness":{"mode":"declared"},
            "origin":"mdns","scheme":"https"
        }]
    }))
    .unwrap();
    keeper
        .kernel
        .replace_offers(&CallerContext::local_operator(), offer)
        .unwrap();
    let host = "demo.worker.internal";
    let row = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let rows = keeper.kernel.store().dns_records.snapshot();
            if let Some(row) = rows
                .rows
                .iter()
                .find(|r| r.fqdn == host && r.value == ip && r.rtype == "A")
            {
                assert_eq!(
                    rows.rows
                        .iter()
                        .filter(|r| r.fqdn == host && r.rtype == "A")
                        .count(),
                    1
                );
                return row.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("peer address was not reconciled");
    let records = [(row.fqdn, row.value.parse().unwrap())];
    assert!(koi::platform::common::sync_hosts_at(hosts, "internal", &records).unwrap());
    assert!(!koi::platform::common::sync_hosts_at(hosts, "internal", &records).unwrap());
    assert!(
        std::fs::read_to_string(hosts)
            .unwrap()
            .contains(&format!("{ip} {host}"))
    );
}

#[tokio::test]
async fn disconnected_fleet_renewal_recovery_and_uninstall() {
    use koi::certmesh::{OnboardingPolicy, RecoverSpaceRequest};
    use koi::kernel::{
        OnboardingMode,
        clock::{Clock, ManualClock, SystemClock},
    };
    use koi::platform::{
        HostProbe, LinuxInitSystem, apply_install, apply_uninstall,
        install::{InstallScope, TargetOs},
        linux::openrc::OpenRcLinuxAdapter,
    };
    use std::fs;
    use std::path::PathBuf;

    // Use a child process so the real filesystem-only OpenRC user installer
    // gets an isolated HOME without changing process-global environment.
    if std::env::var_os("KOI_TEST_CHILD_HOME").is_none() {
        let home = TempDir::new().unwrap();
        let path = home.path().canonicalize().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "disconnected_fleet_renewal_recovery_and_uninstall",
                "--nocapture",
            ])
            .current_dir(&path)
            .env("HOME", &path)
            .env("KOI_TEST_CHILD_HOME", &path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(path.join("complete").is_file(), "the drill did not run");
        return;
    }
    let home = PathBuf::from(std::env::var_os("KOI_TEST_CHILD_HOME").unwrap());
    assert_eq!(
        std::env::current_dir().unwrap().canonicalize().unwrap(),
        home
    );
    assert_eq!(PathBuf::from(std::env::var_os("HOME").unwrap()), home);
    assert!(home.starts_with(std::env::temp_dir().canonicalize().unwrap()));
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0);

    let adapter = OpenRcLinuxAdapter::new(HostProbe {
        os: TargetOs::Linux,
        init_system: LinuxInitSystem::OpenRc,
        distro_id: "alpine".into(),
        distro_id_like: String::new(),
        pretty_name: "offline".into(),
        is_ostree_booted: false,
        usr_is_readonly: false,
        usr_local_writable: true,
        opt_writable: false,
        selinux_enforcing: false,
        firewall: Default::default(),
        ca_store: Default::default(),
        has_systemd_resolved: false,
    });
    let source = PathBuf::from(env!("CARGO_BIN_EXE_koi"));
    let install = apply_install(&adapter, InstallScope::User, &source, false).unwrap();
    let binary = home.join(".local/bin/koi");
    assert!(binary.is_file());
    let hosts = home.join("hosts");
    let baseline = "127.0.0.1 localhost\n192.0.2.100 unrelated\n";
    fs::write(&hosts, baseline).unwrap();
    let clock = ManualClock::new(SystemClock.now_ms());
    let keeper_dir = Arc::new(StateDir::open(home.join("keeper")).unwrap());
    let worker_dir = Arc::new(StateDir::open(&install.data_dir).unwrap());
    let keeper_kernel = Kernel::with_clock(clock.clone());
    let link = lan::fixture_lan(&keeper_kernel);
    let keeper = NodeStack::boot_with_kernel("keeper", keeper_dir.clone(), keeper_kernel).await;
    let found = keeper
        .certmesh
        .found_space(FoundSpaceRequest {
            name: "drill".into(),
            suffix: "internal".into(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .unwrap();
    assert_eq!(found.recovery_words.len(), 24);
    let sheet = zeroize::Zeroizing::new(found.recovery_words);
    let root = keeper.certmesh.web_root_pem().unwrap();
    let signer = keeper.certmesh.local_key_id();
    let kernel = Kernel::with_clock(clock.clone());
    kernel.attach_state_dir(worker_dir.clone()).unwrap();
    let dns = DnsZone::new("internal", kernel.clone());
    dns.attach_state_dir(worker_dir.clone()).unwrap();
    let member = CertmeshNode::start(
        loopback_ephemeral(),
        "worker",
        kernel.clone(),
        Some(worker_dir.clone()),
    )
    .unwrap();
    // Only the isolated, unarmed test identity opts in to this one invitation.
    member.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: u64::MAX,
    });
    let invite = keeper
        .certmesh
        .invite_and_admit_fleet(vec![member.peer_addr()], vec![])
        .await
        .unwrap();
    assert_eq!(invite.admitted, ["worker"]);
    assert!(invite.declined.is_empty() && invite.awaiting_confirmation.is_empty());
    member.set_onboarding_policy(OnboardingPolicy::default());
    let id = member.local_key_id();
    assert_eq!(member.link_state(&signer), Some(LinkState::Joined));
    let worker = NodeStack::attach(kernel, member, dns, worker_dir.clone()).await;
    let app = LocalApp::start(loopback_ephemeral(), "/ready", "survived").await;
    let upstream = app.addr.to_string();
    worker
        .https_pond
        .put_route(IngressRouteSpec {
            prefix: "demo".into(),
            upstream: upstream.clone(),
            path: "/ready".into(),
            loopback_only: false,
        })
        .unwrap();
    let (address, route) = wait_for_route(&worker.https_pond, "demo", Some(&upstream)).await;
    assert_eq!(route.fqdn, "demo.worker.internal");
    assert!(
        https_get_with_web_root(&root, address, &route.fqdn, "/ready")
            .await
            .contains("survived")
    );
    let start = clock.now_ms();
    for _ in 0..3 {
        clock.advance_ms(8 * 3600 * 1000);
        wait_for_stamp(&keeper_dir, clock.now_ms(), &signer).await;
        wait_for_stamp(&worker_dir, clock.now_ms(), &signer).await;
        assert_eq!(worker.certmesh.link_state(&signer), Some(LinkState::Joined));
    }
    assert_eq!(clock.now_ms() - start, 86_400_000);
    move_peer(&keeper, &hosts, "192.0.2.10").await;
    move_peer(&keeper, &hosts, "192.0.2.11").await;
    assert!(!fs::read_to_string(&hosts).unwrap().contains("192.0.2.10 "));
    let mut updates = keeper.https_pond.subscribe_info();
    link.send(None).unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        updates
            .wait_for(|info| info.active && info.lan_ip.is_none() && info.mesh_routes.is_empty()),
    )
    .await
    .expect("lost LAN must withdraw remote routes")
    .unwrap();
    assert!(
        !keeper
            .kernel
            .store()
            .dns_records
            .snapshot()
            .rows
            .iter()
            .any(|row| row.fqdn == "demo.worker.internal")
    );
    keeper.shutdown().await;
    let before = proof(&worker_dir);
    let old = &before.proof_chain.last().unwrap().body;
    assert!(!worker.certmesh.governance_status().has_operator_key);
    let recovered = worker
        .certmesh
        .recover_space(RecoverSpaceRequest {
            recovery_input: sheet.join(" "),
            passphrase: None,
            restore_removed_keys: vec![],
        })
        .unwrap();
    drop(sheet);
    assert_eq!(recovered.epoch, old.epoch + 1);
    assert_ne!(recovered.operator_key_id, old.operator_key_id.0);
    worker.shutdown().await;

    let rebooted = NodeStack::boot_with_kernel(
        "worker",
        worker_dir.clone(),
        Kernel::with_clock(clock.clone()),
    )
    .await;
    let status = rebooted.certmesh.governance_status();
    assert!(status.has_operator_key && status.is_keeper);
    assert!(
        !status.has_web_root,
        "recovery must not invent the lost root private key"
    );
    assert_eq!(rebooted.certmesh.local_key_id(), id);
    let after = proof(&worker_dir);
    let latest = after.proof_chain.last().unwrap();
    latest.verify_self_integrity().unwrap();
    assert_eq!(latest.body.epoch, recovered.epoch);
    assert_eq!(latest.body.operator_key_id.0, recovered.operator_key_id);
    let (address, route) = wait_for_route(&rebooted.https_pond, "demo", Some(&upstream)).await;
    assert!(
        https_get_with_web_root(&root, address, &route.fqdn, "/ready")
            .await
            .contains("survived")
    );
    assert!(rebooted.https_pond.remove_route("demo").unwrap());
    rebooted.shutdown().await;
    app.stop().await;
    assert!(koi::platform::common::sync_hosts_at(&hosts, "internal", &[]).unwrap());
    assert_eq!(fs::read_to_string(&hosts).unwrap(), baseline);
    for _ in 0..2 {
        apply_uninstall(&adapter, InstallScope::User, None).unwrap();
        assert!(!binary.exists(), "OpenRC user binary survived uninstall");
        assert!(worker_dir.path("certmesh.journal.json").is_file());
        assert!(source.is_file());
    }
    fs::write(&binary, b"separately managed").unwrap();
    apply_uninstall(&adapter, InstallScope::User, None).unwrap();
    assert_eq!(fs::read(&binary).unwrap(), b"separately managed");
    fs::write(home.join("complete"), b"ok").unwrap();
}

//! Linux integration tests for multiple independent viewers.
use super::*;
use crate::{
    certmesh::{AdmitBatchRequest, FoundSpaceRequest, JoinSpaceRequest, RemoveMemberRequest},
    kernel::{Kernel, grant::CallerContext},
    network::dns::DnsZone,
    platform::install::sha256_hex,
    surfaces::{
        http::{self, HttpProviders},
        https::HttpsPondHandle,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use koi_roster::RosterMode;
use serde_json::{Value, json};
use std::os::unix::fs::MetadataExt;
use tokio::{
    net::UnixListener,
    sync::{broadcast, mpsc},
    time::sleep,
};
use tokio_rustls::{TlsConnector, client::TlsStream as Client};

fn addr() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

async fn until(mut ready: impl FnMut() -> bool) {
    timeout(DEADLINE, async {
        while !ready() {
            sleep(Duration::from_millis(10)).await
        }
    })
    .await
    .unwrap();
}

async fn through(stream: &mut (impl tokio::io::AsyncRead + Unpin), end: &str) -> String {
    let mut bytes = vec![];
    while !bytes.ends_with(end.as_bytes()) {
        bytes.push(stream.read_u8().await.expect("unexpected disconnect"));
        assert!(bytes.len() < 8192);
    }
    String::from_utf8(bytes).unwrap()
}

async fn enroll(keeper: &CertmeshNode, peer: &CertmeshNode) {
    let join_string = keeper.open_invite(vec![]).unwrap().join_string;
    let join = peer
        .join_and_knock(JoinSpaceRequest {
            join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
        .unwrap();
    keeper
        .admit_batch(AdmitBatchRequest {
            request_ids: vec![join.request.request_id],
        })
        .unwrap();
    peer.sync_with_peer(keeper.peer_addr()).await.unwrap();
}

fn connector(node: &CertmeshNode) -> TlsConnector {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(node.web_root_pem().unwrap().as_bytes()).unwrap())
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

struct Target {
    name: String,
    host: String,
    browser: SocketAddr,
    token: String,
    path: PathBuf,
    config: Value,
    server: ProtectedRoute,
    complete: broadcast::Sender<()>,
    closed: mpsc::Receiver<()>,
    app: tokio::task::JoinHandle<()>,
}
impl Drop for Target {
    fn drop(&mut self) {
        self.app.abort();
    }
}

impl Target {
    async fn start(dir: &Path, name: &str, node: Arc<CertmeshNode>) -> Self {
        let host = format!("s2.{name}.via.desk.lab.internal");
        let expected = format!("s2.protected.{name}.lab.internal");
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        let socket = dir.join(format!("{name}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        let (complete, _) = broadcast::channel(8);
        let gate = complete.clone();
        let (done, closed) = mpsc::channel(16);
        let app = tokio::spawn(async move {
            let mut handlers = JoinSet::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                let expected = expected.clone();
                let mut finish = gate.subscribe();
                let done = done.clone();
                handlers.spawn(async move {
                    let line=through(&mut stream,"\n").await;
                    let parts:Vec<_>=line.split_whitespace().collect();
                    assert_eq!(parts[2],expected);
                    stream.write_all(format!("READY {line}").as_bytes()).await.unwrap();
                    if parts[1]=="probe"{let _=stream.read_u8().await;return;}
                    assert_eq!(parts[1],"member");
                    let request=through(&mut stream,"\r\n\r\n").await.to_lowercase();
                    assert!(request.contains(&format!("host: {expected}\r\n")));
                    assert!(!request.contains("authorization:"));
                    assert!(!request.contains("x-koi-caller:"));
                    let first=format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {expected}\n\n");
                    stream.write_all(first.as_bytes()).await.unwrap();
                    tokio::select!{
                        _=stream.read_u8()=>{let _=done.send(()).await;}
                        _=finish.recv()=>{stream.write_all(b"data: completed\n\n").await.unwrap();}
                    }
                });
            }
        });
        let target = TcpListener::bind(addr()).await.unwrap();
        let address = target.local_addr().unwrap();
        let file = dir.join(format!("{name}-target.json"));
        let cfg = json!({"version":1,"prefix":"s2","listen":address,"endpoint":{"role":"target","socket":socket,"consumer_uid":uid}});
        std::fs::write(&file, cfg.to_string()).unwrap();
        drop(target);
        let server = ProtectedRoute::start(file, node.clone()).unwrap();
        until(|| server.status().state == "active").await;
        let path = dir.join(format!("{name}.json"));
        let token = hex_encode(&rand::random::<[u8; 32]>());
        let browser = TcpListener::bind(addr())
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let config = json!({"version":1,"prefix":"s2","listen":browser,"endpoint":{"role":"viewer","target":name,
            "target_id":node.local_key_id().0,"address":address,"access_sha256":sha256_hex(token.as_bytes())}});
        let this = Self {
            name: name.into(),
            host,
            browser,
            token,
            path,
            config,
            server,
            complete,
            closed,
            app,
        };
        this.save();
        this
    }
    fn save(&self) {
        let temp = self.path.with_extension("new");
        std::fs::write(&temp, self.config.to_string()).unwrap();
        std::fs::rename(temp, &self.path).unwrap();
    }
    fn authority(&self) -> String {
        format!("{}:{}", self.host, self.browser.port())
    }
    async fn request(&self, tls: &TlsConnector, token: &str, authority: &str) -> Client<TcpStream> {
        let mut stream = tls
            .connect(
                ServerName::try_from(self.host.clone()).unwrap(),
                TcpStream::connect(self.browser).await.unwrap(),
            )
            .await
            .unwrap();
        let auth = STANDARD.encode(format!("koi:{token}"));
        stream.write_all(format!("GET /stream HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Basic {auth}\r\nX-Koi-Caller: local\r\n\r\n").as_bytes()).await.unwrap();
        stream
    }
    async fn open(&self, tls: &TlsConnector) -> Client<TcpStream> {
        let mut stream = self.request(tls, &self.token, &self.authority()).await;
        let data = through(&mut stream, "\n\n").await;
        assert!(data.contains(&format!("data: s2.protected.{}.lab.internal", self.name)));
        stream
    }
    async fn disconnected(&mut self, mut stream: Client<TcpStream>) {
        assert_eq!(self.closed.recv().await, Some(()));
        let _ = stream.read_to_end(&mut Vec::new()).await;
    }
}

fn answers(zone: &DnsZone, name: &str, local: bool) -> usize {
    use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE};
    let mut packet = Packet::new_query(42);
    packet.questions.push(Question::new(
        Name::new(name).unwrap(),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let bytes = zone
        .answer_wire_for_client(&packet.build_bytes_vec().unwrap(), local)
        .unwrap();
    Packet::parse(&bytes).unwrap().answers.len()
}

async fn status(addr: SocketAddr, path: &str) -> Value {
    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(format!("GET /v1/protected-routes/{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let head = through(&mut conn, "\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200"));
    let mut body = Vec::new();
    conn.read_to_end(&mut body).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_viewers_isolate_credentials_sessions_dns_and_reloads() {
    for shared in [true, false] {
        timeout(Duration::from_secs(40), exercise(shared))
            .await
            .unwrap();
    }
}

async fn exercise(shared: bool) {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let kernel = Kernel::new();
    let viewer = CertmeshNode::start(addr(), "desk", kernel.clone(), None).unwrap();
    let garden = CertmeshNode::start(addr(), "garden", Kernel::new(), None).unwrap();
    let orchard = CertmeshNode::start(addr(), "orchard", Kernel::new(), None).unwrap();
    viewer
        .found_space(FoundSpaceRequest {
            name: "Lab".into(),
            suffix: "lab.internal".into(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .unwrap();
    enroll(&viewer, &garden).await;
    enroll(&viewer, &orchard).await;
    garden.sync_with_peer(viewer.peer_addr()).await.unwrap();
    let mut a = Target::start(dir.path(), "garden", garden.clone()).await;
    let mut b = Target::start(dir.path(), "orchard", orchard.clone()).await;
    if shared {
        b.browser = a.browser;
        b.config["listen"] = json!(a.browser);
        b.save();
    }
    let tls = connector(&viewer);
    let hp = HttpsPondHandle::new();
    hp.enable_protected_viewers(
        vec![("b".into(), b.path.clone()), ("a".into(), a.path.clone())],
        viewer.clone(),
    )
    .unwrap();
    assert!(
        hp.enable_protected_route(a.path.clone(), viewer.clone())
            .is_err()
    );
    let dns = DnsZone::new("lab.internal", kernel.clone());
    hp.arm(None, None, viewer.clone(), dns.clone(), kernel.clone());
    let api = http::bind_and_serve_with_providers(
        addr(),
        kernel.clone(),
        HttpProviders {
            https_pond: Some(hp.clone()),
            ..Default::default()
        },
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let ready = || {
        hp.protected_viewers()
            .iter()
            .all(|v| v.route.state == "listening")
    };
    until(ready).await;
    let first = hp.protected_viewers();
    assert_eq!(first[0].viewer_id, "a");
    assert_eq!(first[1].viewer_id, "b");
    assert!(status(api.addr, "status").await["route"].is_null());
    let snapshot = status(api.addr, "viewers").await;
    assert_eq!(
        snapshot,
        json!({"instance_id":kernel.instance_id(),"viewers":first})
    );
    for (i, t) in [&a, &b].iter().enumerate() {
        let item = status(api.addr, &format!("viewers/{}", first[i].viewer_id)).await;
        assert_eq!(item["instance_id"], kernel.instance_id());
        assert_eq!(item["target_id"], t.config["endpoint"]["target_id"]);
        assert_eq!(
            item["route"]["browser_url"],
            format!("https://{}/", t.authority())
        );
        assert!(!item.to_string().contains(&t.token));
        assert!(!item.to_string().contains(&sha256_hex(t.token.as_bytes())));
        until(|| answers(&dns, &t.host, true) == 1).await;
        assert_eq!(answers(&dns, &t.host, false), 0);
        assert!(hp.info().routes.iter().all(|r| r.fqdn != t.host));
    }
    let mut crossed = a.request(&tls, &b.token, &a.authority()).await;
    through(&mut crossed, "401 Unauthorized").await;
    drop(crossed);
    let mut crossed = b.request(&tls, &b.token, &a.authority()).await;
    through(&mut crossed, "403 Forbidden").await;
    drop(crossed);
    let address = a.browser;
    let rejects = |host: ServerName<'static>| {
        let tls = tls.clone();
        async move {
            assert!(
                tls.connect(host, TcpStream::connect(address).await.unwrap())
                    .await
                    .is_err()
            );
        }
    };
    rejects(ServerName::try_from("unknown.lab.internal").unwrap()).await;
    rejects(ServerName::from(a.browser.ip())).await;
    if !shared {
        rejects(ServerName::try_from(b.host.clone()).unwrap()).await;
    }
    // Occupy A's entire session budget after dispatch. B remains usable.
    let mut slow = Vec::new();
    for _ in 0..registry::SESSION_LIMIT {
        slow.push(
            tls.connect(
                ServerName::try_from(a.host.clone()).unwrap(),
                TcpStream::connect(a.browser).await.unwrap(),
            )
            .await
            .unwrap(),
        );
    }
    rejects(ServerName::try_from(a.host.clone()).unwrap()).await;
    let mut result = b.open(&tls).await;
    b.complete.send(()).unwrap();
    through(&mut result, "data: completed\n\n").await;
    drop(slow);

    let (left, mut right) = tokio::join!(a.open(&tls), b.open(&tls));
    std::fs::remove_file(&a.path).unwrap();
    timeout(Duration::from_secs(1), a.disconnected(left))
        .await
        .expect("withdrawal deadline");
    until(|| answers(&dns, &a.host, true) == 0).await;
    assert_eq!(answers(&dns, &b.host, true), 1);
    assert_eq!(hp.protected_viewers()[1], first[1]);
    assert_eq!(
        status(api.addr, "viewers/a").await["route"]["state"],
        "unavailable"
    );
    assert!(status(api.addr, "status").await["route"].is_null());
    b.complete.send(()).unwrap();
    through(&mut right, "data: completed\n\n").await;

    // A cannot claim B's capability, even after repeatedly polling the conflict.
    let original = a.config.clone();
    a.config["endpoint"]["access_sha256"] = b.config["endpoint"]["access_sha256"].clone();
    a.save();
    until(|| hp.protected_viewers()[0].route.reason == Some("conflict")).await;
    assert_eq!(hp.protected_viewers()[1], first[1]);
    if shared {
        rejects(ServerName::try_from(a.host.clone()).unwrap()).await;
    } else {
        assert!(TcpStream::connect(a.browser).await.is_err());
    }
    a.config = original;
    a.save();
    until(ready).await;
    let old = hp.protected_viewers()[0].route.generation.clone();
    let live = a.open(&tls).await;
    let previous = a.token.clone();
    a.token = hex_encode(&rand::random::<[u8; 32]>());
    a.config["endpoint"]["access_sha256"] = json!(sha256_hex(a.token.as_bytes()));
    a.save();
    timeout(Duration::from_secs(1), a.disconnected(live))
        .await
        .expect("rotation deadline");
    until(|| ready() && hp.protected_viewers()[0].route.generation != old).await;
    let mut denied = a.request(&tls, &previous, &a.authority()).await;
    through(&mut denied, "401 Unauthorized").await;
    assert_eq!(hp.protected_viewers()[1], first[1]);

    // A remote outage does not withdraw its local listener or cancel B.
    let (left, mut right) = tokio::join!(a.open(&tls), b.open(&tls));
    std::fs::remove_file(dir.path().join("garden-target.json")).unwrap();
    timeout(Duration::from_secs(1), a.disconnected(left))
        .await
        .expect("target deadline");
    until(|| a.server.status().state == "unavailable").await;
    let mut retry = a.request(&tls, &a.token, &a.authority()).await;
    through(&mut retry, "502 Bad Gateway").await;
    b.complete.send(()).unwrap();
    through(&mut right, "data: completed\n\n").await;
    assert_eq!(hp.protected_viewers()[1], first[1]);

    // Restore the target, then exercise the shared signed-roster boundary.
    let target_file = dir.path().join("garden-target.json");
    let cfg = json!({"version":1,"prefix":"s2","listen":a.config["endpoint"]["address"],
        "endpoint":{"role":"target","socket":dir.path().join("garden.sock"),"consumer_uid":std::fs::metadata("/proc/self").unwrap().uid()}});
    std::fs::write(target_file, cfg.to_string()).unwrap();
    until(|| a.server.status().state == "active").await;
    let (left, right) = tokio::join!(a.open(&tls), b.open(&tls));
    viewer
        .remove_member(RemoveMemberRequest {
            machine_key_id: garden.local_key_id().0,
        })
        .unwrap();
    timeout(Duration::from_secs(1), async {
        tokio::join!(a.disconnected(left), b.disconnected(right));
    })
    .await
    .expect("roster deadline");
    let old_server = b.server.status().generation;
    orchard.sync_with_peer(viewer.peer_addr()).await.unwrap();
    until(|| {
        let rows = hp.protected_viewers();
        rows[0].route.state == "unavailable"
            && rows[1].route.state == "listening"
            && rows[1].route.generation != first[1].route.generation
            && b.server.status().state == "active"
            && b.server.status().generation != old_server
    })
    .await;
    if shared {
        rejects(ServerName::try_from(a.host.clone()).unwrap()).await;
    } else {
        assert!(TcpStream::connect(a.browser).await.is_err());
    }
    let mut result = b.open(&tls).await;
    b.complete.send(()).unwrap();
    through(&mut result, "data: completed\n\n").await;
    api.shutdown().await;
    hp.shutdown().await;
    drop((a, b));
    viewer.shutdown().await;
    garden.shutdown().await;
    orchard.shutdown().await;
}

// Exercise the shared listener with real handshakes. No target application
// is needed for local listener capacity and teardown checks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_listener_bounds_sessions_without_idle_target_connections() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let viewer = CertmeshNode::start(addr(), "desk", Kernel::new(), None).unwrap();
    viewer
        .found_space(FoundSpaceRequest {
            name: "Capacity".into(),
            suffix: "lab.internal".into(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .unwrap();
    let invite = viewer.open_invite(vec![]).unwrap().join_string;
    let mut ids = vec![];
    let listener = TcpListener::bind(addr()).await.unwrap();
    let listen = listener.local_addr().unwrap();
    let remote = TcpListener::bind(addr()).await.unwrap();
    let address = remote.local_addr().unwrap();
    let mut entries = vec![];
    let mut origins = vec![];
    for i in 0..33 {
        let name = format!("host-{i:02}");
        let peer = CertmeshNode::start(addr(), &name, Kernel::new(), None).unwrap();
        let joined = peer
            .join_and_knock(JoinSpaceRequest {
                join_string: invite.clone(),
                machine_name: None,
                address_hint: None,
            })
            .await
            .unwrap();
        ids.push(joined.request.request_id);
        let file = dir.path().join(format!("{name}.json"));
        let cfg = json!({"version":1,"prefix":"s2","listen":listen,"endpoint":{"role":"viewer","target":name,
          "target_id":peer.local_key_id().0,"address":address,"access_sha256":hex_encode(&rand::random::<[u8;32]>())}});
        std::fs::write(&file, cfg.to_string()).unwrap();
        origins.push((
            ServerName::try_from(format!("s2.{name}.via.desk.lab.internal")).unwrap(),
            listen,
        ));
        entries.push((name, file));
        peer.shutdown().await;
    }
    viewer
        .admit_batch(AdmitBatchRequest { request_ids: ids })
        .unwrap();
    let tls = connector(&viewer);
    let hp = HttpsPondHandle::new();
    let invalid = entries[0].1.clone();
    drop(listener);
    hp.enable_protected_viewers(entries, viewer.clone())
        .unwrap();
    until(|| {
        hp.protected_viewers()
            .iter()
            .all(|v| v.route.state == "listening")
    })
    .await;
    let before = hp.protected_viewers();
    assert_eq!(before.len(), 33);
    // Open each viewer's connections concurrently with the other viewers
    // so the first connection does not hit the HTTP header deadline on CI.
    let tls = &tls;
    let groups =
        futures_util::future::join_all(origins[..32].iter().map(|(sni, addr)| async move {
            let mut group = Vec::new();
            for _ in 0..4 {
                group.push(
                    tls.connect(sni.clone(), TcpStream::connect(addr).await.unwrap())
                        .await
                        .unwrap(),
                );
            }
            group
        }))
        .await;
    let mut idle: Vec<_> = groups.into_iter().flatten().collect();
    assert_eq!(idle.len(), 128);
    let (sni, addr) = &origins[32];
    // Global budget is independent of target count. A freed slot can serve any SNI.
    assert!(
        tls.connect(sni.clone(), TcpStream::connect(addr).await.unwrap())
            .await
            .is_err()
    );
    drop(idle.swap_remove(0));
    let mut unauthorized = timeout(DEADLINE, async {
        loop {
            if let Ok(conn) = tls
                .connect(sni.clone(), TcpStream::connect(addr).await.unwrap())
                .await
            {
                break conn;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    unauthorized
        .write_all(
            format!(
                "GET / HTTP/1.1\r\nHost: s2.host-32.via.desk.lab.internal:{}\r\n\r\n",
                addr.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    through(&mut unauthorized, "401 Unauthorized").await;
    assert!(
        timeout(Duration::from_millis(100), remote.accept())
            .await
            .is_err()
    );
    drop(unauthorized);
    std::fs::write(invalid, "{").unwrap();
    until(|| hp.protected_viewers()[0].route.reason == Some("configuration_unavailable")).await;
    assert_eq!(&hp.protected_viewers()[1..], &before[1..]);
    hp.shutdown().await;
    timeout(Duration::from_secs(1), async {
        for mut conn in idle {
            assert!(conn.read_u8().await.is_err());
        }
        for (_, addr) in origins {
            assert!(TcpStream::connect(addr).await.is_err());
        }
    })
    .await
    .expect("idle viewers survived shutdown");
    viewer.shutdown().await;
}

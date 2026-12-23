use super::*;
use crate::certmesh::{
    AdmitBatchRequest, FoundSpaceRequest, JoinSpaceRequest, RemoveMemberRequest,
};
use crate::kernel::Kernel;
use crate::platform::install::sha256_hex;
use base64::{Engine, engine::general_purpose::STANDARD};
use koi_roster::RosterMode;
use serde_json::json;
use std::os::{linux::net::SocketAddrExt, unix::fs::MetadataExt};
use tokio::net::UnixListener;

fn addr() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}
async fn next_state(r: &ProtectedRoute, expected: &str) -> Status {
    let mut rx = r.subscribe();
    timeout(DEADLINE, rx.wait_for(|s| s.state == expected))
        .await
        .unwrap_or_else(|_| panic!("wanted {expected}, got {:?}", r.status()))
        .unwrap()
        .clone()
}

async fn receive<B: tokio::io::AsyncRead + Unpin>(tls: &mut B, marker: &[u8]) {
    let mut buf = vec![];
    while buf.len() < 32768 {
        buf.push(tls.read_u8().await.unwrap());
        if buf.ends_with(marker) {
            return;
        }
    }
    panic!("synthetic response missing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn protected_daemons_bind_the_viewer_to_the_member_channel() {
    timeout(Duration::from_secs(30), exercise()).await.unwrap();
}

async fn synthetic_consumer(
    mut socket: tokio::net::UnixStream,
    uid: u32,
    expected: String,
    log: tokio::sync::mpsc::Sender<String>,
    close: tokio::sync::mpsc::Sender<String>,
) {
    assert_eq!(socket.peer_cred().unwrap().uid(), uid);
    let mut buf = Vec::new();
    while !buf.ends_with(b"\n") {
        let Ok(b) = socket.read_u8().await else {
            return;
        };
        buf.push(b);
        assert!(buf.len() <= 384);
    }
    let preface = std::str::from_utf8(&buf).unwrap();
    let fields: Vec<_> = preface.split_whitespace().collect();
    assert_eq!(fields[0], "KOI/1");
    assert_eq!(fields[2], expected);
    assert_eq!(fields[3].len(), 32);
    socket
        .write_all(format!("READY {preface}").as_bytes())
        .await
        .unwrap();
    if fields[1] == "probe" {
        let _ = socket.read_u8().await;
        return;
    }
    let class = fields[1].to_owned();
    let mut req = Vec::new();
    while !req.ends_with(b"\r\n\r\n") {
        req.push(socket.read_u8().await.unwrap());
        assert!(req.len() < 8192);
    }
    let head = std::str::from_utf8(&req).unwrap().to_ascii_lowercase();
    if class == "member" {
        assert!(!head.contains("authorization:"));
        assert!(!head.contains("x-koi-caller:"));
        assert!(!head.contains("forwarded:"));
        assert!(!head.contains("x-forwarded-for:"));
        assert!(head.contains(&format!("host: {expected}")));
    }
    log.send(class.clone()).await.unwrap();
    socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: sample\n\n").await.unwrap();
    if head.starts_with("get /blocked ") {
        // The reader stops after the first event. Keep the producer
        // busy until cancellation reaches its private connection.
        while socket.write_all(&[0; 16384]).await.is_ok() {}
        close.send("blocked".to_owned()).await.unwrap();
    } else {
        assert!(socket.read_u8().await.is_err());
        close.send(class).await.unwrap();
    }
}

async fn expect_disconnect(rx: &mut tokio::sync::mpsc::Receiver<String>, expected: &str) {
    let event = timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("consumer disconnect deadline");
    assert_eq!(event.as_deref(), Some(expected));
}

async fn exercise() {
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let uid = std::fs::metadata("/proc/self").unwrap().uid();
    let target = CertmeshNode::start(addr(), "garden", Kernel::new(), None).unwrap();
    use crate::kernel::clock::{Clock, ManualClock, SystemClock};
    let viewer_clock = ManualClock::new(SystemClock.now_ms());
    let viewer = CertmeshNode::start(
        addr(),
        "desk",
        Kernel::with_clock(viewer_clock.clone()),
        None,
    )
    .unwrap();
    target
        .found_space(FoundSpaceRequest {
            name: "Lab".into(),
            suffix: "lab.internal".into(),
            mode: RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .unwrap();
    let invite = target.open_invite(vec![]).unwrap();
    let joined = viewer
        .join_and_knock(JoinSpaceRequest {
            join_string: invite.join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
        .unwrap();
    target
        .admit_batch(AdmitBatchRequest {
            request_ids: vec![joined.request.request_id],
        })
        .unwrap();
    viewer.sync_with_peer(target.peer_addr()).await.unwrap();
    viewer.space_summary().unwrap();

    let a = TcpListener::bind(addr()).await.unwrap();
    let b = TcpListener::bind(addr()).await.unwrap();
    let target_addr = a.local_addr().unwrap();
    let browser_addr = b.local_addr().unwrap();
    let socket = tmp.path().join("consumer.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let prefix = format!("test{:x}", rand::random::<u32>());
    let fqdn = format!("{prefix}.protected.garden.lab.internal");
    let expected = fqdn.clone();
    let (log, mut events) = tokio::sync::mpsc::channel(32);
    let (close, mut disconnected) = tokio::sync::mpsc::channel(32);
    let app = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            tasks.spawn(synthetic_consumer(
                socket,
                uid,
                expected.clone(),
                log.clone(),
                close.clone(),
            ));
        }
    });
    let target_file = tmp.path().join("target.json");
    let browser_file = tmp.path().join("viewer.json");
    let mut config = json!({"version":1,"prefix":prefix,"listen":target_addr,"endpoint":{"role":"target","socket":socket,"consumer_uid":uid,"local_uid":uid}});
    let save = |cfg: &serde_json::Value| {
        std::fs::write(&target_file, serde_json::to_vec(cfg).unwrap()).unwrap()
    };
    save(&config);
    let token = hex_encode(&rand::random::<[u8; 32]>());
    let viewer_config = json!({"version":1,"prefix":prefix,"listen":browser_addr,"endpoint":{"role":"viewer","target":"garden","target_id":target.local_key_id().0,"address":target_addr,"access_sha256":sha256_hex(token.as_bytes())}});
    std::fs::write(&browser_file, serde_json::to_vec(&viewer_config).unwrap()).unwrap();
    drop((a, b));
    let server = ProtectedRoute::start(target_file.clone(), target.clone()).unwrap();
    let first = next_state(&server, "active").await;
    let client = ProtectedRoute::start(browser_file.clone(), viewer.clone()).unwrap();
    let info = next_state(&client, "listening").await;
    let host = format!("{prefix}.garden.via.desk.lab.internal");
    let authority = format!("{host}:{}", browser_addr.port());
    assert_eq!(info.browser_url, Some(format!("https://{authority}/")));
    assert_eq!(first.fqdn.as_ref(), Some(&fqdn));
    assert_eq!(info.fqdn, first.fqdn);
    let report = serde_json::to_string(&info).unwrap();
    assert!(!report.contains(&token));
    assert!(!report.contains(&sha256_hex(token.as_bytes())));
    assert!(!report.contains(&target.local_key_id().0));

    let local_addr =
        std::os::unix::net::SocketAddr::from_abstract_name(format!("koi-v1-{prefix}").as_bytes())
            .unwrap();
    let socket = std::os::unix::net::UnixStream::connect_addr(&local_addr).unwrap();
    socket.set_nonblocking(true).unwrap();
    let mut local = tokio::net::UnixStream::from_std(socket).unwrap();
    assert_eq!(local.peer_cred().unwrap().uid(), uid);
    local
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(events.recv().await.unwrap(), "local");
    receive(&mut local, b"data: sample\n\n").await;
    drop(local);
    expect_disconnect(&mut disconnected, "local").await;

    let root = target.web_root_pem().unwrap();
    let mut guest = route_tls::connector(&root)
        .unwrap()
        .connect(
            ServerName::try_from(fqdn.clone()).unwrap(),
            TcpStream::connect(target_addr).await.unwrap(),
        )
        .await
        .unwrap();
    guest
        .write_all(viewer.local_key_id().0.as_bytes())
        .await
        .unwrap();
    let mut challenge = vec![0; 16 + ML_DSA_65_SIGNATURE_LEN];
    guest.read_exact(&mut challenge).await.unwrap();
    guest
        .write_all(&vec![0; ML_DSA_65_SIGNATURE_LEN])
        .await
        .unwrap();
    assert!(guest.read_u8().await.is_err());
    assert!(events.try_recv().is_err());

    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
        .unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let connect = || async {
        connector
            .connect(
                ServerName::try_from(host.clone()).unwrap(),
                TcpStream::connect(browser_addr).await.unwrap(),
            )
            .await
            .unwrap()
    };
    let mut browser = connect().await;
    browser
        .write_all(format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    receive(&mut browser, b"401 Unauthorized").await;
    let auth = STANDARD.encode(format!("koi:{token}"));
    let req = format!(
        "GET /stream HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Basic {auth}\r\nX-Koi-Caller: local\r\nForwarded: for=127.0.0.1\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n"
    );
    browser
        .write_all(
            req.replace(
                "GET /stream HTTP/1.1",
                "GET /stream HTTP/1.1\r\nOrigin: https://foreign.invalid",
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    receive(&mut browser, b"403 Forbidden").await;
    assert!(events.try_recv().is_err());
    browser.write_all(req.as_bytes()).await.unwrap();
    receive(&mut browser, b"data: sample\n\n").await;
    assert_eq!(events.recv().await.unwrap(), "member");
    drop(browser);
    expect_disconnect(&mut disconnected, "member").await;

    let mut blocked = connect().await;
    blocked
        .write_all(req.replace("/stream", "/blocked").as_bytes())
        .await
        .unwrap();
    receive(&mut blocked, b"data: sample\n\n").await;
    assert_eq!(events.recv().await.unwrap(), "member");
    config["version"] = json!(2);
    save(&config);
    expect_disconnect(&mut disconnected, "blocked").await;
    drop(blocked);
    next_state(&server, "unavailable").await;
    assert!(TcpStream::connect(target_addr).await.is_err());
    config["version"] = json!(1);
    config["endpoint"]["consumer_uid"] = json!(uid + 1);
    save(&config);
    let mut status = server.subscribe();
    timeout(
        DEADLINE,
        status.wait_for(|s| s.reason == Some("channel_unavailable")),
    )
    .await
    .unwrap()
    .unwrap();
    config["endpoint"]["consumer_uid"] = json!(uid);
    save(&config);
    let second = next_state(&server, "active").await;
    assert_ne!(first.generation, second.generation);
    // Expiry must also cancel from the viewer side with a healthy target.
    let mut expired = connect().await;
    expired.write_all(req.as_bytes()).await.unwrap();
    receive(&mut expired, b"data: sample\n\n").await;
    assert_eq!(events.recv().await.unwrap(), "member");
    viewer_clock.advance_ms(172_800_000);
    let _ = timeout(Duration::from_secs(1), async {
        assert_eq!(disconnected.recv().await.as_deref(), Some("member"));
        expired.read_to_end(&mut Vec::new()).await
    })
    .await
    .expect("expiry deadline");
    next_state(&client, "unavailable").await;
    viewer_clock.set_ms(SystemClock.now_ms());
    next_state(&client, "listening").await;
    let mut live = connect().await;
    live.write_all(req.as_bytes()).await.unwrap();
    receive(&mut live, b"data: sample\n\n").await;
    assert_eq!(events.recv().await.unwrap(), "member");
    target
        .remove_member(RemoveMemberRequest {
            machine_key_id: viewer.local_key_id().0,
        })
        .unwrap();
    let mut rest = vec![];
    let _ = timeout(Duration::from_secs(1), async {
        assert_eq!(disconnected.recv().await.as_deref(), Some("member"));
        live.read_to_end(&mut rest).await
    })
    .await
    .expect("revocation deadline");
    assert!(events.try_recv().is_err());
    // Wait for the replacement generation before reconnecting with the
    // removed ID. An unavailable listener would give a false positive.
    let mut status = server.subscribe();
    timeout(
        DEADLINE,
        status.wait_for(|s| s.state == "active" && s.generation != second.generation),
    )
    .await
    .unwrap()
    .unwrap();
    let mut removed = route_tls::connector(&root)
        .unwrap()
        .connect(
            ServerName::try_from(fqdn).unwrap(),
            TcpStream::connect(target_addr).await.unwrap(),
        )
        .await
        .unwrap();
    removed
        .write_all(viewer.local_key_id().0.as_bytes())
        .await
        .unwrap();
    assert!(removed.read_u8().await.is_err());
    assert!(events.try_recv().is_err());
    app.abort();
    next_state(&server, "unavailable").await;
    std::fs::remove_file(&browser_file).unwrap();
    next_state(&client, "unavailable").await;
    drop((client, server));
    viewer.shutdown().await;
    target.shutdown().await;
}

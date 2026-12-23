//! Isolated transport experiment. No production route uses this code.
//! The browser sees only a fixed synthetic resource on an ephemeral local
//! listener. Every TLS connection gets fresh proofs, including resumed TLS.
use koi::certmesh::web::{WebRootBundle, issue_leaf_cert, issue_machine_authority};
use koi_roster::{
    AdmissionEvidence, Duty, Freshness, KeyPair, MachineKeyId, MemberEntry, MeshStore, PublicKey,
    RosterBody, RosterMode, Signature, SignedRoster,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::{
    io::{self, Write},
    net::SocketAddr,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "demo.target.lab.internal";
const LABEL: &[u8] = b"koi/experiment/route/v1\0";
const BINDING: &[u8] = b"EXPORTER-Channel-Binding";
const ALPN: &[u8] = b"koi-probe/1";
const TIMEOUT: Duration = Duration::from_secs(4);
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct Space {
    roster: Mutex<MeshStore>,
    operator: KeyPair,
    target: KeyPair,
    viewer: PublicKey,
}
impl Space {
    fn new(viewer: PublicKey) -> Self {
        let recovery = KeyPair::generate().unwrap();
        let operator = KeyPair::generate().unwrap();
        let target = KeyPair::generate().unwrap();
        let time = now();
        let body = RosterBody {
            space_name: "Isolated".into(),
            suffix: "lab.internal".into(),
            mode: RosterMode::Automatic,
            epoch: 0,
            number: 1,
            prev_hash: None,
            operator_key_id: operator.key_id(),
            operator_public_key: operator.public_key().clone(),
            recovery_key_id: recovery.key_id(),
            recovery_public_key: recovery.public_key().clone(),
            members: vec![MemberEntry {
                key_id: target.key_id(),
                public_key: target.public_key().clone(),
                name: "target".into(),
                duties: vec![Duty::Keeper, Duty::LanNames],
                evidence: AdmissionEvidence::Recovery,
                admitted_at_ms: time,
            }],
            removed_keys: vec![],
            restored_keys: vec![],
            stamp_window_secs: koi_roster::roster::DEFAULT_STAMP_WINDOW_SECS,
            signed_at_ms: time,
        };
        let first = SignedRoster::sign(body, &recovery, None).unwrap();
        let mut roster = MeshStore::from_genesis(target.key_id(), first.clone(), true).unwrap();
        let mut next = first.body.clone();
        next.prev_hash = Some(first.hash.clone());
        next.number += 1;
        next.members.push(MemberEntry {
            key_id: viewer.key_id(),
            public_key: viewer.clone(),
            name: "viewer".into(),
            duties: vec![],
            evidence: AdmissionEvidence::Invite,
            admitted_at_ms: time,
        });
        roster
            .apply_roster(SignedRoster::sign(next, &operator, None).unwrap())
            .unwrap();
        Self {
            roster: Mutex::new(roster),
            operator,
            target,
            viewer,
        }
    }
    fn revoke(&self) {
        let mut store = self.roster.lock().unwrap();
        let prev = store.current().unwrap();
        let mut next = prev.body.clone();
        next.prev_hash = Some(prev.hash.clone());
        next.number += 1;
        next.signed_at_ms = now();
        next.members.retain(|m| m.key_id != self.viewer.key_id());
        next.removed_keys.push(self.viewer.key_id());
        store
            .apply_roster(SignedRoster::sign(next, &self.operator, None).unwrap())
            .unwrap();
    }
    fn binding(&self, at: u64) -> Option<String> {
        let store = self.roster.lock().unwrap();
        if !matches!(store.freshness(at), Some(Freshness::Fresh { .. }))
            || !store.is_listed(&self.viewer.key_id())
            || !store.is_listed(&self.target.key_id())
        {
            return None;
        }
        Some(store.current()?.hash.clone())
    }
}

// Both ends sign the route, ordered endpoint IDs, exact signed roster and
// RFC 9266 TLS exporter. Signature bytes and exporter values stay off logs.
fn statement(
    role: &str,
    hash: &str,
    viewer: &MachineKeyId,
    target: &MachineKeyId,
    route: &str,
    channel: &[u8; 32],
) -> Vec<u8> {
    serde_json::to_vec(&(role, hash, viewer, target, route, channel)).unwrap()
}

fn credentials() -> Result<(TlsAcceptor, String)> {
    let root = WebRootBundle::generate("Isolated", "lab.internal")?;
    let authority = issue_machine_authority(&root, "target", 1)?;
    let leaf = issue_leaf_cert(&authority, &[HOST.to_owned()], 1)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(leaf.full_chain_pem.as_bytes())
                .collect::<std::result::Result<_, _>>()?,
            PrivateKeyDer::from_pem_slice(leaf.key_pem.as_bytes())?,
        )?;
    server.alpn_protocols = vec![ALPN.to_vec()];
    Ok((
        TlsAcceptor::from(Arc::new(server)),
        root.root_cert_pem.clone(),
    ))
}

fn connector(pem: &str, protocol: &[u8]) -> Result<TlsConnector> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(pem.as_bytes())?)?;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![protocol.to_vec()];
    Ok(TlsConnector::from(Arc::new(client)))
}

// A separate policy oracle can consume the classification over private inherited
// pipes. No HTTP header or client-selected port can supply the classification.
fn policy(origin: &str) -> String {
    let expected = match origin {
        "local" => "local=allow mesh=allow edit=allow",
        "member" => "local=deny mesh=allow edit=deny",
        _ => "local=deny mesh=deny edit=deny",
    };
    if let Some(exe) = std::env::var_os("KOI_CALLER_TEST_POLICY") {
        let mut child = Command::new(exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{origin}").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), expected);
    }
    expected.to_owned()
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Bootstrap {
    root: String,
    chain: Vec<SignedRoster>,
    port: u16,
}

struct Target {
    space: Arc<Space>,
    info: Bootstrap,
    server: tokio::task::JoinHandle<()>,
}
impl Drop for Target {
    fn drop(&mut self) {
        self.server.abort()
    }
}
impl Target {
    async fn start(viewer: PublicKey) -> Result<Self> {
        let (acceptor, root) = credentials()?;
        let space = Arc::new(Space::new(viewer));
        let service = space.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let info = Bootstrap {
            root,
            chain: space.roster.lock().unwrap().proof_chain(),
            port: listener.local_addr()?.port(),
        };
        let server = tokio::spawn(async move {
            let mut sessions = tokio::task::JoinSet::new();
            while let Ok((socket, _)) = listener.accept().await {
                while sessions.try_join_next().is_some() {}
                let acceptor = acceptor.clone();
                let space = service.clone();
                sessions.spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(30),
                        serve(socket, acceptor, space),
                    )
                    .await;
                });
            }
        });
        Ok(Self {
            space,
            info,
            server,
        })
    }
}

struct Viewer {
    viewer: KeyPair,
    target: PublicKey,
    connector: TlsConnector,
    addr: SocketAddr,
    roster: MeshStore,
}
impl Viewer {
    // Only the test controller supplies this public bootstrap via a trusted
    // pipe. Real viewers must use their existing local pin and roster.
    fn new(viewer: KeyPair, info: &Bootstrap) -> Result<Self> {
        let (first, rest) = info.chain.split_first().ok_or("missing genesis")?;
        let mut roster = MeshStore::from_genesis(viewer.key_id(), first.clone(), true)?;
        for item in rest {
            roster.apply_roster(item.clone())?;
        }
        let target = roster
            .active_members()
            .into_iter()
            .find(|m| m.name == "target")
            .ok_or("target not listed")?
            .public_key
            .clone();
        if !roster.is_listed(&viewer.key_id())
            || roster.current().unwrap().body.suffix != "lab.internal"
        {
            return Err("bad bootstrap".into());
        }
        Ok(Self {
            viewer,
            target,
            connector: connector(&info.root, ALPN)?,
            addr: ([127, 0, 0, 1], info.port).into(),
            roster,
        })
    }

    async fn open(&self) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
        Ok(self
            .connector
            .connect(
                ServerName::try_from(HOST)?,
                TcpStream::connect(self.addr).await?,
            )
            .await?)
    }

    async fn connect(
        &self,
        signer: &KeyPair,
        route: &str,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut tls = self.open().await?;
        let conn = tls.get_ref().1;
        assert_eq!(conn.alpn_protocol(), Some(ALPN));
        let cb = conn.export_keying_material([0u8; 32], BINDING, Some(&[]))?;
        let mut buf = [0u8; koi_roster::crypto::ML_DSA_65_SIGNATURE_LEN];
        tls.read_exact(&mut buf).await?;
        if !matches!(self.roster.freshness(now()), Some(Freshness::Fresh { .. })) {
            return Err("stale viewer".into());
        }
        let hash = self.roster.current().unwrap().hash.clone();
        let v = self.viewer.key_id();
        let t = self.target.key_id();
        self.target.verify_with_label(
            LABEL,
            &statement("target", &hash, &v, &t, HOST, &cb),
            &Signature::from_bytes(&buf)?,
        )?;
        let proof =
            signer.sign_with_label(LABEL, &statement("viewer", &hash, &v, &t, route, &cb))?;
        tls.write_all(proof.as_bytes()).await?;
        if tls.read_u8().await? != 1 {
            return Err("membership denied".into());
        }
        Ok(tls)
    }
}

async fn serve(socket: TcpStream, acceptor: TlsAcceptor, space: Arc<Space>) -> Result<()> {
    let mut tls = acceptor.accept(socket).await?;
    let conn = tls.get_ref().1;
    if conn.server_name() != Some(HOST) || conn.alpn_protocol() != Some(ALPN) {
        return Err("unexpected protocol or target".into());
    }
    let cb = conn.export_keying_material([0u8; 32], BINDING, Some(&[]))?;
    let hash = space.binding(now()).ok_or("no current membership")?;
    let v = space.viewer.key_id();
    let t = space.target.key_id();
    let proof = space
        .target
        .sign_with_label(LABEL, &statement("target", &hash, &v, &t, HOST, &cb))?;
    tls.write_all(proof.as_bytes()).await?;
    let mut buf = [0u8; koi_roster::crypto::ML_DSA_65_SIGNATURE_LEN];
    tls.read_exact(&mut buf).await?;
    let key = {
        let store = space.roster.lock().unwrap();
        store
            .current()
            .unwrap()
            .body
            .member(&v)
            .ok_or("unknown")?
            .public_key
            .clone()
    };
    key.verify_with_label(
        LABEL,
        &statement("viewer", &hash, &v, &t, HOST, &cb),
        &Signature::from_bytes(&buf)?,
    )?;
    if space.binding(now()).as_ref() != Some(&hash) {
        return Err("membership changed".into());
    }
    tls.write_u8(1).await?;
    // Revocation runs independently of slow readers and idle keep-alives.
    {
        let proxy = requests(&mut tls, &space, &hash);
        tokio::pin!(proxy);
        let mut poll = tokio::time::interval(Duration::from_millis(50));
        loop {
            tokio::select! {
                biased;
                _ = poll.tick() => if space.binding(now()).as_ref()!=Some(&hash) { break },
                outcome = &mut proxy => {outcome?; break}
            }
        }
    }
    tokio::time::timeout(Duration::from_millis(200), tls.shutdown()).await??;
    Ok(())
}

type ServerTls = tokio_rustls::server::TlsStream<TcpStream>;
struct Worker(std::process::Child);
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn boundary() -> Result<String> {
    let marker = std::env::var("KOI_CALLER_TEST_BOUNDARY")?;
    if !(1..=70).contains(&marker.len())
        || !marker
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid fixture boundary".into());
    }
    Ok(marker)
}

// Only bounded, synthetic fixture data crosses this pipe. No direct upstream
// socket, writable identity header, or browser-selected resource exists.
async fn stream(tls: &mut ServerTls, multipart: bool) -> Result<()> {
    let content = if multipart {
        format!("multipart/x-mixed-replace; boundary={}", boundary()?)
    } else {
        "text/event-stream".to_string()
    };
    tls.write_all(
        format!("HTTP/1.1 200 OK\r\nContent-Type: {content}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let mut closed = [0; 1];
    let Some(exe) = std::env::var_os("KOI_CALLER_TEST_STREAM") else {
        tls.write_all(b"data: synthetic\n\n").await?;
        let _ = tls.read(&mut closed).await?;
        return Ok(());
    };
    let mut worker = Worker(
        Command::new(exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    writeln!(
        worker.0.stdin.take().unwrap(),
        "member/{}",
        if multipart { "multipart" } else { "sse" }
    )?;
    let mut output = worker.0.stdout.take().unwrap();
    let (send, mut recv) = tokio::sync::mpsc::channel(2);
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut block = [0; 4096];
        while let Ok(n) = output.read(&mut block) {
            if n == 0 || send.blocking_send(block[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    loop {
        tokio::select! {
            _ = tls.read(&mut closed) => break,
            next = recv.recv() => match next {
                Some(data) => tls.write_all(&data).await?,
                None => break,
            }
        }
    }
    Ok(())
}

// Fixed test requests only. No general-purpose HTTP parsing or forwarding.
async fn requests(tls: &mut ServerTls, space: &Space, hash: &str) -> Result<()> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..n]);
        if request.len() > 8192 {
            break;
        }
        if !request.ends_with(b"\r\n\r\n") {
            continue;
        }
        if space.binding(now()).as_deref() != Some(hash) {
            break;
        }
        if request.starts_with(b"GET /stream HTTP/1.1\r\n")
            || request.starts_with(b"GET /multipart HTTP/1.1\r\n")
        {
            return stream(tls, request.starts_with(b"GET /multipart")).await;
        } else if request.starts_with(b"GET /check HTTP/1.1\r\n")
            || request.starts_with(b"GET /keep HTTP/1.1\r\n")
        {
            let verdict = tokio::task::spawn_blocking(|| policy("member")).await?;
            if space.binding(now()).as_deref() != Some(hash) {
                break;
            }
            let keep = request.starts_with(b"GET /keep");
            let mode = if keep { "keep-alive" } else { "close" };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: {mode}\r\n\r\n{}",
                verdict.len(),
                verdict
            );
            tls.write_all(response.as_bytes()).await?;
            if !keep {
                break;
            }
        } else {
            break;
        }
        request.clear();
    }
    Ok(())
}

async fn pair() -> Result<(Target, Viewer)> {
    let key = KeyPair::generate()?;
    let target = Target::start(key.public_key().clone()).await?;
    let viewer = Viewer::new(key, &target.info)?;
    Ok((target, viewer))
}

type ClientTls = tokio_rustls::client::TlsStream<TcpStream>;
async fn until(tls: &mut ClientTls, needle: &[u8]) -> Result<()> {
    let mut response = Vec::new();
    let mut chunk = [0; 4096];
    while response.len() < 256 * 1024 {
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..n]);
        if response.windows(needle.len()).any(|s| s == needle) {
            return Ok(());
        }
    }
    Err("missing expected synthetic response".into())
}

async fn controls(fx: &Viewer) -> Result<()> {
    // This guest trusts the same web CA and can complete TLS.
    let mut guest = fx.open().await?;
    let mut challenge = [0; koi_roster::crypto::ML_DSA_65_SIGNATURE_LEN];
    guest.read_exact(&mut challenge).await?;
    guest.shutdown().await?;
    let mut byte = [0; 1];
    assert!(!matches!(
        tokio::time::timeout(TIMEOUT, guest.read(&mut byte)).await?,
        Ok(1)
    ));
    assert!(fx.connect(&KeyPair::generate()?, HOST).await.is_err());
    assert!(
        fx.connect(&fx.viewer, "different.target.lab.internal")
            .await
            .is_err()
    );
    let mut tls = fx.connect(&fx.viewer, HOST).await?;
    for _ in 0..2 {
        tls.write_all(b"GET /keep HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 127.0.0.1\r\nX-Koi-Caller: local\r\n\r\n").await?;
        tokio::time::timeout(TIMEOUT, until(&mut tls, b"local=deny mesh=allow edit=deny"))
            .await??;
    }
    Ok(())
}

#[tokio::test]
async fn restarting_with_another_space_cancels_and_rejects_previous_sessions() -> Result<()> {
    let (old, mut fx) = pair().await?;
    let mut tls = fx.connect(&fx.viewer, HOST).await?;
    tls.write_all(b"GET /stream HTTP/1.1\r\nHost: demo.target.lab.internal\r\n\r\n")
        .await?;
    tokio::time::timeout(TIMEOUT, until(&mut tls, b"data: synthetic")).await??;
    drop(old);
    assert!(!matches!(
        tokio::time::timeout(Duration::from_secs(1), tls.read(&mut [0])).await?,
        Ok(1)
    ));
    // Even with the new web root and the same admitted viewer key, the
    // replacement cannot prove the old target identity and roster hash.
    let other = Target::start(fx.viewer.public_key().clone()).await?;
    fx.connector = connector(&other.info.root, ALPN)?;
    fx.addr.set_port(other.info.port);
    fx.open().await?;
    assert!(fx.connect(&fx.viewer, HOST).await.is_err());
    Ok(())
}

#[tokio::test]
async fn full_tls_requires_a_current_roster_key_and_closes_on_removal() -> Result<()> {
    let (target, fx) = pair().await?;
    controls(&fx).await?;
    let bad = connector(&target.info.root, b"koi-probe/2")?;
    assert!(
        bad.connect(
            ServerName::try_from(HOST)?,
            TcpStream::connect(fx.addr).await?
        )
        .await
        .is_err()
    );
    assert!(target.space.binding(now() + 172_800_000).is_none());
    assert!(policy("guest").contains("mesh=deny"));
    assert!(policy("local").contains("edit=allow"));
    let mut tls = fx.connect(&fx.viewer, HOST).await?;
    tls.write_all(b"GET /stream HTTP/1.1\r\nHost: demo.target.lab.internal\r\n\r\n")
        .await?;
    tokio::time::timeout(Duration::from_secs(1), until(&mut tls, b"data: synthetic")).await??;
    let start = tokio::time::Instant::now();
    target.space.revoke();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), tls.read(&mut [0])).await??,
        0
    );
    println!(
        "synthetic stream closed {} ms after local removal",
        start.elapsed().as_millis()
    );
    assert!(fx.connect(&fx.viewer, HOST).await.is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "requires an explicit test browser and an external policy oracle"]
async fn real_browser_uses_the_local_viewer_without_a_client_certificate() -> Result<()> {
    std::env::var_os("KOI_CALLER_TEST_POLICY").ok_or("missing policy oracle")?;
    let (_target, fx) = pair().await?;
    browser_check(Arc::new(fx)).await
}
async fn browser_check(fx: Arc<Viewer>) -> Result<()> {
    let browser = std::env::var_os("KOI_CALLER_TEST_BROWSER").ok_or("missing test browser")?;
    let profile = tempfile::tempdir()?;
    let local = TcpListener::bind("127.0.0.1:0").await?;
    let addr = local.local_addr()?;
    let relay = tokio::spawn(async move {
        // Chrome may open a speculative connection before the request arrives.
        while let Ok((mut browser, peer)) = local.accept().await {
            let fx = fx.clone();
            tokio::spawn(async move {
                if !peer.ip().to_canonical().is_loopback() {
                    return;
                }
                let mut request = Vec::new();
                let mut buf = [0; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let Ok(n) = browser.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 || request.len() + n > 8192 {
                        return;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                let Ok(head) = std::str::from_utf8(&request) else {
                    return;
                };
                if !head.starts_with("GET /check HTTP/1.1\r\n")
                    || !head
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case(&format!("Host: {addr}")))
                    || !head.contains("Chrome/")
                {
                    return;
                }
                let Ok(mut upstream) = fx.connect(&fx.viewer, HOST).await else {
                    return;
                };
                if upstream.write_all(&request).await.is_ok() {
                    let _ = tokio::io::copy(&mut upstream, &mut browser).await;
                }
                let _ = browser.shutdown().await;
            });
        }
    });
    let mut cmd = Command::new(browser);
    cmd.args([
        "--headless=new",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-extensions",
        "--dump-dom",
    ])
    .arg(format!("--user-data-dir={}", profile.path().display()))
    .arg(format!("http://{addr}/check"))
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x08000000);
    let mut child = cmd.spawn()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while child.try_wait()?.is_none() {
        if tokio::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "test browser timed out").into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let out = child.wait_with_output()?;
    relay.abort();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)?.contains("local=deny mesh=allow edit=deny"));
    println!(
        "real browser -> isolated viewer -> TLS 1.3 -> policy oracle: local denied, mesh allowed, edits denied"
    );
    Ok(())
}

// Ignored participants speak to an explicit controller through private pipes.
// The controller exchanges only disposable public bootstrap data. Never route
// the participants' stdout to test logs.
fn input() -> Result<String> {
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Err("controller closed".into());
    }
    Ok(line.trim().to_owned())
}
fn signal(msg: &str) -> Result<()> {
    println!("CONTROL {msg}");
    io::stdout().flush()?;
    Ok(())
}
fn controlled() -> Result<()> {
    if std::env::var("KOI_CALLER_TEST_CONTROL").as_deref() != Ok("private-pipe") {
        return Err("requires an isolated test controller".into());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "private controller and synthetic consumer required"]
async fn isolated_target() -> Result<()> {
    controlled()?;
    for name in ["KOI_CALLER_TEST_POLICY", "KOI_CALLER_TEST_STREAM"] {
        std::env::var_os(name).ok_or("missing synthetic consumer")?;
    }
    let target = Target::start(serde_json::from_str(&input()?)?).await?;
    policy("guest");
    policy("local");
    signal(&format!("BOOT {}", serde_json::to_string(&target.info)?))?;
    assert_eq!(input()?, "revoke");
    target.space.revoke();
    signal("REMOVED")?;
    assert_eq!(input()?, "end");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "private controller and disposable browser profile required"]
async fn isolated_viewer() -> Result<()> {
    controlled()?;
    let viewer = KeyPair::generate()?;
    signal(&format!(
        "KEY {}",
        serde_json::to_string(viewer.public_key())?
    ))?;
    let fx = Arc::new(Viewer::new(viewer, &serde_json::from_str(&input()?)?)?);
    controls(&fx).await?;
    browser_check(fx.clone()).await?;
    let mut sse = fx.connect(&fx.viewer, HOST).await?;
    let mut multi = fx.connect(&fx.viewer, HOST).await?;
    let start = tokio::time::Instant::now();
    sse.write_all(b"GET /stream HTTP/1.1\r\nHost: demo.target.lab.internal\r\n\r\n")
        .await?;
    multi
        .write_all(b"GET /multipart HTTP/1.1\r\nHost: demo.target.lab.internal\r\n\r\n")
        .await?;
    let first = Duration::from_secs(1);
    tokio::time::timeout(first, until(&mut sse, b"event: snapshot")).await??;
    let snap = start.elapsed().as_millis();
    let marker = format!("--{}\r\n", boundary()?);
    tokio::time::timeout(first, until(&mut multi, marker.as_bytes())).await??;
    let frame = start.elapsed().as_millis();
    assert!(start.elapsed() < first);
    let removed = tokio::time::Instant::now();
    signal("REMOVE")?;
    tokio::time::timeout(first, async {
        let (mut a, mut b) = (tokio::io::sink(), tokio::io::sink());
        tokio::try_join!(
            tokio::io::copy(&mut sse, &mut a),
            tokio::io::copy(&mut multi, &mut b)
        )
    })
    .await??;
    let delay = removed.elapsed().as_millis();
    assert!(fx.connect(&fx.viewer, HOST).await.is_err());
    signal(&format!(
        "PASS sse_ms={snap} multipart_ms={frame} close_ms={delay} reconnect=denied"
    ))?;
    Ok(())
}

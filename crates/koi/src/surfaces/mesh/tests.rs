use super::*;
#[cfg(unix)]
use koi_wire::sanitize_dns_label;
#[test]
fn ipc_never_takes_a_role_host_override_or_address() {
    let pin = "ab".repeat(32);
    let valid = format!("KOI/2 connect demo.host.internal {pin}\n");
    assert!(parse_connect(&valid).is_ok());
    for invalid in [
        valid.replace("connect", "member"),
        valid.replace("demo.", "../"),
        valid.replace("demo.", "koi."),
        valid.replace("demo.", "Demo."),
        valid.replace("host.", "host.."),
        valid.replace("internal", "internal:443"),
        valid.replace(&pin, &pin.to_uppercase()),
        valid.replace('\n', " 127.0.0.1\n"),
        valid.replace('\n', "\r\n"),
    ] {
        assert!(parse_connect(&invalid).is_err(), "{invalid}")
    }
}

use crate::kernel::clock::{Clock, ManualClock, SystemClock};

fn addr() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

async fn enrolled_pair() -> (Arc<CertmeshNode>, Arc<CertmeshNode>, Arc<ManualClock>) {
    use crate::certmesh::{AdmitBatchRequest, FoundSpaceRequest, JoinSpaceRequest};
    use crate::kernel::Kernel;
    use koi_roster::RosterMode;
    let a = CertmeshNode::start(addr(), "garden", Kernel::new(), None).unwrap();
    let clock = ManualClock::new(SystemClock.now_ms());
    let b = CertmeshNode::start(addr(), "desk", Kernel::with_clock(clock.clone()), None).unwrap();
    a.found_space(FoundSpaceRequest {
        name: "Lab".into(),
        suffix: "lab.internal".into(),
        mode: RosterMode::Automatic,
        recovery_words: None,
        machine_name: None,
    })
    .unwrap();
    let invite = a.open_invite(vec![]).unwrap();
    let pending = b
        .join_and_knock(JoinSpaceRequest {
            join_string: invite.join_string,
            machine_name: None,
            address_hint: None,
        })
        .await
        .unwrap();
    a.admit_batch(AdmitBatchRequest {
        request_ids: vec![pending.request.request_id],
    })
    .unwrap();
    b.sync_with_peer(a.peer_addr()).await.unwrap();
    (a, b, clock)
}

#[cfg(unix)]
#[path = "../../../../koi-wire/examples/member_service/protocol.rs"]
mod consumer;

#[cfg(unix)]
mod unix {
    const TICK: Duration = Duration::from_millis(100);
    use super::*;
    use crate::certmesh::RemoveMemberRequest;
    use crate::network::route_tls::{self, MESH_PROTOCOL};
    use crate::network::tls_front::{TlsFrontDoor, TlsRouteTable, TlsRouteTarget};
    use crate::surfaces::https::{IngressRouteRow, MeshRouteRow};
    use koi_roster::crypto::ML_DSA_65_SIGNATURE_LEN;
    use rustls::pki_types::ServerName;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

    struct Host {
        node: Arc<CertmeshNode>,
        info: watch::Sender<HttpsInfoResponse>,
        _ipc: Listener,
        dir: tempfile::TempDir,
        app: UnixListener,
        plain: TcpListener,
        front: TlsFrontDoor,
        name: String,
    }
    impl Host {
        async fn new(node: Arc<CertmeshNode>) -> Self {
            let dir = tempfile::tempdir_in("/tmp").unwrap();
            let path = dir.path().join("koi-member-demo.sock");
            let app = UnixListener::bind(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let plain = TcpListener::bind(addr()).await.unwrap();
            // Roster adoption and delivery of the machine authority are distinct events.
            let mut certificates = node.subscribe_web_cert();
            timeout(Duration::from_secs(5), async {
                while node.web_root_pem().is_none() {
                    certificates.changed().await.unwrap();
                }
            })
            .await
            .expect("member web authority");
            let space = node.space_summary().unwrap();
            let label = sanitize_dns_label(&space.local_machine_name);
            let suffix = space.suffix;
            let name = format!("demo.{label}.{suffix}");
            let leaf = node
                .issue_member_leaf(
                    &label,
                    &[format!("{label}.{suffix}"), format!("*.{label}.{suffix}")],
                    2,
                )
                .unwrap();
            let table = TlsRouteTable::new();
            let upstream = plain.local_addr().unwrap();
            table.replace_all(
                [(name.clone(), TlsRouteTarget::simple(upstream))].into(),
                None,
            );
            let routes = vec![IngressRouteRow {
                prefix: "demo".into(),
                fqdn: name.clone(),
                url: format!("https://{name}/"),
                upstream: upstream.to_string(),
                source: "operator".into(),
                loopback_only: false,
                service_id: None,
                endpoint_id: None,
            }];
            let (info, rx) = watch::channel(HttpsInfoResponse {
                active: true,
                routes,
                ..Default::default()
            });
            let mut router = Router::new(node.clone(), rx, dir.path().to_owned());
            Arc::get_mut(&mut router).unwrap().local.uid = dir.path().metadata().unwrap().uid();
            let ipc = router.listen().unwrap();
            let front = TlsFrontDoor::bind_with_mesh(
                addr(),
                &leaf.full_chain_pem,
                &leaf.key_pem,
                table,
                Some(router),
            )
            .await
            .unwrap();
            Self {
                node,
                info,
                _ipc: ipc,
                dir,
                app,
                plain,
                front,
                name,
            }
        }
        fn discover(&self, peer: &Host) {
            let addr = peer.front.local_addr();
            self.info.send_modify(|i| {
                i.mesh_routes = vec![MeshRouteRow {
                    prefix: "demo".into(),
                    machine: sanitize_dns_label(
                        &peer.node.space_summary().unwrap().local_machine_name,
                    ),
                    fqdn: peer.name.clone(),
                    url: format!("https://{}/", peer.name),
                    address: addr.ip().to_string(),
                    port: addr.port(),
                    service_id: None,
                    endpoint_id: None,
                }]
            });
        }
        async fn request(&self, peer: &Host, id: &str) -> (UnixStream, String) {
            let mut client = UnixStream::connect(self.dir.path().join("koi-mesh.sock"))
                .await
                .unwrap();
            let msg = format!("KOI/2 connect {} {id}\n", peer.name);
            client.write_all(msg.as_bytes()).await.unwrap();
            (client, msg)
        }
        async fn open(&self, peer: &Host) -> (UnixStream, UnixStream) {
            let (mut client, line) = self.request(peer, &peer.node.local_key_id().0).await;
            let (mut app, _) = peer.app.accept().await.unwrap();
            let msg = read_line(&mut app).await.unwrap();
            assert_eq!(
                msg,
                format!(
                    "KOI/2 member {} {} {}\n",
                    peer.name,
                    self.node.local_key_id().0,
                    peer.node.local_key_id().0
                )
            );
            app.write_all(format!("READY {msg}").as_bytes())
                .await
                .unwrap();
            assert_eq!(
                read_line(&mut client).await.unwrap(),
                format!("READY {line}")
            );
            client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
            let mut head = [0; 16];
            app.read_exact(&mut head).await.unwrap();
            assert_eq!(&head, b"GET / HTTP/1.1\r\n");
            app.write_all(b"data: ok\n").await.unwrap();
            assert_eq!(read_line(&mut client).await.unwrap(), "data: ok\n");
            (client, app)
        }
        async fn ordinary(&self) {
            let root = self.node.web_root_pem().unwrap();
            let mut tls = route_tls::connector_for(&root, b"http/1.1")
                .unwrap()
                .connect(
                    ServerName::try_from(self.name.clone()).unwrap(),
                    TcpStream::connect(self.front.local_addr()).await.unwrap(),
                )
                .await
                .unwrap();
            tls.write_all(b"X-Koi-Caller: member\n").await.unwrap();
            let (mut raw, _) = self.plain.accept().await.unwrap();
            assert_eq!(read_line(&mut raw).await.unwrap(), "X-Koi-Caller: member\n");
            assert!(timeout(TICK, self.app.accept()).await.is_err());
        }
    }

    async fn closed((mut client, mut app): (UnixStream, UnixStream)) {
        timeout(Duration::from_secs(1), async {
            assert!(client.read_u8().await.is_err());
            assert!(app.read_u8().await.is_err());
        })
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn automatic_routes_are_duplex_proven_and_revocable() {
        timeout(Duration::from_secs(35), exercise()).await.unwrap();
    }
    #[tokio::test]
    async fn independent_consumer_rejects_removed_member_on_the_real_channel() {
        timeout(Duration::from_secs(20), async {
            let (keeper, member, _) = enrolled_pair().await;
            let a = Host::new(member).await;
            let b = Host::new(keeper).await;
            a.discover(&b);
            let own = b.node.local_key_id().0;
            let caller = a.node.local_key_id().0;
            let open = || async {
                let mut ipc = UnixStream::connect(a.dir.path().join("koi-mesh.sock"))
                    .await
                    .unwrap();
                let (connected, accepted) =
                    tokio::join!(consumer::connect(&mut ipc, &b.name, &own), async {
                        let (mut app, _) = b.app.accept().await.unwrap();
                        let who = consumer::accept(&mut app, &b.name, &own).await.unwrap();
                        assert_ne!(who, consumer::Caller::Local);
                        assert_ne!(who, consumer::Caller::Lan);
                        assert_eq!(who, consumer::Caller::Member(caller.clone()));
                        (app, who)
                    });
                connected.unwrap();
                (ipc, accepted)
            };
            let (mut ipc, (app, who)) = open().await;
            let get = format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                b.name
            );
            ipc.write_all(get.as_bytes()).await.unwrap();
            let mut response = String::new();
            let (result, body) = tokio::join!(
                consumer::serve_one(app, &b.name, who),
                ipc.read_to_string(&mut response)
            );
            result.unwrap();
            body.unwrap();
            assert!(response.ends_with(&format!("member {caller}")));
            let (ipc, (app, _)) = open().await;
            b.node
                .remove_member(RemoveMemberRequest {
                    machine_key_id: caller.clone(),
                })
                .unwrap();
            closed((ipc, app)).await;
            let mut denied = UnixStream::connect(a.dir.path().join("koi-mesh.sock"))
                .await
                .unwrap();
            assert!(consumer::connect(&mut denied, &b.name, &own).await.is_err());
            assert!(timeout(TICK, b.app.accept()).await.is_err());
            a.front.shutdown().await;
            b.front.shutdown().await;
            a.node.shutdown().await;
            b.node.shutdown().await;
        })
        .await
        .unwrap()
    }

    async fn exercise() {
        let (a, b, clock) = enrolled_pair().await;
        let a = Host::new(a).await;
        let b = Host::new(b).await;
        a.discover(&b);
        b.discover(&a);
        a.ordinary().await;
        // A name, another key, or a real client's key without its proof must not
        // reach the application, even through a loopback relay.
        let (mut bad, _) = a.request(&b, &a.node.local_key_id().0).await;
        assert!(read_line(&mut bad).await.is_err());
        let root = a.node.web_root_pem().unwrap();
        let mut unproven = route_tls::connector_for(&root, MESH_PROTOCOL)
            .unwrap()
            .connect(
                ServerName::try_from(b.name.clone()).unwrap(),
                TcpStream::connect(b.front.local_addr()).await.unwrap(),
            )
            .await
            .unwrap();
        unproven
            .write_all(a.node.local_key_id().0.as_bytes())
            .await
            .unwrap();
        let mut hello = vec![0; 16 + ML_DSA_65_SIGNATURE_LEN];
        unproven.read_exact(&mut hello).await.unwrap();
        unproven
            .write_all(&[0; ML_DSA_65_SIGNATURE_LEN])
            .await
            .unwrap();
        assert!(unproven.read_u8().await.is_err());
        assert!(timeout(TICK, b.app.accept()).await.is_err());

        // The private consumer must acknowledge this exact connection.
        let (client, _) = a.request(&b, &b.node.local_key_id().0).await;
        let (mut app, _) = b.app.accept().await.unwrap();
        let msg = read_line(&mut app).await.unwrap();
        app.write_all(format!("READY {}", msg.replace("demo.", "other.")).as_bytes())
            .await
            .unwrap();
        closed((client, app)).await;

        // Either end losing freshness must cut off an established stream, even
        // while the other end remains healthy. A new call needs fresh state.
        let (outbound, inbound) = tokio::join!(b.open(&a), a.open(&b));
        clock.advance_ms(172_800_000);
        tokio::join!(closed(outbound), closed(inbound));
        let (mut stale, _) = b.request(&a, &a.node.local_key_id().0).await;
        assert!(read_line(&mut stale).await.is_err());
        clock.set_ms(SystemClock.now_ms());

        let (forward, mut reverse) = tokio::join!(a.open(&b), b.open(&a));
        a.info.send_modify(|i| i.mesh_routes.clear());
        closed(forward).await;
        reverse.1.write_u8(42).await.unwrap();
        assert_eq!(reverse.0.read_u8().await.unwrap(), 42);
        a.discover(&b);
        let active = a.open(&b).await;
        b.info.send_modify(|i| i.routes[0].loopback_only = true);
        closed(active).await;
        b.info.send_modify(|i| i.routes[0].loopback_only = false);
        let active = a.open(&b).await;
        std::fs::remove_file(b.dir.path().join("koi-member-demo.sock")).unwrap();
        closed(active).await;
        let (mut missing, _) = a.request(&b, &b.node.local_key_id().0).await;
        assert!(read_line(&mut missing).await.is_err());
        assert!(timeout(TICK, b.plain.accept()).await.is_err());
        a.node
            .remove_member(RemoveMemberRequest {
                machine_key_id: b.node.local_key_id().0,
            })
            .unwrap();
        closed(reverse).await;
        a.front.shutdown().await;
        b.front.shutdown().await;
        a.node.shutdown().await;
        b.node.shutdown().await;
    }
}

#[cfg(windows)]
#[tokio::test]
async fn windows_pipe_prefixes_have_independent_waiters_and_continuous_ownership() {
    use tokio::net::windows::named_pipe::ClientOptions;
    let path = format!(
        r"\\.\pipe\koi-test-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    );
    let mut listener = ipc::Socket::bind(&path).unwrap();
    let local = Arc::new(ipc::Local::new(PathBuf::new()));
    let mut clients = Vec::new();
    let mut tasks = JoinSet::new();
    for index in 0..=ipc::PER_PREFIX + 1 {
        let mut client = ClientOptions::new().open(&path).unwrap();
        let (mut pipe, registration) = listener.accept().await.unwrap();
        assert!(!registration);
        assert!(ipc::Socket::bind(&path).is_err());
        let prefix = if index > ipc::PER_PREFIX {
            "second"
        } else {
            "first"
        };
        client
            .write_all(format!("KOI/2 accept {prefix}\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(
            read_line(&mut pipe).await.unwrap(),
            format!("KOI/2 accept {prefix}\n")
        );
        let owner = local.clone();
        if index == ipc::PER_PREFIX {
            assert!(
                timeout(Duration::from_secs(1), owner.register(prefix, pipe))
                    .await
                    .unwrap()
                    .is_err()
            );
        } else {
            let mut pending = Box::pin(async move { owner.register(prefix, pipe).await });
            assert!(futures_util::poll!(pending.as_mut()).is_pending());
            tasks.spawn(pending);
            clients.push(client);
        }
    }
    assert!(local.open("missing").await.is_err());
    for (index, prefix) in [(ipc::PER_PREFIX, "second"), (0, "first")] {
        let (mut app, lease) = timeout(Duration::from_secs(2), local.open(prefix))
            .await
            .unwrap()
            .unwrap();
        assert!(lease.valid());
        app.write_u8(42).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), clients[index].read_u8())
                .await
                .unwrap()
                .unwrap(),
            42
        );
    }
    tasks.shutdown().await;
}

#[tokio::test]
async fn watch_only_guard_closes_on_route_or_clock_change() {
    // A keeper can issue its own fresh stamp during a clock jump. Exercise expiry
    // on an ordinary member after keeper loss so no renewal can race the guard.
    let (keeper, node, clock) = enrolled_pair().await;
    keeper.shutdown().await;
    let hash = node.route_hash().unwrap();
    let (tx, rx) = watch::channel(HttpsInfoResponse::default());
    let router = Router::new(node.clone(), rx, PathBuf::new());
    for expiry in [false, true] {
        tx.send_modify(|i| i.active = true);
        let checks = std::cell::Cell::new(0);
        let check = || {
            checks.set(checks.get() + 1);
            router.info.borrow().active
        };
        let (mut left, _left_peer) = tokio::io::duplex(64);
        let (mut right, _right_peer) = tokio::io::duplex(64);
        let guard = relay::guarded(&router, &hash, check, None, &mut left, &mut right);
        tokio::pin!(guard);
        assert!(futures_util::poll!(&mut guard).is_pending());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(futures_util::poll!(&mut guard).is_pending());
        assert_eq!(checks.get(), 1);
        if expiry {
            clock.advance_ms(172_800_000);
            assert!(!node.route_current(&hash));
        } else {
            tx.send_modify(|i| i.active = false);
        }
        assert!(matches!(
            futures_util::poll!(&mut guard),
            std::task::Poll::Ready(Err(_))
        ));
        tokio::time::resume();
    }
    node.shutdown().await;
}

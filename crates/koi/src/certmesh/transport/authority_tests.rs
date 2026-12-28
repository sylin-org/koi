use super::*;
use koi_roster::{AdmissionEvidence, MemberEntry, RosterBody, RosterMode};

struct Trio {
    operator: KeyPair,
    target: Arc<PeerRuntime>,
    keeper: Arc<PeerRuntime>,
    member: Arc<PeerRuntime>,
    root: WebRootBundle,
}

impl Trio {
    fn new() -> Self {
        Self::with_kernel(Kernel::new())
    }
    fn with_kernel(kernel: Arc<Kernel>) -> Self {
        let now = kernel.now_ms();
        let authority = KeyPair::generate().unwrap();
        let operator = KeyPair::generate().unwrap();
        let keys = ["target", "keeper", "member"].map(|name| (name, KeyPair::generate().unwrap()));
        let root = WebRootBundle::generate("test", "test.internal").unwrap();
        let body = RosterBody {
            space_name: "test".into(),
            suffix: "test.internal".into(),
            mode: RosterMode::Automatic,
            epoch: 0,
            number: 1,
            prev_hash: None,
            web_root_sha256: Some(crate::web_pki::sha256_hex(root.root_cert_pem.as_bytes())),
            recovery_key_id: authority.key_id(),
            recovery_public_key: authority.public_key().clone(),
            operator_key_id: operator.key_id(),
            operator_public_key: operator.public_key().clone(),
            removed_keys: vec![],
            restored_keys: vec![],
            stamp_window_secs: 86400,
            signed_at_ms: now,
            members: keys
                .iter()
                .map(|(name, key)| MemberEntry {
                    key_id: key.key_id(),
                    public_key: key.public_key().clone(),
                    name: name.to_string(),
                    duties: if *name == "member" {
                        vec![]
                    } else {
                        vec![Duty::Keeper]
                    },
                    tags: if *name == "keeper" {
                        vec!["server".to_owned()]
                    } else if *name == "member" {
                        vec!["kiosk".to_owned()]
                    } else {
                        vec![]
                    },
                    evidence: AdmissionEvidence::Recovery,
                    admitted_at_ms: now,
                })
                .collect(),
        };
        let genesis = SignedRoster::sign(body, &authority, None).unwrap();
        let [target, keeper, member] = keys.map(|(_, key)| {
            let store = MeshStore::from_genesis(key.key_id(), genesis.clone(), true).unwrap();
            PeerRuntime::bind(
                SocketAddr::from(([127, 0, 0, 1], 0)),
                key,
                store,
                kernel.clone(),
            )
            .unwrap()
        });
        Self {
            operator,
            target,
            keeper,
            member,
            root,
        }
    }

    // Use the production handshake, then drive selected link frames until a
    // pong proves that the receiver processed the preceding frames.
    async fn send(&self, source: &PeerRuntime, frames: Vec<WireFrame>) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut stream, _) = source
                .dial_channel(self.target.local_addr(), false)
                .await
                .unwrap();
            assert!(matches!(
                read_frame(&mut stream).await.unwrap(),
                WireFrame::LinkSummary { .. }
            ));
            for frame in frames {
                write_frame(&mut stream, &frame).await.unwrap();
            }
            write_frame(&mut stream, &WireFrame::LinkPing)
                .await
                .unwrap();
            loop {
                if matches!(read_frame(&mut stream).await.unwrap(), WireFrame::LinkPong) {
                    break;
                }
            }
        })
        .await
        .unwrap();
    }

    async fn stop(self) {
        self.target.shutdown().await;
        self.member.shutdown().await;
        self.keeper.shutdown().await;
    }
}

fn cert(bundle: &WebRootBundle, name: &str) -> WireFrame {
    WireFrame::MachineWebCert {
        root_cert_pem: bundle.root_cert_pem.clone(),
        authority: web::issue_machine_authority(bundle, name, 30).unwrap(),
    }
}

#[tokio::test]
async fn a_non_keeper_cannot_supply_machine_or_suffix_authorities() {
    let trio = Trio::new();
    trio.send(&trio.keeper, vec![cert(&trio.root, "target")])
        .await;
    let before = trio.target.received_web_cert().unwrap().1.cert_pem.clone();
    trio.send(
        &trio.member,
        vec![
            cert(&trio.root, "target"),
            WireFrame::KeeperWebRoot {
                bundle: trio.root.clone(),
            },
        ],
    )
    .await;
    assert_eq!(before, trio.target.received_web_cert().unwrap().1.cert_pem);
    assert!(trio.target.received_keeper_web_root().is_none());
    trio.stop().await;
}

#[tokio::test]
async fn reject_wrong_domain_wrong_chain_wrong_key_and_root_switch() {
    let trio = Trio::new();
    let other = WebRootBundle::generate("test", "test.internal").unwrap();
    let mut bad_key = web::issue_machine_authority(&trio.root, "target", 30).unwrap();
    bad_key.key_pem = web::issue_machine_authority(&other, "target", 30)
        .unwrap()
        .key_pem
        .clone();
    let mut bad_bundle = trio.root.clone();
    bad_bundle.suffix_ca_key_pem = other.suffix_ca_key_pem.clone();
    let bad_chain = web::issue_machine_authority(&other, "target", 30).unwrap();
    for frame in [
        cert(&other, "target"),
        WireFrame::KeeperWebRoot {
            bundle: other.clone(),
        },
        cert(&trio.root, "other"),
        WireFrame::MachineWebCert {
            root_cert_pem: trio.root.root_cert_pem.clone(),
            authority: bad_key,
        },
        WireFrame::MachineWebCert {
            root_cert_pem: trio.root.root_cert_pem.clone(),
            authority: bad_chain,
        },
        WireFrame::KeeperWebRoot { bundle: bad_bundle },
    ] {
        trio.send(&trio.keeper, vec![frame]).await;
        assert!(trio.target.received_web_cert().is_none());
        assert!(trio.target.received_keeper_web_root().is_none());
    }
    trio.send(
        &trio.keeper,
        vec![
            cert(&trio.root, "target"),
            WireFrame::KeeperWebRoot {
                bundle: trio.root.clone(),
            },
        ],
    )
    .await;
    trio.send(
        &trio.keeper,
        vec![
            cert(&other, "target"),
            WireFrame::KeeperWebRoot { bundle: other },
        ],
    )
    .await;
    assert_eq!(
        trio.root.root_cert_pem,
        trio.target.received_web_cert().unwrap().0
    );
    assert_eq!(
        trio.root.root_cert_pem,
        trio.target
            .received_keeper_web_root()
            .unwrap()
            .root_cert_pem
    );
    trio.stop().await;
}

#[tokio::test]
async fn address_drift_never_delivers_an_operator_request_to_a_sibling() {
    let trio = Trio::new();
    let expected = trio.member.state.lock().unwrap().machine_key.key_id();
    let addr = trio.target.local_addr();
    assert_ne!(
        expected,
        trio.target.state.lock().unwrap().machine_key.key_id()
    );
    let transfer = trio
        .keeper
        .operator_rpc(addr, &expected, WireFrame::LinkRoster { chain: vec![] })
        .await;
    assert!(matches!(transfer, Err(TransportError::KeyIdMismatch)));
    trio.stop().await;
}

#[tokio::test]
async fn silent_side_of_joined_socket_is_evicted_after_three_keepalives() {
    let trio = Trio::new();
    let peer = trio.member.state.lock().unwrap().machine_key.key_id();
    let (mut stream, _) = trio
        .member
        .dial_channel(trio.target.local_addr(), false)
        .await
        .unwrap();
    assert!(matches!(
        read_frame(&mut stream).await.unwrap(),
        WireFrame::LinkSummary { .. }
    ));
    assert_eq!(trio.target.link_state(&peer), Some(LinkState::Joined));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    assert_eq!(trio.target.link_state(&peer), Some(LinkState::Joined));
    tokio::time::advance(Duration::from_secs(30)).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(trio.target.link_state(&peer), Some(LinkState::Calling));
    assert_eq!(
        trio.target
            .state
            .lock()
            .unwrap()
            .links
            .get(&peer)
            .unwrap()
            .wait,
        Duration::from_secs(2)
    );
    tokio::time::resume();
    drop(stream);
    trio.stop().await;
}

#[tokio::test]
async fn live_door_rejects_mismatched_channel_role_and_control_flags_before_promotion() {
    let trio = Trio::new();
    let key = trio.member.state.lock().unwrap().machine_key.clone();
    for mismatch in ["channel", "role", "control", "acceptance"] {
        let (mut stream, exporter) = channel::connect(trio.target.local_addr()).await.unwrap();
        let client_nonce = random_nonce();
        write_frame(
            &mut stream,
            &WireFrame::Hello {
                version: PROTOCOL_VERSION,
                key_id: key.key_id(),
                public_key: key.public_key().clone(),
                nonce_b64: URL_SAFE_NO_PAD.encode(client_nonce),
            },
        )
        .await
        .unwrap();
        let WireFrame::Hello {
            key_id, nonce_b64, ..
        } = read_frame(&mut stream).await.unwrap()
        else {
            panic!("missing hello")
        };
        let mut transcript = Transcript {
            client_nonce,
            server_nonce: decode_nonce(&nonce_b64).unwrap(),
            exporter,
        };
        if mismatch == "channel" {
            transcript.exporter[0] ^= 1;
        }
        let role = if mismatch == "role" {
            Signer::Server
        } else {
            Signer::Client
        };
        let proof = transcript.proof(role, &key_id, false, true);
        write_frame(
            &mut stream,
            &WireFrame::Auth {
                transcript_sig: key.sign(&proof).unwrap(),
                control_only: mismatch == "control",
                accepts_peer: mismatch != "acceptance",
                epoch: None,
                number: None,
                roster_hash: None,
            },
        )
        .await
        .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream))
            .await
            .unwrap();
        assert!(
            reply.is_err(),
            "door signed a response to a mismatched {mismatch}"
        );
        assert!(trio.target.state.lock().unwrap().active_conns.is_empty());
    }
    trio.stop().await;
}

#[tokio::test]
async fn live_door_rejects_legacy_protocol_version_2() {
    assert_eq!(PROTOCOL_VERSION, 3);
    let trio = Trio::new();
    let key = trio.member.state.lock().unwrap().machine_key.clone();
    let (mut stream, _) = channel::connect(trio.target.local_addr()).await.unwrap();
    write_frame(
        &mut stream,
        &WireFrame::Hello {
            version: 2,
            key_id: key.key_id(),
            public_key: key.public_key().clone(),
            nonce_b64: URL_SAFE_NO_PAD.encode(random_nonce()),
        },
    )
    .await
    .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream))
        .await
        .unwrap();
    assert!(
        reply.is_err(),
        "version 3 door must reject legacy version 2 hello before replying"
    );
    assert!(trio.target.state.lock().unwrap().active_conns.is_empty());
    trio.stop().await;
}

#[tokio::test]
async fn shutdown_bounds_the_whole_drain_even_with_unfinished_tls_handshakes() {
    let trio = Trio::new();
    let _sockets = [
        TcpStream::connect(trio.target.local_addr()).await.unwrap(),
        TcpStream::connect(trio.target.local_addr()).await.unwrap(),
    ];
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while trio.target.door_semaphore.available_permits() != DOOR_CAPACITY - 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::pause();
    tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        trio.target.shutdown(),
    )
    .await
    .unwrap();
    assert_eq!(
        trio.target.door_semaphore.available_permits(),
        DOOR_CAPACITY
    );
    tokio::time::resume();
    trio.stop().await;
}

#[tokio::test]
async fn overlapping_startup_and_explicit_dials_establish_one_link() {
    let trio = Trio::new();
    let addr = trio.target.local_addr();
    let next = trio.target.state.lock().unwrap().next_conn_id;
    let (a, b) = tokio::join!(
        trio.member.dial_peer(addr, None),
        trio.member.dial_peer(addr, None)
    );
    assert_eq!(a.unwrap(), DialOutcome::Joined);
    assert_eq!(b.unwrap(), DialOutcome::Joined);
    assert_eq!(trio.target.state.lock().unwrap().next_conn_id, next + 1);
    trio.stop().await;
}

#[tokio::test]
async fn crossed_redials_keep_the_same_tls_socket_at_both_ends() {
    let trio = Trio::new();
    let a = trio.member.state.lock().unwrap().machine_key.key_id();
    let b = trio.target.state.lock().unwrap().machine_key.key_id();
    let (left, right) = tokio::join!(
        trio.member.dial_peer(trio.target.local_addr(), None),
        trio.target.dial_peer(trio.member.local_addr(), None)
    );
    assert_eq!(left.unwrap(), DialOutcome::Joined);
    assert_eq!(right.unwrap(), DialOutcome::Joined);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(trio.target.link_state(&a), Some(LinkState::Joined));
    assert_eq!(trio.member.link_state(&b), Some(LinkState::Joined));
    trio.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn promotion_before_spawned_link_starts_delivers_proof_before_keeper_root() {
    let trio = Trio::new();
    trio.keeper.set_web_root_bundle(Some(trio.root.clone()));
    let current = trio.keeper.proof_chain().pop().unwrap();
    let mut body = current.body;
    body.number += 1;
    body.prev_hash = Some(current.hash);
    body.members
        .iter_mut()
        .find(|m| m.name == "member")
        .unwrap()
        .duties
        .push(Duty::Keeper);
    let promotion = SignedRoster::sign(body, &trio.operator, None).unwrap();

    // On the current-thread executor, the outbound task cannot subscribe
    // between dial_peer returning and this synchronous commit.
    assert_eq!(
        trio.keeper
            .dial_peer(trio.member.local_addr(), None)
            .await
            .unwrap(),
        DialOutcome::Joined
    );
    trio.keeper.apply_local_roster(promotion.clone()).unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        while trio.member.received_keeper_web_root().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("keeper root must follow the missed promotion without another commit");
    assert_eq!(
        trio.member.proof_chain().last().unwrap().hash,
        promotion.hash
    );
    trio.stop().await;
}

#[tokio::test]
async fn l4_tcp_mesh_tunnel_enforces_signed_roster_tag_acls() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let trio = Trio::new();
    // Spawn a local raw TCP echo backend (simulating Postgres/Redis/SSH).
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = echo.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = sock.read(&mut buf).await {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    // Only peers with signed tag `server` (keeper) may reach `pg`; `kiosk` (member) is denied.
    trio.target
        .register_tcp_service(
            "pg",
            echo_addr,
            koi_roster::MeshAclPolicy {
                allow_tags: vec!["server".into()],
                deny_tags: vec!["kiosk".into()],
                allow_machines: vec![],
                deny_machines: vec![],
            },
        )
        .unwrap();

    // Denied peer (`member`, tagged `kiosk`) must be rejected before reaching upstream.
    let denied = trio
        .member
        .open_tcp_tunnel(trio.target.local_addr(), "pg")
        .await;
    assert!(matches!(denied, Err(TransportError::Rejected(_))));

    // Allowed peer (`keeper`, tagged `server`) proxies full-duplex TCP bytes cleanly.
    let forwarder = trio
        .keeper
        .bind_tcp_forwarder(
            "127.0.0.1:0".parse().unwrap(),
            trio.target.local_addr(),
            "pg".into(),
        )
        .await
        .unwrap();
    let mut client = TcpStream::connect(forwarder.local_addr()).await.unwrap();
    client.write_all(b"SELECT 1;").await.unwrap();
    let mut reply = [0u8; 9];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"SELECT 1;");

    forwarder.shutdown().await;
    echo_task.abort();
    trio.stop().await;
}

#[tokio::test]
async fn signed_roster_and_link_proof_after_deep_sleep() {
    use crate::kernel::clock::{Clock, ManualClock};
    let clock = ManualClock::new(Kernel::new().now_ms());
    let kernel = Kernel::with_clock(clock.clone());
    let mut signal = kernel.resumes();
    let trio = Trio::with_kernel(kernel.clone());
    let peer = trio.target.state.lock().unwrap().machine_key.key_id();
    let dial = || trio.member.dial_peer(trio.target.local_addr(), None);
    assert_eq!(dial().await.unwrap(), DialOutcome::Joined);
    let first = trio.member.state.lock().unwrap().conn_ids[&peer];
    let before = clock.now_ms();
    clock.step_wall_ms(before + 4_500_000);
    signal.next().await;
    trio.member.retire_links(None);
    trio.target.retire_links(None);
    assert_ne!(trio.member.link_state(&peer), Some(LinkState::Joined));
    assert_eq!(kernel.now_ms(), before + 4_500_000);
    assert!(accepts_peer_locked(
        &trio.member.state.lock().unwrap(),
        &peer,
        kernel.now_ms()
    ));
    assert_eq!(dial().await.unwrap(), DialOutcome::Joined);
    assert_ne!(trio.member.state.lock().unwrap().conn_ids[&peer], first);
    clock.step_wall_ms(before - 900_000);
    assert!(!accepts_peer_locked(
        &trio.member.state.lock().unwrap(),
        &peer,
        kernel.now_ms()
    ));
    trio.stop().await;
}

#[tokio::test]
async fn healthy_link_renews_authority_without_redial_and_withdraws_gossip() {
    let trio = Trio::new();
    trio.keeper
        .renewal_cap
        .set(Duration::from_millis(500))
        .unwrap();
    trio.keeper.set_web_root_bundle(Some(trio.root.clone()));
    let mut cert = trio.member.subscribe_web_cert();
    let mut gossip = trio.member.subscribe_gossip();
    let peer = trio.keeper.state.lock().unwrap().machine_key.key_id();
    trio.member
        .dial_peer(trio.keeper.local_addr(), None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        cert.changed().await.unwrap();
        let first = cert
            .borrow_and_update()
            .as_ref()
            .unwrap()
            .1
            .cert_pem
            .clone();
        let conn = trio.member.state.lock().unwrap().conn_ids[&peer];
        trio.keeper.publish_local_gossip_routes(vec![GossipRoute {
            prefix: "grafana".into(),
            port: 443,
            protocol: "https".into(),
            alpn_h2: false,
            ready: true,
        }]);
        gossip.changed().await.unwrap();
        assert_eq!(trio.member.gossip_routes()[0].route.prefix, "grafana");
        trio.keeper.publish_local_gossip_routes(vec![]);
        gossip.changed().await.unwrap();
        assert!(trio.member.gossip_routes().is_empty());
        cert.changed().await.unwrap();
        assert_ne!(cert.borrow().as_ref().unwrap().1.cert_pem, first);
        assert_eq!(trio.member.state.lock().unwrap().conn_ids[&peer], conn);
    })
    .await
    .unwrap();
    trio.stop().await;
}

#[tokio::test]
async fn cutoff_stops_accepting_and_closes_live_connections() {
    let clock = crate::kernel::clock::ManualClock::new(1_800_000_000_000);
    let trio = Trio::with_kernel(Kernel::with_clock(clock.clone()));
    let peer = trio.keeper.state.lock().unwrap().machine_key.key_id();
    trio.member
        .dial_peer(trio.keeper.local_addr(), None)
        .await
        .unwrap();
    assert_eq!(trio.member.link_state(&peer), Some(LinkState::Joined));
    clock.step_wall_ms(1_799_996_400_000);
    let mut cut_off = false;
    trio.member.enforce_freshness(&mut cut_off);
    assert!(cut_off);
    assert_eq!(trio.member.link_state(&peer), Some(LinkState::Calling));
    assert!(trio.member.state.lock().unwrap().active_conns.is_empty());
    clock.step_wall_ms(1_800_000_000_000);
    assert!(trio.member.enforce_freshness(&mut cut_off).is_some());
    assert!(!cut_off);
    trio.stop().await;
}

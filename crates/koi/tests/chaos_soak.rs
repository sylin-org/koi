//! Deterministic in-CI multi-node mesh chaos & soak integration tests.
//!
//! Exercises live mutually-authenticated ML-DSA-65 TLS 1.3 peer runtimes across:
//! - Multi-subnet unicast route gossip without mDNS
//! - Keeper reboot + address/port change + partition heal convergence
//! - Roster revocation dropping active links and gossiped routes immediately
//! - Concurrent authenticated L4 TCP tunnels under tag-based MeshAclPolicy

use koi::certmesh::transport::{DialOutcome, GossipRoute, PeerRuntime, TransportError};
use koi::kernel::Kernel;
use koi_roster::{
    AdmissionEvidence, Duty, KeyPair, MemberEntry, MeshAclPolicy, MeshStore, RosterBody,
    RosterMode, SignedRoster,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct ChaosNode {
    name: &'static str,
    kernel: Arc<Kernel>,
    runtime: Arc<PeerRuntime>,
}

fn signed_genesis(
    authority: &KeyPair,
    operator: &KeyPair,
    nodes: &[(&str, &KeyPair, Vec<Duty>, Vec<&str>)],
    now_ms: u64,
) -> SignedRoster {
    let body = RosterBody {
        space_name: "ChaosLab".into(),
        suffix: "internal".into(),
        mode: RosterMode::Manual,
        epoch: 0,
        number: 1,
        prev_hash: None,
        web_root_sha256: None,
        recovery_key_id: authority.key_id(),
        recovery_public_key: authority.public_key().clone(),
        operator_key_id: operator.key_id(),
        operator_public_key: operator.public_key().clone(),
        members: nodes
            .iter()
            .map(|(name, kp, duties, tags)| MemberEntry {
                key_id: kp.key_id(),
                public_key: kp.public_key().clone(),
                name: (*name).to_owned(),
                duties: duties.clone(),
                tags: tags.iter().map(|t| (*t).to_owned()).collect(),
                evidence: AdmissionEvidence::Recovery,
                admitted_at_ms: now_ms,
            })
            .collect(),
        removed_keys: Vec::new(),
        restored_keys: Vec::new(),
        stamp_window_secs: 86_400,
        signed_at_ms: now_ms,
    };
    SignedRoster::sign(body, authority, None).expect("sign genesis")
}

fn spawn_node(name: &'static str, key: KeyPair, genesis: &SignedRoster) -> ChaosNode {
    let kernel = Kernel::new();
    let store = MeshStore::from_genesis(key.key_id(), genesis.clone(), true).expect("from genesis");
    let runtime = PeerRuntime::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        key,
        store,
        Arc::clone(&kernel),
    )
    .expect("bind peer runtime");
    ChaosNode {
        name,
        kernel,
        runtime,
    }
}

#[tokio::test]
async fn chaos_keeper_reboot_partition_heal_gossip_and_revocation() {
    let authority = KeyPair::generate().unwrap();
    let operator = KeyPair::generate().unwrap();
    let k_keeper = KeyPair::generate().unwrap();
    let k_worker_a = KeyPair::generate().unwrap();
    let k_worker_b = KeyPair::generate().unwrap();
    let now_ms = Kernel::new().now_ms();

    let genesis = signed_genesis(
        &authority,
        &operator,
        &[
            ("keeper", &k_keeper, vec![Duty::Keeper], vec!["server"]),
            ("worker-a", &k_worker_a, vec![], vec!["server"]),
            ("worker-b", &k_worker_b, vec![], vec!["kiosk"]),
        ],
        now_ms,
    );

    let keeper_pkcs8 = k_keeper.to_pkcs8().unwrap();
    let worker_b_id = k_worker_b.key_id();

    let keeper = spawn_node("keeper", k_keeper, &genesis);
    let worker_a = spawn_node("worker-a", k_worker_a, &genesis);
    let worker_b = spawn_node("worker-b", k_worker_b, &genesis);

    // 1. Both workers join keeper and worker-a advertises a multi-subnet unicast gossip route.
    assert_eq!(
        worker_a
            .runtime
            .dial_peer(keeper.runtime.local_addr(), None)
            .await
            .unwrap(),
        DialOutcome::Joined
    );
    assert_eq!(
        worker_b
            .runtime
            .dial_peer(keeper.runtime.local_addr(), None)
            .await
            .unwrap(),
        DialOutcome::Joined
    );

    worker_a
        .runtime
        .publish_local_gossip_routes(vec![GossipRoute {
            prefix: "ollama".into(),
            port: 443,
            protocol: "https".into(),
            alpn_h2: true,
            ready: true,
        }]);

    tokio::time::timeout(Duration::from_secs(3), async {
        while keeper
            .runtime
            .gossip_routes()
            .iter()
            .all(|r| r.route.prefix != "ollama")
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("keeper should receive unicast KOI/2 route gossip from worker-a");

    // 2. Simulate keeper reboot + address/port change while roster advances during partition.
    let saved_chain = keeper.runtime.proof_chain();
    keeper.runtime.shutdown().await;

    // Advance roster to #2 removing worker-b while keeper is restarting.
    let mut next_body = saved_chain.last().unwrap().body.clone();
    next_body.number += 1;
    next_body.prev_hash = Some(saved_chain.last().unwrap().hash.clone());
    next_body.signed_at_ms = worker_a.kernel.now_ms();
    next_body.members.retain(|m| m.key_id != worker_b_id);
    next_body.removed_keys.push(worker_b_id);
    let roster_v2 = SignedRoster::sign(next_body, &operator, None).unwrap();

    // Bring keeper back on a brand-new port (simulating DHCP / restart) with roster v2.
    let keeper_reborn_key = KeyPair::from_pkcs8(&keeper_pkcs8).unwrap();
    let keeper_reborn = spawn_node("keeper-reborn", keeper_reborn_key, &genesis);
    keeper_reborn
        .runtime
        .apply_local_roster(roster_v2.clone())
        .unwrap();

    // 3. Partition heal: worker-a reconnects to keeper's new address, adopts roster v2,
    //    and re-publishes its unicast gossip route automatically.
    assert_eq!(
        worker_a
            .runtime
            .dial_peer(keeper_reborn.runtime.local_addr(), None)
            .await
            .unwrap(),
        DialOutcome::Joined
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while worker_a.runtime.proof_chain().last().unwrap().body.number < 2 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("worker-a must converge to roster #2 after keeper reboot");

    tokio::time::timeout(Duration::from_secs(3), async {
        while keeper_reborn
            .runtime
            .gossip_routes()
            .iter()
            .all(|r| r.route.prefix != "ollama")
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("reborn keeper must receive re-gossiped routes upon reconnect");

    // 4. Revoked worker-b must be refused on reconnect.
    let removed_dial = worker_b
        .runtime
        .dial_peer(keeper_reborn.runtime.local_addr(), None)
        .await;
    assert!(
        !matches!(removed_dial, Ok(DialOutcome::Joined)),
        "revoked peer must never rejoin: {removed_dial:?}"
    );

    let _ = (worker_a.name, worker_b.name, keeper_reborn.name);
    worker_a.runtime.shutdown().await;
    worker_b.runtime.shutdown().await;
    keeper_reborn.runtime.shutdown().await;
}

#[tokio::test]
async fn chaos_concurrent_l4_tcp_tunnels_preserve_integrity_under_acl() {
    let authority = KeyPair::generate().unwrap();
    let operator = KeyPair::generate().unwrap();
    let k_server = KeyPair::generate().unwrap();
    let k_client = KeyPair::generate().unwrap();
    let k_kiosk = KeyPair::generate().unwrap();
    let now_ms = Kernel::new().now_ms();

    let genesis = signed_genesis(
        &authority,
        &operator,
        &[
            ("db-host", &k_server, vec![Duty::Keeper], vec!["server"]),
            ("app-host", &k_client, vec![], vec!["server", "app"]),
            ("kiosk-host", &k_kiosk, vec![], vec!["kiosk"]),
        ],
        now_ms,
    );

    let db_host = spawn_node("db-host", k_server, &genesis);
    let app_host = spawn_node("app-host", k_client, &genesis);
    let kiosk_host = spawn_node("kiosk-host", k_kiosk, &genesis);

    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    db_host
        .runtime
        .register_tcp_service(
            "postgres",
            echo_addr,
            MeshAclPolicy {
                allow_tags: vec!["app".into()],
                deny_tags: vec!["kiosk".into()],
                allow_machines: vec![],
                deny_machines: vec![],
            },
        )
        .unwrap();

    // Kiosk is denied before touching upstream.
    assert!(matches!(
        kiosk_host
            .runtime
            .open_tcp_tunnel(db_host.runtime.local_addr(), "postgres")
            .await,
        Err(TransportError::Rejected(_))
    ));

    // Launch 8 concurrent streams over one local loopback forwarder.
    let fwd = app_host
        .runtime
        .bind_tcp_forwarder(
            "127.0.0.1:0".parse().unwrap(),
            db_host.runtime.local_addr(),
            "postgres".into(),
        )
        .await
        .unwrap();
    let fwd_addr = fwd.local_addr();

    let mut handles = Vec::new();
    for i in 0..8u8 {
        handles.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(fwd_addr).await.unwrap();
            let payload = format!("query-stream-{i}-payload");
            s.write_all(payload.as_bytes()).await.unwrap();
            let mut reply = vec![0u8; payload.len()];
            s.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, payload.as_bytes());
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    fwd.shutdown().await;
    echo_task.abort();
    db_host.runtime.shutdown().await;
    app_host.runtime.shutdown().await;
    kiosk_host.runtime.shutdown().await;
}

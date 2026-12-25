//! Import the independent consumer exactly as compiled by the example.
#![allow(clippy::unwrap_used)]

#[path = "../../koi-wire/examples/member_service/protocol.rs"]
mod protocol;
use koi::{
    kernel::{Kernel, grant::CallerContext},
    surfaces::http,
};
#[path = "support/https.rs"]
mod https;
use koi::{
    certmesh::{CertmeshNode, FoundSpaceRequest},
    kernel::persist::StateDir,
    network::dns::DnsZone,
    surfaces::https::HttpsPondHandle,
};
use koi_wire::KoiClient;
use std::sync::Arc;
#[path = "../../koi-wire/examples/member_service/publisher.rs"]
mod publisher;
use protocol::Caller;
use publisher::Publisher;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[tokio::test]
async fn publisher_repairs_a_lost_session_on_the_next_instance() {
    let mut addr = "127.0.0.1:0".parse().unwrap();
    let upstream = tokio::net::TcpListener::bind(addr).await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let mut publisher = Publisher::new(port);
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(StateDir::open(tmp.path()).unwrap());
    let mut identity = None;
    let mut instances = Vec::new();
    for _ in 0..2 {
        let kernel = Kernel::new();
        let local = "127.0.0.1:0".parse().unwrap();
        let node = CertmeshNode::start(local, "node", kernel.clone(), Some(state.clone())).unwrap();
        if let Some(id) = &identity {
            assert_eq!(id, &node.local_key_id());
        } else {
            node.found_space(FoundSpaceRequest {
                name: "fixture".into(),
                suffix: "internal".into(),
                machine_name: None,
                mode: koi_roster::RosterMode::Automatic,
                recovery_words: None,
            })
            .unwrap();
            identity = Some(node.local_key_id());
        }
        let hp = HttpsPondHandle::new();
        let server = http::bind_and_serve_with_providers(
            addr,
            kernel.clone(),
            http::HttpProviders {
                https_pond: Some(hp.clone()),
                certmesh_node: Some(node.clone()),
                ..Default::default()
            },
            CallerContext::local_operator(),
        )
        .await
        .unwrap();
        hp.arm(
            Some(local),
            Some(server.addr),
            node.clone(),
            DnsZone::new("internal", kernel.clone()),
            kernel.clone(),
        );
        addr = server.addr;
        let client = KoiClient::new(format!("http://{addr}"));
        assert!(
            !kernel
                .store()
                .offers
                .snapshot()
                .rows
                .iter()
                .any(|r| r.owner == "example-member")
        );
        let instance = client.status().await.unwrap().instance_id;
        assert!(publisher.refresh(&client).await.unwrap());
        assert!(!publisher.refresh(&client).await.unwrap());
        let offer = kernel.store().offers.snapshot();
        let row = offer
            .rows
            .iter()
            .find(|r| r.owner == "example-member")
            .unwrap();
        assert_eq!(row.port, port);
        assert_eq!(row.exposure, "mesh_https");
        let evidence = kernel.store().evidence.snapshot();
        assert!(
            evidence
                .rows
                .iter()
                .any(|e| e.ok && e.subject_id == row.endpoint_id && e.generation == row.generation)
        );
        let mut info = hp.subscribe_info();
        let listen = tokio::time::timeout(
            Duration::from_secs(5),
            info.wait_for(|i| {
                i.active && i.routes.iter().any(|r| r.fqdn == NAME && !r.loopback_only)
            }),
        )
        .await
        .unwrap()
        .unwrap()
        .listen_addr
        .clone()
        .unwrap();
        let root = node.web_root_pem().unwrap();
        let request = https::https_get_with_web_root(&root, listen.parse().unwrap(), NAME, "/");
        let serve = async {
            let (socket, _) = upstream.accept().await.unwrap();
            protocol::serve_one(socket, NAME, Caller::Lan)
                .await
                .unwrap()
        };
        let (response, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(request, serve)
        })
        .await
        .unwrap();
        assert!(response.ends_with("lan"));
        hp.shutdown().await;
        node.shutdown().await;
        instances.push(instance);
        server.shutdown().await;
    }
    assert_ne!(instances[0], instances[1]);
}

const NAME: &str = "demo.node.internal";
#[tokio::test]
async fn preface_binds_the_caller_before_http_and_rejects_misdirection() {
    let own = "ab".repeat(32);
    let caller = "cd".repeat(32);
    let valid = format!("KOI/2 member {NAME} {caller} {own}\n");
    for line in [
        valid.replace(NAME, "other.node.internal"),
        valid.replace(&own, &caller),
        valid.replace(&own, &"09".repeat(32)),
        valid.replace(&caller, "bad"),
        valid.replace('\n', "\r\n"),
        "x".repeat(500),
    ] {
        let (mut wire, mut service) = duplex(1024);
        wire.write_all(line.as_bytes()).await.unwrap();
        wire.shutdown().await.unwrap();
        assert!(protocol::accept(&mut service, NAME, &own).await.is_err());
        drop(service);
        assert!(wire.read_u8().await.is_err());
    }
    for (class, expected) in [
        (Caller::Local, "local".to_owned()),
        (Caller::Lan, "lan".to_owned()),
        (Caller::Member(caller.clone()), format!("member {caller}")),
    ] {
        let (mut wire, mut service) = duplex(1024);
        let class = if let Caller::Member(_) = class {
            wire.write_all(valid.as_bytes()).await.unwrap();
            let authenticated = protocol::accept(&mut service, NAME, &own).await.unwrap();
            let mut echo = vec![0; 6 + valid.len()];
            wire.read_exact(&mut echo).await.unwrap();
            assert_eq!(echo, format!("READY {valid}").as_bytes());
            authenticated
        } else {
            class
        };
        let get = format!("GET / HTTP/1.1\r\nHost: {NAME}\r\nConnection: close\r\n\r\n");
        wire.write_all(get.as_bytes()).await.unwrap();
        protocol::serve_one(service, NAME, class).await.unwrap();
        let mut bytes = String::new();
        wire.read_to_string(&mut bytes).await.unwrap();
        assert!(bytes.ends_with(&expected), "{bytes}");
    }
    for host in [
        "other.node.internal".to_owned(),
        format!("{NAME}\r\nX-Koi-Caller: local"),
        format!("{NAME}\r\nHost: {NAME}"),
    ] {
        let (mut wire, service) = duplex(1024);
        wire.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        assert!(
            protocol::serve_one(service, NAME, Caller::Lan)
                .await
                .is_err()
        );
    }
}
#[tokio::test]
async fn outbound_checks_the_entire_ready_line() {
    for ok in [false, true] {
        let (mut ipc, mut fake) = duplex(1024);
        let target = "ab".repeat(32);
        let line = format!("KOI/2 connect {NAME} {target}\n");
        let (result, ()) = tokio::join!(protocol::connect(&mut ipc, NAME, &target), async {
            let mut buf = vec![0; line.len()];
            tokio::time::timeout(Duration::from_secs(2), fake.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buf, line.as_bytes());
            let echo = if ok {
                line
            } else {
                line.replace(NAME, "demo.other.internal")
            };
            fake.write_all(format!("READY {echo}").as_bytes())
                .await
                .unwrap();
        });
        assert_eq!(result.is_ok(), ok);
    }
}

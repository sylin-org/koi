use super::*;
use crate::kernel::lan::Link;
use crate::network::mdns::MdnsEngine;
use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE, rdata::RData};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

fn spec(port: u16) -> IngressRouteSpec {
    serde_json::from_value(json!({"prefix":"atelier","upstream":port.to_string()})).unwrap()
}

#[test]
fn pending_publications_keep_the_committed_identity_without_a_listener() {
    let hp = HttpsPondHandle::new();
    let first = hp.put_route(spec(18080)).unwrap();
    let row = hp.publications().pop().unwrap();
    assert_eq!(
        row["endpoint_id"],
        "ep:operator-route:route%3Aatelier:127.0.0.1:18080"
    );
    assert_eq!(row["service_id"], json!(first.service_id));
    assert!(row["https_url"].is_null());
    let next = hp.put_route(spec(18081)).unwrap();
    let row = hp.publications().pop().unwrap();
    assert_eq!(row["endpoint_id"], json!(next.endpoint_id));
    assert_ne!(first.endpoint_id, next.endpoint_id);
    assert_eq!(first.service_id, next.service_id);
}

async fn get(port: u16, name: &str) -> String {
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(format!("GET /test?q=1 HTTP/1.1\r\nHost: {name}:{port}\r\nX-Koi-Caller: fake\r\nX-Forwarded-For: ignored\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut out = String::new();
    timeout(Duration::from_secs(3), client.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    out
}

#[tokio::test]
async fn standalone_direct_http_routes_exact_host_and_retracts_on_secure() {
    let hp = HttpsPondHandle::new();
    let kernel = Kernel::new();
    let app = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = app.local_addr().unwrap().port();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = app.accept().await.unwrap();
        let mut data = [0; 4096];
        let n = socket.read(&mut data).await.unwrap();
        let input = String::from_utf8_lossy(&data[..n]).to_lowercase();
        assert!(input.starts_with("get /test?q=1 http/1.1"));
        assert!(!input.contains("x-koi-") && !input.contains("x-forwarded-"));
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nserved")
            .await
            .unwrap();
    });
    hp.start_direct(
        kernel.clone(),
        "127.0.0.1:0".parse().unwrap(),
        false,
        true,
        HashSet::from([5641]),
    );
    let mut route = spec(port);
    assert_eq!(route.mode, PublicationMode::Auto);
    hp.put_route(route.clone()).unwrap();
    hp.direct_settled().await;
    let row = hp.publications().pop().unwrap();
    let url = row["http_url"]
        .as_str()
        .unwrap()
        .parse::<hyper::Uri>()
        .unwrap();
    assert_eq!(url.host(), Some("atelier.localhost"));
    let ingress = url.port_u16().unwrap();
    assert!(
        get(ingress, "unmapped.localhost")
            .await
            .starts_with("HTTP/1.1 404")
    );
    assert!(get(ingress, "ATELIER.localhost").await.ends_with("served"));
    backend.await.unwrap();
    route.mode = PublicationMode::Secure;
    hp.put_route(route).unwrap();
    hp.direct_settled().await;
    let row = hp.publications().pop().unwrap();
    assert_eq!(row["pending"], "HTTPS required");
    assert!(row["http_url"].is_null());
    assert!(TcpStream::connect(("127.0.0.1", ingress)).await.is_err());
    hp.put_route(spec(5641)).unwrap();
    hp.direct_settled().await;
    assert!(hp.publications()[0]["http_url"].is_null());
    hp.shutdown().await;
}

#[tokio::test]
async fn direct_host_answers_one_shot_queries_and_withdraws() {
    let kernel = Kernel::new();
    let link = Link::test_link();
    let (_tx, rx) = watch::channel(Some(link.clone()));
    kernel.inject_lan(rx);
    let phone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mdns = MdnsEngine::start_loopback(
        "127.0.0.1:0".parse().unwrap(),
        phone.local_addr().unwrap(),
        "fixture",
        kernel.clone(),
    )
    .await
    .unwrap();
    let hp = HttpsPondHandle::new();
    hp.start_direct(
        kernel.clone(),
        "0.0.0.0:0".parse().unwrap(),
        false,
        true,
        HashSet::new(),
    );
    hp.put_route(spec(12345)).unwrap();
    hp.direct_settled().await;
    let row = hp.publications().pop().unwrap();
    let host = row["fqdn"].as_str().unwrap();
    assert!(host.starts_with("atelier-") && host.ends_with(".local"));
    let mut bytes = [0; 4096];
    let n = timeout(Duration::from_secs(3), phone.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    let announcement = Packet::parse(&bytes[..n]).unwrap();
    assert!(announcement.answers.iter().any(|r|matches!(&r.rdata,RData::SRV(s) if s.target.to_string()==host && s.port==row["http_url"].as_str().unwrap().parse::<hyper::Uri>().unwrap().port_u16().unwrap())));
    let mut query = Packet::new_query(331);
    query.questions.push(Question::new(
        Name::new(host).unwrap(),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let query = query.build_bytes_vec().unwrap();
    phone.send_to(&query, mdns.local_addr).await.unwrap();
    let n = timeout(Duration::from_secs(3), phone.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    let reply = Packet::parse(&bytes[..n]).unwrap();
    assert_eq!(reply.id(), 331);
    assert!(matches!(&reply.answers[0].rdata,RData::A(a) if a.address==u32::from(link.ip)));
    hp.remove_route("atelier").unwrap();
    hp.direct_settled().await;
    let n = timeout(Duration::from_secs(3), phone.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(
        Packet::parse(&bytes[..n])
            .unwrap()
            .answers
            .iter()
            .all(|r| r.ttl == 0)
    );
    phone.send_to(&query, mdns.local_addr).await.unwrap();
    assert!(
        timeout(Duration::from_millis(150), phone.recv(&mut bytes))
            .await
            .is_err()
    );
    hp.shutdown().await;
    mdns.shutdown().await;
}

#[tokio::test]
async fn explicit_bind_never_changes_ports() {
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(addr) = first.local_addr().unwrap() else {
        unreachable!()
    };
    assert!(bind_listener(addr, false).await.is_err());
    if let Ok(next) = bind_listener(addr, true).await {
        assert_eq!(next.local_addr().unwrap().port(), addr.port() + 1);
    }
}

#[tokio::test]
async fn native_announcement_tracks_the_app_listener() {
    let hp = HttpsPondHandle::new();
    let kernel = Kernel::new();
    let mut link = Link::test_link();
    link.ip = Ipv4Addr::LOCALHOST;
    let (_tx, rx) = watch::channel(Some(link));
    kernel.inject_lan(rx);
    let app = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = app.local_addr().unwrap().port();
    hp.start_direct(
        kernel.clone(),
        "127.0.0.1:0".parse().unwrap(),
        false,
        true,
        HashSet::new(),
    );
    let mut route = spec(port);
    route.mode = PublicationMode::AsIs;
    hp.put_route(route.clone()).unwrap();
    hp.direct_settled().await;
    let row = hp.publications().pop().unwrap();
    assert_eq!(row["mode"], "as-is");
    assert!(row["https_url"].is_null());
    assert!(
        row["http_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!(".local:{port}"))
    );
    assert!(
        kernel
            .store()
            .endpoints
            .snapshot()
            .rows
            .iter()
            .any(|e| e.owner == DIRECT_OWNER && e.port == port)
    );
    drop(app);
    hp.poke();
    hp.direct_settled().await;
    assert!(
        hp.publications()[0]["pending"]
            .as_str()
            .unwrap()
            .contains("no TCP listener")
    );
    assert!(
        !kernel
            .store()
            .endpoints
            .snapshot()
            .rows
            .iter()
            .any(|e| e.owner == DIRECT_OWNER)
    );
    route.loopback_only = true;
    assert!(hp.put_route(route).is_err());
    hp.shutdown().await;
}

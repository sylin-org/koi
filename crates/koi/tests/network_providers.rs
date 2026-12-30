#![allow(clippy::unwrap_used)]

use axum::Router;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::StreamExt;
use koi::kernel::Kernel;
use koi::kernel::grant::CallerContext;
use koi::network::dns::DnsServer;
use koi::network::health::{HealthConfig, HealthProber};
use koi::network::mdns::MdnsEngine;
use koi::network::udp::UdpHub;
use koi_wire::{
    DnsRecordSpec, ExposurePolicy, Lifetime, Locality, OfferSpec, QueryOutput, QueryRequest,
    ReadinessMode, ReplaceOffersRequest, Source, StreamEvent,
};
use serde_json::json;
use simple_dns::rdata::RData;
use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, RCODE, TYPE};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn spawn_counting_http_server() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
{
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_handler = Arc::clone(&hits);
    let app = Router::new().route(
        "/healthz",
        get(move || {
            let h = Arc::clone(&hits_handler);
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, hits, handle)
}

#[tokio::test]
async fn health_prober_tracks_real_http_lifecycle_and_stops_on_withdrawal() {
    let kernel = Kernel::new();
    let op = CallerContext::local_operator();
    let prober = HealthProber::spawn(
        Arc::clone(&kernel),
        HealthConfig {
            interval: Duration::from_millis(40),
            timeout: Duration::from_millis(500),
            failure_grace: Duration::from_millis(100),
            evidence_ttl: Duration::from_secs(5),
        },
    );

    let (addr1, hits1, srv1) = spawn_counting_http_server().await;
    let (addr2, hits2, srv2) = spawn_counting_http_server().await;

    let mut ready_watch = kernel
        .watch(
            &op,
            &QueryRequest {
                source: Source::Services,
                output: QueryOutput::Rows,
                query: Default::default(),
            },
        )
        .unwrap();
    let _initial = ready_watch.next().await;

    // 1. Admit offer on server 1 -> prober automatically discovers & marks ready.
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "app".into(),
                offers: vec![OfferSpec {
                    stable_id: "web".into(),
                    generation: "g1".into(),
                    service_name: "web".into(),
                    kind: "_http._tcp".into(),
                    host: "local".into(),
                    address: addr1.ip().to_string(),
                    port: addr1.port(),
                    locality: Locality::Loopback,
                    network_scope: "lan".into(),
                    scheme: "http".into(),
                    project: String::new(),
                    exposure: ExposurePolicy::LocalOnly,
                    lifetime: Lifetime::Session,
                    lease_ttl_ms: None,
                    readiness: ReadinessMode::Http {
                        path: "/healthz".into(),
                    },
                    origin: "app".into(),
                }],
            },
        )
        .unwrap();

    // Wait until service flips ready = true via real HTTP probe.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let ans = ready_watch.next().await.unwrap().unwrap();
            let arr = ans.value.as_array().unwrap();
            if arr.len() == 1 && arr[0]["ready"] == json!(true) {
                break;
            }
        }
    })
    .await
    .expect("service should become ready from real HTTP probe");
    assert!(hits1.load(Ordering::SeqCst) >= 1);

    // 2. Replace with generation g2 on server 2 -> server 2 becomes ready, server 1 stops getting probed.
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "app".into(),
                offers: vec![OfferSpec {
                    stable_id: "web".into(),
                    generation: "g2".into(),
                    service_name: "web".into(),
                    kind: "_http._tcp".into(),
                    host: "local".into(),
                    address: addr2.ip().to_string(),
                    port: addr2.port(),
                    locality: Locality::Loopback,
                    network_scope: "lan".into(),
                    scheme: "http".into(),
                    project: String::new(),
                    exposure: ExposurePolicy::LocalOnly,
                    lifetime: Lifetime::Session,
                    lease_ttl_ms: None,
                    readiness: ReadinessMode::Http {
                        path: "/healthz".into(),
                    },
                    origin: "app".into(),
                }],
            },
        )
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let ans = ready_watch.next().await.unwrap().unwrap();
            let arr = ans.value.as_array().unwrap();
            if arr.len() == 1
                && arr[0]["ready"] == json!(true)
                && arr[0]["primary_url"]
                    .as_str()
                    .unwrap()
                    .ends_with(&addr2.port().to_string())
            {
                break;
            }
        }
    })
    .await
    .expect("generation g2 should become ready on server 2");
    assert!(hits2.load(Ordering::SeqCst) >= 1);

    // 3. Withdraw offer -> active probes drop to 0 and no further hits occur.
    kernel
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "app".into(),
                offers: vec![],
            },
        )
        .unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(prober.active_probes(), 0);
    let frozen1 = hits1.load(Ordering::SeqCst);
    let frozen2 = hits2.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(hits1.load(Ordering::SeqCst), frozen1);
    assert_eq!(hits2.load(Ordering::SeqCst), frozen2);

    prober.shutdown().await;
    srv1.abort();
    srv2.abort();
}

async fn query_dns_udp(server: SocketAddr, qname: &str, qtype: TYPE) -> Vec<u8> {
    let mut req = Packet::new_query(0x1234);
    req.questions.push(Question::new(
        Name::new(qname).unwrap().into_owned(),
        QTYPE::TYPE(qtype),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let wire = req.build_bytes_vec().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&wire, server).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    buf[..n].to_vec()
}

async fn query_dns_tcp(server: SocketAddr, qname: &str, qtype: TYPE) -> Vec<u8> {
    let mut req = Packet::new_query(0x5678);
    req.questions.push(Question::new(
        Name::new(qname).unwrap().into_owned(),
        QTYPE::TYPE(qtype),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let wire = req.build_bytes_vec().unwrap();
    let mut stream = TcpStream::connect(server).await.unwrap();
    stream
        .write_all(&(wire.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&wire).await.unwrap();
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.unwrap();
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await.unwrap();
    resp
}

#[test]
fn local_only_service_name_is_hidden_from_lan_dns() {
    let zone = koi::network::dns::DnsZone::new("home.internal", Kernel::new());
    let name = "sample.desk.home.internal";
    zone.replace_certmesh_records_with_local_loopback(
        Some("home.internal"),
        vec![(name.to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST))],
        [name.to_owned()].into_iter().collect(),
    );
    let mut packet = Packet::new_query(42);
    packet.questions.push(Question::new(
        Name::new(name).unwrap(),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let wire = packet.build_bytes_vec().unwrap();
    let local = zone.answer_wire_for_client(&wire, true).unwrap();
    assert_eq!(Packet::parse(&local).unwrap().answers.len(), 1);
    let lan = zone.answer_wire_for_client(&wire, false).unwrap();
    assert!(Packet::parse(&lan).unwrap().answers.is_empty());
}

fn publish_api(kernel: &Kernel, op: &CallerContext) {
    kernel
        .replace_offers(
            op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![OfferSpec {
                    stable_id: "api".into(),
                    generation: "g1".into(),
                    service_name: "api".into(),
                    kind: "_http._tcp".into(),
                    host: "box".into(),
                    address: "192.168.1.40".into(),
                    port: 8080,
                    locality: Locality::Lan,
                    network_scope: "lan".into(),
                    scheme: "http".into(),
                    project: String::new(),
                    exposure: ExposurePolicy::LanDiscoverable,
                    lifetime: Lifetime::Session,
                    lease_ttl_ms: None,
                    readiness: ReadinessMode::Declared,
                    origin: "docker".into(),
                }],
            },
        )
        .unwrap();
}

#[tokio::test]
async fn listener_free_runtime_updates_records_and_doh_until_shutdown() {
    use koi::network::NetworkRuntime;
    use koi::surfaces::http::{HttpProviders, bind_and_serve_with_providers};
    let kernel = Kernel::new();
    let op = CallerContext::local_operator();
    let network =
        NetworkRuntime::start(kernel.clone(), None, Some("home.internal".into()), false).await;
    assert!(network.dns_server.is_none());
    let server = bind_and_serve_with_providers(
        "127.0.0.1:0".parse().unwrap(),
        kernel.clone(),
        HttpProviders {
            dns_zone: Some(network.dns_zone.clone()),
            ..Default::default()
        },
        op.clone(),
    )
    .await
    .unwrap();
    let client = koi_wire::KoiClient::new(format!("http://{}", server.addr));
    let mut query = Packet::new_query(17);
    query.questions.push(Question::new(
        Name::new("api.home.internal").unwrap(),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let path = format!(
        "/dns-query?dns={}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query.build_bytes_vec().unwrap())
    );
    for present in [true, false] {
        if present {
            publish_api(&kernel, &op);
        } else {
            kernel
                .replace_offers(
                    &op,
                    ReplaceOffersRequest {
                        owner: "docker".into(),
                        offers: vec![],
                    },
                )
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5),async{
            loop {
                let bytes=client.request_bytes("GET",&path,None,None).await.unwrap();
                let answer=Packet::parse(&bytes).unwrap();
                if answer.answers.len()==usize::from(present) {
                    if present {
                        assert!(matches!(&answer.answers[0].rdata,RData::A(a) if Ipv4Addr::from(a.address)==Ipv4Addr::new(192,168,1,40)));
                    }
                    let payload=serde_json::to_vec(&QueryRequest{source:Source::DnsRecords,output:QueryOutput::Rows,query:Default::default()}).unwrap();
                    let records=client.request_bytes("POST","/v1/query",Some(payload),None).await.unwrap();
                    if String::from_utf8(records).unwrap().contains("api.home.internal")==present {break;}
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap();
    }
    server.shutdown().await;
    tokio::time::timeout(Duration::from_secs(5), network.shutdown())
        .await
        .unwrap();
}

#[tokio::test]
async fn local_dns_serves_real_udp_and_tcp_queries_with_operator_precedence() {
    let kernel = Kernel::new();
    let op = CallerContext::local_operator();
    let dns = DnsServer::bind_and_serve(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        "home.internal",
        Arc::clone(&kernel),
    )
    .await
    .unwrap();

    // 1. Admit a published offer -> automatically resolves over real UDP DNS.
    publish_api(&kernel, &op);

    // Wait briefly for the standing LinqR reconciliation task to populate the zone.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let udp_raw = query_dns_udp(dns.udp_addr, "api.home.internal", TYPE::A).await;
    let udp_ans = Packet::parse(&udp_raw).unwrap();
    assert_eq!(udp_ans.rcode(), RCODE::NoError);
    assert_eq!(udp_ans.answers.len(), 1);
    assert!(matches!(
        udp_ans.answers[0].rdata,
        RData::A(ref a) if Ipv4Addr::from(a.address) == Ipv4Addr::new(192, 168, 1, 40)
    ));

    // 2. Operator record wins collision deterministically -> verify over real TCP DNS!
    dns.zone
        .put_operator_record(&DnsRecordSpec {
            name: "api".into(),
            rtype: "A".into(),
            value: "192.168.1.99".into(),
            ttl_secs: 120,
        })
        .unwrap();

    let tcp_raw = query_dns_tcp(dns.tcp_addr, "api.home.internal", TYPE::A).await;
    let tcp_ans = Packet::parse(&tcp_raw).unwrap();
    assert_eq!(tcp_ans.rcode(), RCODE::NoError);
    assert_eq!(tcp_ans.answers.len(), 1);
    assert!(matches!(
        tcp_ans.answers[0].rdata,
        RData::A(ref a) if Ipv4Addr::from(a.address) == Ipv4Addr::new(192, 168, 1, 99)
    ));

    // 3. Unknown name inside zone -> NXDOMAIN; external zone -> REFUSED.
    let nx_raw = query_dns_udp(dns.udp_addr, "missing.home.internal", TYPE::A).await;
    assert_eq!(Packet::parse(&nx_raw).unwrap().rcode(), RCODE::NameError);
    let refused_raw = query_dns_udp(dns.udp_addr, "example.com", TYPE::A).await;
    assert_eq!(Packet::parse(&refused_raw).unwrap().rcode(), RCODE::Refused);

    dns.shutdown().await;
}

#[tokio::test]
async fn shared_udp_hub_shares_socket_preserves_repeats_and_releases_port() {
    let kernel = Kernel::new();
    let hub = UdpHub::new(Arc::clone(&kernel));

    // Subscriber A binds ephemeral loopback port.
    let mut sub_a = hub
        .listen(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), None)
        .await
        .unwrap();
    let addr = sub_a.local_addr();

    // Subscriber B attaches to the EXACT same port with a sender filter -> still 1 OS socket!
    let mut sub_b = hub
        .listen(addr, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .await
        .unwrap();
    assert_eq!(hub.active_binding_count(), 1);

    let bindings = kernel
        .ask(
            &CallerContext::local_operator(),
            &QueryRequest::rows(Source::UdpBindings),
        )
        .unwrap();
    assert_eq!(bindings.value[0]["subscriber_count"], json!(2));

    let rev_before_packets = kernel.status().revision;

    // Send TWO byte-identical datagrams from an external UDP socket.
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender.send_to(b"hello", addr).await.unwrap();
    sender.send_to(b"hello", addr).await.unwrap();

    for expected in 0..2 {
        let StreamEvent::Item(da) = tokio::time::timeout(Duration::from_secs(2), sub_a.next())
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected datagram #{expected} for A");
        };
        let StreamEvent::Item(db) = tokio::time::timeout(Duration::from_secs(2), sub_b.next())
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected datagram #{expected} for B");
        };
        assert_eq!(BASE64.decode(&da.payload_b64).unwrap(), b"hello");
        assert_eq!(BASE64.decode(&db.payload_b64).unwrap(), b"hello");
    }

    // Datagrams MUST NOT advance global FactStore revisions.
    assert_eq!(kernel.status().revision, rev_before_packets);

    // Drop A -> socket stays alive for B!
    drop(sub_a);
    assert_eq!(hub.active_binding_count(), 1);
    sender.send_to(b"still-here", addr).await.unwrap();
    let StreamEvent::Item(db) = tokio::time::timeout(Duration::from_secs(2), sub_b.next())
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected datagram for B after A dropped");
    };
    assert_eq!(BASE64.decode(&db.payload_b64).unwrap(), b"still-here");

    // Drop B -> socket is immediately released and port can be rebound!
    drop(sub_b);
    assert_eq!(hub.active_binding_count(), 0);
    // Allow aborted recv_task to drop its Arc<UdpSocket>.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let rebound = UdpSocket::bind(addr)
        .await
        .expect("port must be released after last subscriber drops");
    drop(rebound);
}

#[tokio::test]
async fn mdns_responder_and_observer_exchange_real_dnssd_packets_and_goodbye() {
    let kernel_a = Kernel::new();
    let kernel_b = Kernel::new();
    let op = CallerContext::local_operator();
    let pond = CallerContext::pond_read_only();

    // Reserve two loopback ports for isolated deterministic DNS-SD exchange.
    let probe_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_b = probe_b.local_addr().unwrap();
    drop(probe_b);

    let mdns_b = MdnsEngine::start_loopback(addr_b, addr_b, "loopback-test", Arc::clone(&kernel_b))
        .await
        .unwrap();
    let mdns_a = MdnsEngine::start_loopback(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        addr_b,
        "loopback-test",
        Arc::clone(&kernel_a),
    )
    .await
    .unwrap();

    let mut b_pond_watch = kernel_b
        .watch(
            &pond,
            &QueryRequest {
                source: Source::Services,
                output: QueryOutput::Count,
                query: Default::default(),
            },
        )
        .unwrap();
    assert_eq!(b_pond_watch.next().await.unwrap().unwrap().value, json!(0));

    // Daemon A admits a LanDiscoverable offer -> broadcasts real PTR+SRV+TXT+A packet to Daemon B!
    kernel_a
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![OfferSpec {
                    stable_id: "studio-api".into(),
                    generation: "g1".into(),
                    service_name: "studio-api".into(),
                    kind: "_http._tcp".into(),
                    host: "studio".into(),
                    address: "192.168.1.77".into(),
                    port: 8080,
                    locality: Locality::Lan,
                    network_scope: "lan".into(),
                    scheme: "http".into(),
                    project: String::new(),
                    exposure: ExposurePolicy::LanDiscoverable,
                    lifetime: Lifetime::Session,
                    lease_ttl_ms: None,
                    readiness: ReadinessMode::Declared,
                    origin: "docker".into(),
                }],
            },
        )
        .unwrap();

    // Daemon B's Pond watch immediately sees 1 mDNS-discovered LAN service!
    let discovered = tokio::time::timeout(Duration::from_secs(2), b_pond_watch.next())
        .await
        .expect("daemon B should discover mDNS announcement")
        .unwrap()
        .unwrap();
    assert_eq!(discovered.value, json!(1));

    let records = kernel_b
        .ask(&op, &QueryRequest::rows(Source::MdnsRecords))
        .unwrap();
    assert_eq!(records.value.as_array().unwrap().len(), 1);
    assert_eq!(records.value[0]["instance"], json!("studio-api"));
    assert_eq!(records.value[0]["address"], json!("192.168.1.77"));

    // Daemon A withdraws -> sends TTL=0 goodbye -> Daemon B removes it cleanly!
    kernel_a
        .replace_offers(
            &op,
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![],
            },
        )
        .unwrap();

    let gone = tokio::time::timeout(Duration::from_secs(2), b_pond_watch.next())
        .await
        .expect("daemon B should observe TTL=0 goodbye")
        .unwrap()
        .unwrap();
    assert_eq!(gone.value, json!(0));

    mdns_a.shutdown().await;
    mdns_b.shutdown().await;
}

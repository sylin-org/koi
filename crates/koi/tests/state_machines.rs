#![allow(clippy::unwrap_used)]

use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Bytes};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use koi::kernel::{Kernel, clock::ManualClock, grant::CallerContext};
use koi::network::mdns::{MdnsCache, build_announcement_packet};
use koi::surfaces::http;
use koi_wire::{
    Coverage, ExposurePolicy, Lifetime, Locality, OfferRow, OfferSpec, OwnerCoverageUpdate,
    ReadinessMode, ReplaceOffersRequest,
};
use serde_json::{Value, json};
use std::net::SocketAddr;

fn spec(stable: &str, name: &str, address: &str, port: u16) -> OfferSpec {
    OfferSpec {
        stable_id: stable.into(),
        generation: "g1".into(),
        service_name: name.into(),
        kind: "_http._tcp".into(),
        host: "host".into(),
        address: address.into(),
        port,
        locality: Locality::Lan,
        network_scope: "lan".into(),
        scheme: String::new(),
        project: String::new(),
        exposure: ExposurePolicy::LocalOnly,
        lifetime: Lifetime::Session,
        lease_ttl_ms: None,
        readiness: ReadinessMode::Declared,
        origin: "app".into(),
    }
}

fn put(
    k: &Kernel,
    caller: &CallerContext,
    owner: &str,
    offers: Vec<OfferSpec>,
) -> Result<u64, String> {
    k.replace_offers(
        caller,
        ReplaceOffersRequest {
            owner: owner.into(),
            offers,
        },
    )
    .map_err(|e| e.to_string())
}

async fn mcp(server: &http::BoundServer, body: Value) -> Value {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let req = Request::builder()
        .uri(format!("http://{}/v1/mcp", server.addr))
        .method("POST")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap();
    let res = client.request(req).await.unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn mcp_on_the_container_listener_keeps_the_workload_grant() {
    let kernel = Kernel::new();
    let workload = CallerContext::container_bridge("container-bridge:docker0");
    assert!(
        !workload.can_read(koi_wire::Source::Machines),
        "precondition: the Workload role cannot read `machines`"
    );
    let server = http::bind_and_serve(SocketAddr::from(([127, 0, 0, 1], 0)), kernel, workload)
        .await
        .unwrap();
    let mut leaked = Vec::new();
    for source in ["machines", "links", "knocks", "attention"] {
        let reply = mcp(
            &server,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                   "params":{"name":"koi_query","arguments":{"source":source}}}),
        )
        .await;
        if reply["result"]["isError"] != json!(true) {
            leaked.push(source);
        }
    }
    assert!(leaked.is_empty(), "readable through /v1/mcp: {leaked:?}");
}

#[test]
fn a_container_cannot_rewrite_the_operators_drop_in_routes() {
    let k = Kernel::new();
    put(
        &k,
        &CallerContext::local_operator(),
        koi::workloads::DROPIN_OWNER,
        vec![spec("grafana", "grafana", "127.0.0.1", 3000)],
    )
    .unwrap();
    let wiped = put(
        &k,
        &CallerContext::container_bridge("container-bridge:docker0"),
        koi::workloads::DROPIN_OWNER,
        vec![],
    );
    assert!(
        wiped.is_err(),
        "a Workload caller replaced the `dropin` owner"
    );
    assert_eq!(k.store().offers.snapshot().rows.len(), 1);
}

#[test]
fn coverage_updates_cannot_exhaust_the_owner_table() {
    let k = Kernel::new();
    let workload = CallerContext::container_bridge("container-bridge:docker0");
    for i in 0..256 {
        k.set_owner_coverage(
            &workload,
            OwnerCoverageUpdate {
                owner: format!("x{i}"),
                coverage: Coverage::Available,
            },
        )
        .unwrap();
    }
    let update = |owner: String, coverage| {
        k.set_owner_coverage(&workload, OwnerCoverageUpdate { owner, coverage })
    };
    let down = || Coverage::Unavailable {
        reason: "offline".into(),
    };
    for i in 0..256 {
        update(format!("x{i}"), down()).unwrap();
    }
    assert!(update("overflow".into(), down()).is_err());
    assert!(
        put(
            &k,
            &workload,
            "overflow",
            vec![spec("web", "web", "172.17.0.3", 80)]
        )
        .is_err()
    );
    update("x0".into(), Coverage::Available).unwrap();
    update("overflow".into(), down()).unwrap();
    k.set_owner_coverage(
        &CallerContext::local_operator(),
        OwnerCoverageUpdate {
            owner: "docker".into(),
            coverage: down(),
        },
    )
    .unwrap();
    let docker = put(
        &k,
        &CallerContext::local_operator(),
        "docker",
        vec![spec("web", "web", "172.17.0.2", 80)],
    );
    assert!(docker.is_ok(), "host publisher rejected: {docker:?}");
}

#[test]
fn offer_ids_stay_unique_after_a_lease_expires() {
    let clock = ManualClock::new(1_000);
    let k = Kernel::with_clock(clock.clone());
    let workload = CallerContext::container_bridge("container-bridge:docker0");
    let mut leased = spec("b::c", "one", "172.17.0.2", 1);
    leased.lifetime = Lifetime::Lease;
    leased.lease_ttl_ms = Some(1_000);
    put(
        &k,
        &workload,
        "a",
        vec![leased, spec("b::c", "one", "172.17.0.2", 2)],
    )
    .unwrap();
    put(
        &k,
        &workload,
        "a::b",
        vec![spec("c", "two", "172.17.0.3", 3)],
    )
    .unwrap();
    let before = k
        .store()
        .offers
        .snapshot()
        .rows
        .iter()
        .find(|o| o.port == 2)
        .unwrap()
        .offer_id
        .clone();
    clock.advance_ms(1_001);
    k.tick();
    assert_eq!(
        before,
        k.store()
            .offers
            .snapshot()
            .rows
            .iter()
            .find(|o| o.port == 2)
            .unwrap()
            .offer_id
    );
    k.tick();
    let mut ids: Vec<String> = k
        .store()
        .offers
        .snapshot()
        .rows
        .iter()
        .map(|o| o.offer_id.clone())
        .collect();
    let total = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), total, "duplicate offer_id after expiry: {ids:?}");
}

fn dns_sd(instance: &str, host: &str, address: &str, ttl: u32) -> Vec<u8> {
    use simple_dns::rdata::{AAAA, RData, SRV};
    use simple_dns::{CLASS, Name, Packet, PacketFlag, ResourceRecord};
    let mut packet = Packet::new_reply(0);
    packet.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
    packet.answers.push(ResourceRecord::new(
        Name::new_unchecked(instance).into_owned(),
        CLASS::IN,
        ttl,
        RData::SRV(SRV {
            priority: 0,
            weight: 0,
            port: 80,
            target: Name::new_unchecked(host).into_owned(),
        }),
    ));
    packet.additional_records.push(ResourceRecord::new(
        Name::new_unchecked(host).into_owned(),
        CLASS::IN,
        ttl,
        RData::AAAA(AAAA {
            address: u128::from(address.parse::<std::net::Ipv6Addr>().unwrap()),
        }),
    ));
    packet.build_bytes_vec().unwrap()
}

#[test]
fn one_lan_device_cannot_freeze_the_learned_mdns_offers() {
    let mut cache = MdnsCache::new();
    cache.ingest_packet(
        "eth0",
        &dns_sd("a._x._tcp.local", "h1.local", "fd00:1::2", u32::MAX),
        0,
    );
    cache.ingest_packet(
        "eth0",
        &dns_sd("a._x._tcp.local:fd00", "h2.local", "1::2", u32::MAX),
        0,
    );
    let (records, offers) = cache.project();
    assert_eq!((records.len(), offers.len()), (2, 2), "precondition");
    let k = Kernel::new();
    assert!(records.iter().all(|r| r.ttl_secs == 4500));
    cache.expire(4_500_001);
    assert!(cache.project().0.is_empty());
    let admitted = put(&k, &CallerContext::local_operator(), "mdns", offers);
    assert!(admitted.is_ok(), "whole mDNS slice rejected: {admitted:?}");
}

#[test]
fn a_late_goodbye_does_not_evict_the_replacement() {
    let old = OfferRow {
        offer_id: "o".into(),
        endpoint_id: "e".into(),
        owner: "app".into(),
        stable_id: "s".into(),
        generation: "g".into(),
        service_name: "web".into(),
        kind: "_http._tcp".into(),
        host: "peer.local".into(),
        address: "192.0.2.5".into(),
        port: 8080,
        locality: "lan".into(),
        network_scope: "lan".into(),
        scheme: String::new(),
        exposure: "lan_discoverable".into(),
        lifetime: "session".into(),
        project: String::new(),
        readiness_mode: "declared".into(),
        readiness_path: String::new(),
    };
    let new = OfferRow {
        port: 8443,
        ..old.clone()
    };
    let mut cache = MdnsCache::new();
    cache.ingest_packet("eth0", &build_announcement_packet(&new, 120).unwrap(), 0);
    cache.ingest_packet("eth0", &build_announcement_packet(&old, 0).unwrap(), 1);
    assert_eq!(cache.project().1[0].port, 8443);
    cache.expire(1000);
    assert_eq!(cache.project().1[0].port, 8443);
    cache.expire(1001);
    assert!(cache.project().1.is_empty());
}

#[test]
fn machine_and_leaf_are_bounded_by_the_issuer() {
    use koi::certmesh::web::*;
    let root = WebRootBundle::generate("Lab", "lab.internal").unwrap();
    let start = time::OffsetDateTime::now_utc();
    let ca = issue_machine_authority(&root, "member", MACHINE_VALIDITY_DAYS).unwrap();
    let leaf = issue_leaf_cert(&ca, &["member.lab.internal".into()], 30).unwrap();
    let end = not_after(&ca.cert_pem).unwrap();
    assert!((172798..=172801).contains(&(end - start).whole_seconds()));
    assert_eq!(not_after(&leaf.cert_pem).unwrap(), end);
    let short = issue_machine_authority(&root, "member", 1).unwrap();
    let leaf = issue_leaf_cert(&short, &["member.lab.internal".into()], 2).unwrap();
    assert_eq!(
        not_after(&short.cert_pem).unwrap(),
        not_after(&leaf.cert_pem).unwrap()
    );
}

async fn request(
    server: &http::BoundServer,
    method: &str,
    path: &str,
    payload: Value,
) -> (u16, Value) {
    let req = Request::builder()
        .uri(format!("http://{}{path}", server.addr))
        .method(method)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload.to_string())))
        .unwrap();
    let res = Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>()
        .request(req)
        .await
        .unwrap();
    let status = res.status().as_u16();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

#[tokio::test]
async fn operator_dns_deletion_persists_and_bridge_cannot_rotate_delete_or_send_udp() {
    use koi::{kernel::persist::StateDir, network::dns::DnsZone};
    use std::sync::Arc;
    let tmp = tempfile::tempdir().unwrap();
    let dir = Arc::new(StateDir::open(tmp.path()).unwrap());
    let kernel = Kernel::new();
    let zone = DnsZone::new("internal", kernel.clone());
    zone.attach_state_dir(dir.clone()).unwrap();
    let providers = http::HttpProviders {
        dns_zone: Some(zone),
        ..Default::default()
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let op = http::bind_and_serve_with_providers(
        addr,
        kernel.clone(),
        providers.clone(),
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let bridge = http::bind_and_serve_with_providers(
        addr,
        kernel,
        providers,
        CallerContext::container_bridge("bridge"),
    )
    .await
    .unwrap();
    let dns = "/v1/dns/records";
    let record = json!({"name":"app","rtype":"A","value":"192.0.2.3","ttl_secs":30});
    assert_eq!(request(&op, "PUT", dns, record.clone()).await.0, 200);
    assert_eq!(request(&bridge, "DELETE", dns, record.clone()).await.0, 403);
    assert_eq!(dir.load_dns_records().unwrap().len(), 1);
    assert_eq!(request(&op, "DELETE", dns, record).await.0, 200);
    assert!(dir.load_dns_records().unwrap().is_empty());
    for path in ["crl", "crl.der", "ocsp/123"] {
        assert_eq!(
            request(&op, "GET", &format!("/v1/certmesh/{path}"), Value::Null)
                .await
                .0,
            404
        );
    }
    assert_eq!(
        request(
            &bridge,
            "POST",
            "/v1/udp/send",
            json!({"port":1,"target":"127.0.0.1:1","payload_b64":""})
        )
        .await
        .0,
        403
    );
    let rotate = "/v1/identity/rotate";
    assert_eq!(request(&bridge, "POST", rotate, json!({})).await.0, 403);
    let (_, old) = request(&op, "GET", "/v1/identity/jwks", Value::Null).await;
    let (status, new) = request(&op, "POST", rotate, json!({})).await;
    assert_eq!(status, 200);
    assert_ne!(new["keys"][0], old["keys"][0]);
    assert_eq!(new["keys"][1], old["keys"][0]);
    assert!(new["keys"][1]["kid"].is_string());
}

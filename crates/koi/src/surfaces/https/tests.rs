use super::*;

use koi_wire::OfferRow;

fn mdns_route_offer(instance: &str, address: &str, port: u16) -> OfferRow {
    OfferRow {
        offer_id: format!("mdns:{instance}:{address}"),
        endpoint_id: format!("ep:{instance}:{address}"),
        owner: "mdns".to_owned(),
        stable_id: format!("mdns:{instance}"),
        generation: format!("{address}:{port}"),
        service_name: instance.to_owned(),
        kind: KOI_ROUTE_SERVICE_TYPE.to_owned(),
        host: "peer.local".to_owned(),
        address: address.to_owned(),
        port,
        locality: "lan".to_owned(),
        network_scope: "lan".to_owned(),
        scheme: String::new(),
        exposure: "local_only".to_owned(),
        lifetime: "session".to_owned(),
        project: String::new(),
        readiness_mode: "declared".to_owned(),
        readiness_path: String::new(),
    }
}

#[test]
fn verified_mesh_routes_enforce_roster_membership_and_prefer_ipv4() {
    let mut members = HashSet::new();
    members.insert("example-lab-server".to_owned());

    let offers = vec![
        // Spoofed route from an unauthenticated LAN machine — MUST be rejected.
        mdns_route_offer("grafana--rogue-laptop", "192.168.1.99", 443),
        // Dual-stack verified member route — IPv4 must win over IPv6.
        mdns_route_offer("ollama--example-lab-server", "2001:db8::95", 443),
        mdns_route_offer("ollama--example-lab-server", "192.0.2.95", 443),
        mdns_route_offer("secret--example-lab-server", "fe80::2", 443),
        mdns_route_offer("secret--example-lab-server", "169.254.100.1", 443),
        mdns_route_offer("secret--example lab server", "192.0.2.65", 443),
        mdns_route_offer("secret--example-lab-server (2)", "192.0.2.66", 443),
        // Loopback address must be rejected.
        mdns_route_offer("secret--example-lab-server", "127.0.0.1", 443),
    ];

    let routes = select_verified_mesh_routes("internal", &members, &offers);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].prefix, "ollama");
    assert_eq!(routes[0].machine, "example-lab-server");
    assert_eq!(routes[0].fqdn, "ollama.example-lab-server.internal");
    assert_eq!(routes[0].url, "https://ollama.example-lab-server.internal");
    assert_eq!(routes[0].address, "192.0.2.95");
}

fn dns_a(zone: &DnsZone, name: &str, local: bool) -> Vec<Ipv4Addr> {
    use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE, rdata::RData};
    let mut q = Packet::new_query(1);
    q.questions.push(Question::new(
        Name::new(name).unwrap(),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let wire = zone
        .answer_wire_for_client(&q.build_bytes_vec().unwrap(), local)
        .unwrap();
    Packet::parse(&wire)
        .unwrap()
        .answers
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::A(a) => Some(Ipv4Addr::from(a.address)),
            _ => None,
        })
        .collect()
}

#[test]
fn dns_does_not_publish_retained_or_private_upstreams() {
    use crate::kernel::lan::Link;
    let kernel = Kernel::new();
    let (tx, rx) = watch::channel(None);
    kernel.inject_lan(rx);
    let zone = DnsZone::new("internal", kernel);
    let mut o = mdns_route_offer("sample", "192.0.2.5", 443);
    o.owner = "demo".into();
    o.locality = "lan".into();
    o.exposure = "lan_discoverable".into();
    zone.replace_offer_records(&[o.clone()]);
    let name = "sample.internal";
    assert!(dns_a(&zone, name, false).is_empty());
    let link = Link::test_link();
    tx.send_replace(Some(link.clone()));
    assert_eq!(dns_a(&zone, name, false), vec![link.ip]);
    tx.send_replace(Some(Link {
        ip: Ipv4Addr::new(192, 0, 2, 6),
        ..link.clone()
    }));
    assert!(dns_a(&zone, name, false).is_empty());
    assert_eq!(dns_a(&zone, name, true), vec![link.ip]);
    tx.send_replace(Some(link));
    o.exposure = "mesh_https".into();
    zone.replace_offer_records(&[o]);
    assert!(dns_a(&zone, name, false).is_empty());
}

#[tokio::test]
async fn coordinator_tracks_lan_without_an_unrelated_offer_event() {
    use crate::kernel::lan::Link;
    let kernel = Kernel::new();
    let (tx, rx) = watch::channel(None);
    kernel.inject_lan(rx);
    let node =
        CertmeshNode::start("127.0.0.1:0".parse().unwrap(), "desk", kernel.clone(), None).unwrap();
    node.found_space(crate::certmesh::FoundSpaceRequest {
        name: "Lab".into(),
        suffix: "lab.internal".into(),
        mode: koi_roster::RosterMode::Automatic,
        recovery_words: None,
        machine_name: None,
    })
    .unwrap();
    let zone = DnsZone::new("lab.internal", kernel.clone());
    let hp = HttpsPondHandle::new();
    let mut info = hp.subscribe_info();
    hp.arm(
        Some("127.0.0.1:0".parse().unwrap()),
        Some("0.0.0.0:5643".parse().unwrap()),
        node.clone(),
        zone.clone(),
        kernel.clone(),
    );
    let first = Link::test_link();
    let second = Link {
        ip: Ipv4Addr::new(192, 0, 2, 6),
        ..first.clone()
    };
    for selected in [None, Some(first.clone()), Some(second), None, Some(first)] {
        let ip = selected.as_ref().map(|l| l.ip);
        tx.send_replace(selected);
        let snapshot = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            info.wait_for(|i| i.active && i.lan_ip == ip.map(|v| v.to_string())),
        )
        .await
        .unwrap()
        .unwrap()
        .clone();
        assert_eq!(snapshot.pond_port, ip.map(|_| 5643));
        assert_eq!(build_onboarding_qr(&snapshot).is_ok(), ip.is_some());
        assert_eq!(
            serde_json::to_value(&snapshot)
                .unwrap()
                .get("lan_ip")
                .unwrap()
                .is_null(),
            ip.is_none()
        );
        let name = "koi.desk.lab.internal";
        assert!(dns_a(&zone, name, false).is_empty());
        assert_eq!(dns_a(&zone, name, true), vec![Ipv4Addr::LOCALHOST]);
        reconcile_dns(
            &node.space_summary(),
            ip,
            &[
                (name.into(), false),
                ("private.desk.lab.internal".into(), true),
            ],
            &[],
            &zone,
            &joined_peers(&kernel),
        );
        assert_eq!(
            dns_a(&zone, name, false),
            ip.into_iter().collect::<Vec<_>>()
        );
        assert!(dns_a(&zone, "private.desk.lab.internal", false).is_empty());
        let endpoint = ip.map(|v| std::net::SocketAddrV4::new(v, 443));
        let offers = build_mesh_route_offers(&node.space_summary(), endpoint, &snapshot.routes);
        assert_eq!(offers.len(), if ip.is_some() { 2 } else { 0 });
        assert!(offers.iter().all(|o| o.address == ip.unwrap().to_string()));
    }
    hp.shutdown().await;
    node.shutdown().await;
}

#[test]
fn apple_mobileconfig_and_qr_svg_render_cleanly() {
    let fake_pem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
    let xml = render_apple_mobileconfig("home", "internal", fake_pem).expect("mobileconfig");
    assert!(xml.contains("com.apple.security.root"));
    assert!(xml.contains("<data>MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A</data>"));
    assert!(xml.contains("koi-internal.crt"));
    // Deterministic UUIDs across repeated generations.
    let xml2 = render_apple_mobileconfig("home", "internal", fake_pem).expect("mobileconfig");
    assert_eq!(xml, xml2);

    let svg = render_qr_svg("http://192.0.2.37:5643/v1/certmesh/apple-profile").expect("qr svg");
    assert!(svg.contains("<svg"));
    assert!(svg.contains("</svg>"));
}
#[tokio::test]
async fn rearm_cancels_and_releases_previous_coordinator() {
    let kernel = Kernel::new();
    let node = CertmeshNode::start(
        "127.0.0.1:0".parse().unwrap(),
        "holder",
        kernel.clone(),
        None,
    )
    .unwrap();
    let hp = HttpsPondHandle::new();
    let arm = || {
        hp.arm(
            None,
            None,
            node.clone(),
            DnsZone::new("lab.internal", kernel.clone()),
            kernel.clone(),
        )
    };
    arm();
    let previous = hp.task.lock().unwrap().as_ref().unwrap().abort_handle();
    arm();
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(previous.is_finished());
    hp.shutdown().await;
    node.shutdown().await;
}

#[tokio::test]
async fn blocked_os_worker_cannot_stall_sni_route_mutations() {
    let kernel = Kernel::new();
    let node =
        CertmeshNode::start("127.0.0.1:0".parse().unwrap(), "desk", kernel.clone(), None).unwrap();
    node.found_space(crate::certmesh::FoundSpaceRequest {
        name: "lab".into(),
        suffix: "lab.internal".into(),
        mode: koi_roster::RosterMode::Automatic,
        recovery_words: None,
        machine_name: None,
    })
    .unwrap();
    let hp = HttpsPondHandle::new();
    let mut info = hp.subscribe_info();
    let guard = hp.os_gate.lock().await;
    hp.arm(
        Some("127.0.0.1:0".parse().unwrap()),
        Some("127.0.0.1:5643".parse().unwrap()),
        node.clone(),
        DnsZone::new("lab.internal", kernel.clone()),
        kernel,
    );
    let limit = std::time::Duration::from_secs(3);
    tokio::time::timeout(limit, info.wait_for(|i| i.active))
        .await
        .unwrap()
        .unwrap();
    hp.put_route(IngressRouteSpec {
        prefix: "demo".into(),
        upstream: "8420".into(),
        path: String::new(),
        loopback_only: false,
    })
    .unwrap();
    tokio::time::timeout(
        limit,
        info.wait_for(|i| i.routes.iter().any(|r| r.prefix == "demo")),
    )
    .await
    .unwrap()
    .unwrap();
    hp.remove_route("demo").unwrap();
    tokio::time::timeout(
        limit,
        info.wait_for(|i| i.routes.iter().all(|r| r.prefix != "demo")),
    )
    .await
    .unwrap()
    .unwrap();
    drop(guard);
    hp.shutdown().await;
    node.shutdown().await;
}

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
    let first = node.web_authority_fingerprint("desk").unwrap();
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(86401)).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
        if kernel
            .recent_activity()
            .iter()
            .any(|e| e.kind == "certmesh.https_rotated")
        {
            break;
        }
    }
    tokio::time::resume();
    assert!(
        kernel
            .recent_activity()
            .iter()
            .any(|e| e.kind == "certmesh.https_rotated")
    );
    assert_eq!(first, node.web_authority_fingerprint("desk").unwrap());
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
        mode: Default::default(),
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

/// Invariant: while the front door is active it serves a chain under the
/// machine's current web authority, and that chain is renewed before it expires.
#[tokio::test]
async fn front_door_follows_a_refreshed_machine_authority() {
    use crate::kernel::lan::OnboardingMode;
    use std::time::Duration;
    let (keeper_kernel, kernel) = (Kernel::new(), Kernel::new());
    let (_lan, lan_rx) = watch::channel(None);
    kernel.inject_lan(lan_rx);
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let keeper = CertmeshNode::start(lo, "keeper", keeper_kernel, None).unwrap();
    let member = CertmeshNode::start(lo, "member", kernel.clone(), None).unwrap();
    member.set_onboarding_policy(OnboardingPolicy {
        mode: OnboardingMode::Relaxed,
        home_safe: true,
        window_expires_at_ms: u64::MAX,
    });
    keeper
        .found_space(crate::certmesh::FoundSpaceRequest {
            name: "Lab".into(),
            suffix: "lab.internal".into(),
            mode: koi_roster::RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .unwrap();
    keeper
        .invite_and_admit_fleet(vec![member.peer_addr()], vec![])
        .await
        .unwrap();
    for _ in 0..200 {
        if member
            .space_summary()
            .is_some_and(|s| s.has_web_root && s.web_authority_domain.is_some())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let hp = HttpsPondHandle::new();
    let mut info = hp.subscribe_info();
    hp.arm(
        Some(lo),
        Some("0.0.0.0:5643".parse().unwrap()),
        member.clone(),
        DnsZone::new("lab.internal", kernel.clone()),
        kernel.clone(),
    );
    tokio::time::timeout(Duration::from_secs(10), info.wait_for(|i| i.active))
        .await
        .expect("front door active on the member")
        .unwrap();

    // A reconnect outside the crossed-dial window starts a new link task on
    // the keeper, which issues the member a fresh 48-hour authority.
    // Learn the route over the real authenticated link with multicast disabled.
    let mut updates = member.subscribe_gossip();
    keeper.publish_local_gossip_routes(vec![crate::certmesh::transport::GossipRoute {
        prefix: "grafana".into(),
        port: 8443,
        protocol: "https".into(),
        alpn_h2: false,
        ready: true,
    }]);
    tokio::time::timeout(Duration::from_secs(5), updates.changed())
        .await
        .unwrap()
        .unwrap();
    let mut hints = member.gossip_routes();
    // The test socket is loopback. Model the proven VPN address at the
    // reconciliation boundary, where loopback must never enter remote DNS.
    let vpn = "192.0.2.3".parse().unwrap();
    hints[0].peer_ip = vpn;
    let joined = BTreeMap::from([("keeper".into(), vpn)]);
    let rows = reconcile_mesh_routes(&member.space_summary(), &kernel, &joined, false, hints);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].url, "https://grafana.keeper.lab.internal:8443");
    assert_eq!(rows[0].address, "192.0.2.3");

    let mut authority = member.subscribe_web_cert();
    authority.borrow_and_update();
    tokio::time::sleep(Duration::from_millis(5_500)).await;
    member.sync_with_peer(keeper.peer_addr()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), authority.changed())
        .await
        .expect("precondition: the keeper reissued the authority on reconnect")
        .unwrap();

    hp.poke();
    let mut rotated = false;
    for _ in 0..60 {
        if kernel
            .recent_activity()
            .iter()
            .any(|e| e.kind == "certmesh.https_rotated")
        {
            rotated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        rotated,
        "the member committed a new authority; the front door still serves the leaf issued under the old one"
    );
    hp.shutdown().await;
    member.shutdown().await;
    keeper.shutdown().await;
}

/// Invariant: which upstream serves `<name>.<machine>.<suffix>` is decided by
/// the host, and a container cannot point a route at the host's loopback.
#[test]
fn a_container_cannot_take_another_owners_route() {
    let kernel = Kernel::new();
    let offer = |address: &str, port: u16| koi_wire::OfferSpec {
        stable_id: "grafana".into(),
        generation: "g1".into(),
        service_name: "grafana".into(),
        kind: "_http._tcp".into(),
        host: "desk".into(),
        address: address.into(),
        port,
        locality: koi_wire::Locality::Lan,
        network_scope: "lan".into(),
        scheme: String::new(),
        project: String::new(),
        exposure: koi_wire::ExposurePolicy::MeshHttps,
        lifetime: koi_wire::Lifetime::Session,
        lease_ttl_ms: None,
        readiness: koi_wire::ReadinessMode::Declared,
        origin: "app".into(),
    };
    kernel
        .replace_offers(
            &CallerContext::local_operator(),
            ReplaceOffersRequest {
                owner: "docker".into(),
                offers: vec![offer("172.17.0.2", 3000)],
            },
        )
        .unwrap();
    // What any container on the bridge listener can send to PUT /v1/offers.
    for address in [
        "127.0.0.1",
        "127.1.2.3",
        "::1",
        "::ffff:127.0.0.1",
        "169.254.0.1",
        "fe80::1",
        "::",
        "0.0.0.0",
        "malformed",
    ] {
        assert!(
            kernel
                .replace_offers(
                    &CallerContext::container_bridge("container-bridge:docker0"),
                    ReplaceOffersRequest {
                        owner: "aaa".into(),
                        offers: vec![offer(address, 9000)],
                    },
                )
                .is_err(),
            "{address}"
        );
    }
    kernel
        .replace_offers(
            &CallerContext::container_bridge("docker0"),
            ReplaceOffersRequest {
                owner: "aaa".into(),
                offers: vec![offer("172.17.0.4", 9000)],
            },
        )
        .unwrap();
    let summary = Some(SpaceSummary {
        freshness: koi_roster::Freshness::Unbounded,
        space_name: "Lab".into(),
        suffix: "lab.internal".into(),
        local_machine_name: "desk".into(),
        has_web_root: true,
        web_authority_domain: Some("desk.lab.internal".into()),
    });
    let (rows, _) = reconcile_routes(
        &summary,
        443,
        None,
        None,
        &OperatorRouteStore::new(),
        &kernel,
        &TlsRouteTable::new(),
    );
    let grafana = rows.iter().find(|r| r.prefix == "grafana").unwrap();
    assert_eq!(
        (grafana.source.as_str(), grafana.upstream.as_str()),
        ("offer:docker", "172.17.0.2:3000")
    );
}

#[tokio::test]
async fn front_door_retry_backoff_survives_unrelated_wakes() {
    use std::time::Duration;
    let kernel = Kernel::new();
    let (_lan, lan_rx) = watch::channel(None);
    kernel.inject_lan(lan_rx);
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let keeper = CertmeshNode::start(lo, "keeper", kernel.clone(), None).unwrap();
    keeper
        .found_space(crate::certmesh::FoundSpaceRequest {
            name: "Lab".into(),
            suffix: "lab.internal".into(),
            mode: koi_roster::RosterMode::Automatic,
            recovery_words: None,
            machine_name: None,
        })
        .unwrap();

    // Occupy a local port so the initial front-door bind fails and arms retry_at.
    let blocker = tokio::net::TcpListener::bind(lo).await.unwrap();
    let occupied = blocker.local_addr().unwrap();

    let hp = HttpsPondHandle::new();
    let mut info = hp.subscribe_info();
    hp.arm(
        Some(occupied),
        Some("0.0.0.0:5643".parse().unwrap()),
        keeper.clone(),
        DnsZone::new("lab.internal", kernel.clone()),
        kernel.clone(),
    );

    // Let the initial bind attempt fail and schedule the 1s backoff timer.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!info.borrow().active, "precondition: initial bind failed");

    // An unrelated wake while waiting for backoff must not cancel retry_at.
    hp.poke();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(blocker);

    tokio::time::timeout(Duration::from_secs(5), info.wait_for(|i| i.active))
        .await
        .expect("front door should retry and bind after backoff without another wake")
        .unwrap();
    hp.shutdown().await;
    keeper.shutdown().await;
}

#[test]
fn cutoff_with_a_still_joined_link_withdraws_hosts_and_zone() {
    use koi_roster::Freshness;
    let zone = DnsZone::new("lab.internal", Kernel::new());
    let addr = Ipv4Addr::new(192, 0, 2, 7);
    let joined = BTreeMap::from([("peer".into(), IpAddr::V4(addr))]);
    let publish = |summary| {
        reconcile_dns(
            &summary,
            None,
            &[("desk.lab.internal".into(), true)],
            &[],
            &zone,
            &joined,
        )
    };
    let summary = Some(SpaceSummary {
        freshness: koi_roster::Freshness::Unbounded,
        space_name: "Lab".into(),
        suffix: "lab.internal".into(),
        local_machine_name: "desk".into(),
        has_web_root: true,
        web_authority_domain: Some("desk.lab.internal".into()),
    });

    for status in [
        Some(Freshness::Stale { expired_at_ms: 1 }),
        Some(Freshness::ClockSkew),
        None,
    ] {
        assert!(!publish(summary.clone()).is_empty());
        assert_eq!(dns_a(&zone, "peer.lab.internal", true), vec![addr]);
        let cutoff = status.map(|fresh| SpaceSummary {
            freshness: fresh,
            ..summary.clone().unwrap()
        });
        assert!(publish(cutoff).is_empty());
        assert!(dns_a(&zone, "peer.lab.internal", true).is_empty());
        assert!(dns_a(&zone, "desk.lab.internal", true).is_empty());
    }
}

#[test]
fn gossip_member_routes_require_specific_live_proof_and_no_mdns_ids() {
    let mut route = MeshRouteRow {
        prefix: "demo".into(),
        machine: "peer".into(),
        fqdn: "demo.peer.internal".into(),
        url: "https://demo.peer.internal".into(),
        address: "192.0.2.7".into(),
        port: 443,
        service_id: None,
        endpoint_id: None,
    };
    let mut links = [koi_wire::LinkRow {
        peer_key_id: "key".into(),
        peer_name: "PEER".into(),
        state: "joined".into(),
        address: "192.0.2.7:5642".into(),
        address_proven: true,
        peer_can_call_us: true,
    }];
    assert!(route.gossip_for("key", &links));
    assert!(!route.gossip_for("other", &links));
    assert!(!route.gossip_for("key", &[]));
    route.endpoint_id = Some("endpoint".into());
    assert!(!route.gossip_for("key", &links));
    route.endpoint_id = None;
    route.service_id = Some("service".into());
    assert!(!route.gossip_for("key", &links));
    route.service_id = None;
    links[0].address_proven = false;
    assert!(!route.gossip_for("key", &links));
    links[0].address_proven = true;
    links[0].address = "192.0.2.8:5642".into();
    assert!(!route.gossip_for("key", &links));
    links[0].address = "192.0.2.7:5642".into();
    links[0].state = "stale".into();
    assert!(!route.gossip_for("key", &links));
}

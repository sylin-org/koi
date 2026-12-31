use super::*;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum RouteSource {
    Builtin,
    Operator,
    DropIn,
    Engine,
    Workload,
}
impl RouteSource {
    fn for_owner(owner: &str) -> Self {
        use crate::kernel::grant::{HostKind, Owner};
        match Owner::parse(owner) {
            Owner::Host(host) => match host.kind {
                HostKind::Builtin | HostKind::Mdns => Self::Builtin,
                HostKind::Operator => Self::Operator,
                HostKind::DropIn => Self::DropIn,
                HostKind::Engine => Self::Engine,
            },
            Owner::Workload(_) => Self::Workload,
        }
    }
}

pub(super) fn reconcile_routes(
    summary: &Option<SpaceSummary>,
    port: u16,
    operator_addr: Option<SocketAddr>,
    pond_addr: Option<SocketAddr>,
    operator_routes: &OperatorRouteStore,
    kernel: &Kernel,
    route_table: &TlsRouteTable,
) -> (Vec<IngressRouteRow>, Vec<(String, bool)>) {
    let Some(space) = summary else {
        kernel
            .store()
            .set_attention_slice("route-conflicts", vec![]);
        route_table.replace_all(BTreeMap::new(), None);
        return (Vec::new(), Vec::new());
    };

    let host_label = sanitize_dns_label(&space.local_machine_name);
    if host_label.is_empty() {
        kernel
            .store()
            .set_attention_slice("route-conflicts", vec![]);
        route_table.replace_all(BTreeMap::new(), None);
        return (Vec::new(), Vec::new());
    }

    let mut sni_map: BTreeMap<String, TlsRouteTarget> = BTreeMap::new();
    let mut rows: Vec<IngressRouteRow> = Vec::new();
    let mut claimed_prefixes: HashSet<String> = HashSet::new();

    // 1. Koi dogfoods its own `{prefix}.<host>.<suffix>` route:
    //    `koi.<host>.<suffix>/ui` -> loopback browsers get Operator UI, LAN gets Pond read-only.
    let koi_target = match (pond_addr, operator_addr) {
        (Some(pond), op) => Some(TlsRouteTarget {
            upstream: pond,
            loopback_upstream: op,
            loopback_only: false,
            alpn_h2: false,
        }),
        (None, Some(op)) => Some(TlsRouteTarget {
            upstream: op,
            loopback_upstream: Some(op),
            loopback_only: true,
            alpn_h2: false,
        }),
        (None, None) => None,
    };

    let host_fqdn = format!("{host_label}.{}", space.suffix);
    let koi_fqdn = format!("koi.{host_label}.{}", space.suffix);

    if let Some(target) = koi_target {
        sni_map.insert(koi_fqdn.clone(), target);
        sni_map.insert(host_fqdn.clone(), target);
        claimed_prefixes.insert("koi".to_owned());
        let display_upstream = operator_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| target.upstream.to_string());
        rows.push(IngressRouteRow {
            prefix: "koi".to_owned(),
            fqdn: koi_fqdn.clone(),
            url: format_https_url(&koi_fqdn, port, ""),
            upstream: display_upstream,
            source: "builtin".to_owned(),
            loopback_only: target.loopback_only,
            service_id: None,
            endpoint_id: None,
        });
    }

    // 2. Explicit operator-mapped routes (`koi map <prefix> <port>` / `PUT /v1/routes`).
    let op_entries = operator_routes.snapshot_entries();
    for entry in op_entries {
        if !claimed_prefixes.insert(entry.prefix.clone()) || entry.mode == PublicationMode::AsIs {
            continue;
        }
        let fqdn = format!("{}.{host_label}.{}", entry.prefix, space.suffix);
        sni_map.insert(
            fqdn.clone(),
            TlsRouteTarget {
                upstream: entry.upstream,
                loopback_upstream: None,
                loopback_only: entry.loopback_only,
                alpn_h2: false,
            },
        );
        let stable_id = format!("route:{}", entry.prefix);
        let service_id = service_id_for(OPERATOR_ROUTE_OWNER, &stable_id);
        let endpoint_id = endpoint_id_for(
            OPERATOR_ROUTE_OWNER,
            &stable_id,
            &entry.upstream.ip().to_string(),
            entry.upstream.port(),
        );
        rows.push(IngressRouteRow {
            prefix: entry.prefix,
            fqdn: fqdn.clone(),
            url: format_https_url(&fqdn, port, &entry.path),
            upstream: entry.upstream.to_string(),
            source: "operator".to_owned(),
            loopback_only: entry.loopback_only,
            service_id: Some(service_id),
            endpoint_id: Some(endpoint_id),
        });
    }

    // 3. Auto-projected local HTTP / Docker / MCP offers on this host (`owner != "mdns"`).
    let offers = kernel.store().offers.snapshot();
    let mut candidates: Vec<_> = offers
        .rows
        .iter()
        .map(|o| (RouteSource::for_owner(&o.owner), o))
        .collect();
    candidates.sort_by_key(|(source, o)| (*source, &o.owner, &o.stable_id, &o.endpoint_id));
    let mut collisions = BTreeMap::new();
    for (source, offer) in candidates {
        if offer.owner == "mdns"
            || offer.owner == crate::kernel::grant::DIRECT_OWNER
            || offer.owner == KOI_ROUTE_OWNER
            || offer.owner == KOI_DOOR_OWNER
            || offer.owner == OPERATOR_ROUTE_OWNER
            || offer.port == 0
        {
            continue;
        }
        let is_http = offer.kind.eq_ignore_ascii_case("_http._tcp")
            || offer.kind.eq_ignore_ascii_case("_https._tcp")
            || offer.kind.eq_ignore_ascii_case("_grpc._tcp")
            || offer.kind.eq_ignore_ascii_case(KOI_MCP_SERVICE_TYPE);
        let direct_port_only = offer.scheme.eq_ignore_ascii_case("direct")
            || offer.scheme.eq_ignore_ascii_case("port");
        if !is_http || direct_port_only {
            continue;
        }
        let alpn_h2 = offer.scheme.eq_ignore_ascii_case("h2")
            || offer.scheme.eq_ignore_ascii_case("grpc")
            || offer.kind.eq_ignore_ascii_case("_grpc._tcp");
        let prefix = sanitize_dns_label(&offer.service_name);
        // The operator may publish a loopback child through koi run. A workload
        // grant never inherits that privilege by setting locality or origin.
        let Ok(mut upstream_ip) = offer.address.parse::<IpAddr>() else {
            continue;
        };
        // A wildcard port published by a host engine is reachable locally.
        if source == RouteSource::Engine && upstream_ip.is_unspecified() {
            upstream_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        }
        if upstream_ip.is_unspecified()
            || (source == RouteSource::Workload
                && !usable_address(upstream_ip)
                && !kernel.operator_published(&offer.owner))
        {
            continue;
        }
        if prefix.is_empty() {
            continue;
        }
        if !claimed_prefixes.insert(prefix.clone()) {
            collisions.entry(prefix.clone()).or_insert_with(||koi_wire::AttentionRow{
                attention_id:format!("route-conflict:{prefix}"),
                severity:"warn".into(),category:"routing".into(), subject:prefix.clone(),
                summary:format!("More than one route claims {prefix}. Suppressed {}",offer.endpoint_id),
                next_action:"Assign distinct DNS labels or map the intended upstream explicitly.".into(),
            });
            continue;
        }
        let upstream = SocketAddr::new(upstream_ip, offer.port);
        let loopback_only = offer.exposure == "local_only";
        let fqdn = format!("{prefix}.{host_label}.{}", space.suffix);
        sni_map.insert(
            fqdn.clone(),
            TlsRouteTarget {
                upstream,
                loopback_upstream: None,
                loopback_only,
                alpn_h2,
            },
        );
        rows.push(IngressRouteRow {
            prefix,
            fqdn: fqdn.clone(),
            url: format_https_url(&fqdn, port, ""),
            upstream: upstream.to_string(),
            source: format!("offer:{}", offer.owner),
            loopback_only,
            service_id: Some(service_id_for(&offer.owner, &offer.stable_id)),
            endpoint_id: Some(offer.endpoint_id.clone()),
        });
    }

    kernel
        .store()
        .set_attention_slice("route-conflicts", collisions.into_values().collect());
    // DNS follows the actual SNI table, including the host alias and local-only routes.
    let local_fqdns = sni_map
        .iter()
        .map(|(name, target)| (name.clone(), target.loopback_only))
        .collect();
    route_table.replace_all(sni_map, koi_target);
    (rows, local_fqdns)
}

pub(super) fn build_operator_route_offers(
    summary: &Option<SpaceSummary>,
    operator_routes: &OperatorRouteStore,
    certmesh_node: &CertmeshNode,
) -> Vec<OfferSpec> {
    let entries = operator_routes.snapshot_entries();
    if entries.is_empty() {
        return Vec::new();
    }
    let host_label = summary
        .as_ref()
        .map(|s| sanitize_dns_label(&s.local_machine_name))
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| sanitize_dns_label(&certmesh_node.local_name()));
    let suffix = summary
        .as_ref()
        .map(|s| s.suffix.as_str())
        .unwrap_or("internal");

    entries
        .into_iter()
        .filter(|entry| entry.mode != PublicationMode::AsIs)
        .map(|entry| {
            let fqdn = if host_label.is_empty() {
                entry.prefix.clone()
            } else {
                format!("{}.{host_label}.{suffix}", entry.prefix)
            };
            let probe_path = if entry.path.is_empty() {
                "/".to_owned()
            } else {
                entry.path.clone()
            };
            OfferSpec {
                stable_id: format!("route:{}", entry.prefix),
                generation: format!("{}:{}:{}", entry.upstream, probe_path, entry.loopback_only),
                service_name: entry.prefix,
                kind: "_http._tcp".to_owned(),
                host: fqdn,
                address: entry.upstream.ip().to_string(),
                port: entry.upstream.port(),
                locality: if entry.upstream.ip().is_loopback() {
                    Locality::Loopback
                } else {
                    Locality::Lan
                },
                network_scope: if entry.loopback_only {
                    "local".to_owned()
                } else {
                    "lan".to_owned()
                },
                scheme: "http".to_owned(),
                project: "mapped-routes".to_owned(),
                exposure: if entry.loopback_only {
                    ExposurePolicy::LocalOnly
                } else {
                    ExposurePolicy::MeshHttps
                },
                lifetime: Lifetime::Durable,
                lease_ttl_ms: None,
                readiness: ReadinessMode::Http { path: probe_path },
                origin: OPERATOR_ROUTE_OWNER.to_owned(),
            }
        })
        .collect()
}

pub(super) fn publish_koi_door_offer(
    kernel: &Kernel,
    node: &CertmeshNode,
    mode: OnboardingMode,
    ip: Ipv4Addr,
    name: String,
) -> Result<u64, crate::kernel::KernelError> {
    let offer = OfferSpec {
        stable_id: format!("door:{}", sanitize_dns_label(&name)),
        generation: format!("{}:{ip}", mode.as_str()),
        service_name: name.clone(),
        kind: KOI_DOOR_SERVICE_TYPE.to_owned(),
        host: name,
        address: ip.to_string(),
        port: node.peer_addr().port(),
        locality: Locality::Lan,
        network_scope: "lan".to_owned(),
        scheme: mode.as_str().to_owned(),
        project: String::new(),
        exposure: ExposurePolicy::LanDiscoverable,
        lifetime: Lifetime::Session,
        lease_ttl_ms: None,
        readiness: ReadinessMode::Declared,
        origin: KOI_DOOR_OWNER.to_owned(),
    };
    kernel.replace_offers(
        &CallerContext::local_operator(),
        ReplaceOffersRequest {
            owner: KOI_DOOR_OWNER.to_owned(),
            offers: vec![offer],
        },
    )
}

pub(super) fn withdraw_koi_door_offer(kernel: &Kernel) -> Result<u64, crate::kernel::KernelError> {
    kernel.replace_offers(
        &CallerContext::local_operator(),
        ReplaceOffersRequest {
            owner: KOI_DOOR_OWNER.to_owned(),
            offers: Vec::new(),
        },
    )
}

/// Project the current signed name and authenticated address from the same
/// machine key. Redial hints stay available to the peer transport.
pub(super) fn joined_peers(kernel: &Kernel) -> BTreeMap<String, IpAddr> {
    let _projection = kernel.store().projection();
    let machines = kernel.store().machines.snapshot();
    let labels: BTreeMap<_, _> = machines
        .rows
        .iter()
        .filter(|m| !m.is_local)
        .map(|m| (m.machine_key_id.as_str(), sanitize_dns_label(&m.name)))
        .filter(|(_, label)| !label.is_empty())
        .collect();
    let links = kernel.store().links.snapshot();
    let mut joined = BTreeMap::new();
    for link in &links.rows {
        if link.state != "joined" || !link.address_proven {
            continue;
        }
        let Some(label) = labels.get(link.peer_key_id.as_str()) else {
            continue;
        };
        let Ok(sock) = link.address.parse::<SocketAddr>() else {
            continue;
        };
        if sock.port() != 0 && crate::kernel::lan::usable_endpoint(sock.ip()) {
            joined.insert(label.clone(), sock.ip());
        }
    }
    joined
}

/// Publishes LAN IPs into `DnsZone` (marking this machine's own FQDNs for loopback
/// substitution on local DNS queries) and returns the records for local OS hosts-file
/// fallback (mapping this machine's own FQDNs to `127.0.0.1` so local browsers take
/// the loopback Operator path).
pub(super) fn reconcile_dns(
    summary: &Option<SpaceSummary>,
    lan_https: Option<Ipv4Addr>,
    local_route_fqdns: &[(String, bool)],
    mesh_routes: &[MeshRouteRow],
    dns_zone: &DnsZone,
    joined: &BTreeMap<String, IpAddr>,
) -> Vec<(String, IpAddr)> {
    let Some(space) = summary else {
        dns_zone.replace_certmesh_records_with_local_loopback(None, Vec::new(), HashSet::new());
        return Vec::new();
    };

    if !space.freshness.allows_traffic() {
        dns_zone.replace_certmesh_records_with_local_loopback(
            Some(&space.suffix),
            Vec::new(),
            HashSet::new(),
        );
        return Vec::new();
    }
    let mut zone_by_name: BTreeMap<String, IpAddr> = BTreeMap::new();
    let mut hosts_by_name: BTreeMap<String, IpAddr> = BTreeMap::new();
    let mut local_loopback_fqdns: HashSet<String> = HashSet::new();

    let local_lan_ip = IpAddr::V4(lan_https.unwrap_or(Ipv4Addr::LOCALHOST));
    for (fqdn, loopback_only) in local_route_fqdns {
        let addr = if *loopback_only {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            local_lan_ip
        };
        zone_by_name.insert(fqdn.clone(), addr);
        hosts_by_name.insert(fqdn.clone(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        local_loopback_fqdns.insert(fqdn.clone());
    }

    for (label, &ip) in joined {
        if usable_address(ip) {
            for name in [
                format!("{label}.{}", space.suffix),
                format!("koi.{label}.{}", space.suffix),
            ] {
                zone_by_name.entry(name.clone()).or_insert(ip);
                hosts_by_name.entry(name).or_insert(ip);
            }
        }
    }

    // A service may be discoverable before its peer connects. Only publish
    // it after the key joins. The machine and built-in Koi aliases above
    // always require a proven LAN address, never an mDNS claim.
    for route in mesh_routes {
        if route.prefix == "koi" {
            continue;
        }
        let Some(&peer) = joined.get(route.machine.as_str()) else {
            continue;
        };
        let Ok(ip) = route.address.parse::<IpAddr>() else {
            continue;
        };
        if !usable_address(peer) || ip != peer {
            continue;
        }
        zone_by_name.entry(route.fqdn.clone()).or_insert(ip);
        hosts_by_name.entry(route.fqdn.clone()).or_insert(ip);
    }

    dns_zone.replace_certmesh_records_with_local_loopback(
        Some(&space.suffix),
        zone_by_name.into_iter().collect(),
        local_loopback_fqdns,
    );
    hosts_by_name.into_iter().collect()
}

pub(super) fn build_mesh_route_offers(
    summary: &Option<SpaceSummary>,
    lan_https: Option<std::net::SocketAddrV4>,
    route_rows: &[IngressRouteRow],
) -> Vec<OfferSpec> {
    let (Some(space), Some(door)) = (summary, lan_https) else {
        return Vec::new();
    };
    let host_label = sanitize_dns_label(&space.local_machine_name);
    if host_label.is_empty() {
        return Vec::new();
    }
    // The OS can advertise every NIC under <machine>.local. Give the
    // selected front door its own SRV target so a sibling Wi-Fi or Ethernet
    // address cannot replace the route's A record in a receiver's cache.
    let target = format!("koi.{host_label}.local");
    let lan_ip = door.ip();
    let port = door.port();
    let mut offers = Vec::new();

    for route in route_rows {
        if route.loopback_only {
            continue;
        }
        let instance = format!("{}--{host_label}", route.prefix);
        offers.push(OfferSpec {
            stable_id: format!("route:{instance}"),
            generation: format!("{lan_ip}:{port}"),
            service_name: instance,
            kind: KOI_ROUTE_SERVICE_TYPE.to_owned(),
            host: target.clone(),
            address: lan_ip.to_string(),
            port,
            locality: Locality::Lan,
            network_scope: "lan".to_owned(),
            scheme: "https".to_owned(),
            project: route.url.clone(),
            exposure: ExposurePolicy::LanDiscoverable,
            lifetime: Lifetime::Session,
            lease_ttl_ms: None,
            readiness: ReadinessMode::Declared,
            origin: KOI_ROUTE_OWNER.to_owned(),
        });
    }

    // Advertise Koi's own read-only MCP endpoint so AI agents and tools can discover
    // healthy infra MCP endpoints across the LAN automatically.
    if !route_rows
        .iter()
        .any(|r| r.prefix == "koi" && !r.loopback_only)
    {
        return offers;
    }
    let mcp_instance = format!("koi-mcp-{host_label}");
    let koi_fqdn = format!("koi.{host_label}.{}", space.suffix);
    offers.push(OfferSpec {
        stable_id: format!("mcp:{host_label}"),
        generation: format!("{lan_ip}:{port}"),
        service_name: mcp_instance,
        kind: KOI_MCP_SERVICE_TYPE.to_owned(),
        host: target,
        address: lan_ip.to_string(),
        port,
        locality: Locality::Lan,
        network_scope: "lan".to_owned(),
        scheme: "https".to_owned(),
        project: format_https_url(&koi_fqdn, port, "/v1/mcp"),
        exposure: ExposurePolicy::LanDiscoverable,
        lifetime: Lifetime::Session,
        lease_ttl_ms: None,
        readiness: ReadinessMode::Declared,
        origin: KOI_ROUTE_OWNER.to_owned(),
    });

    offers
}

pub(super) fn reconcile_mesh_routes(
    summary: &Option<SpaceSummary>,
    kernel: &Kernel,
    joined: &BTreeMap<String, IpAddr>,
    include_mdns: bool,
    gossip: Vec<crate::certmesh::transport::PeerGossipRoute>,
) -> Vec<MeshRouteRow> {
    let Some(space) = summary else {
        return Vec::new();
    };
    let members: HashSet<_> = kernel
        .store()
        .machines
        .snapshot()
        .rows
        .iter()
        .filter(|m| !m.is_local)
        .map(|m| sanitize_dns_label(&m.name))
        .collect();
    let mut routes = if include_mdns {
        let offers = kernel.store().offers.snapshot();
        select_routes(&space.suffix, &members, &offers.rows, joined)
    } else {
        Vec::new()
    };
    let machines = kernel.store().machines.snapshot();
    for hint in gossip {
        if !hint.route.ready || hint.route.protocol != "https" || !usable_address(hint.peer_ip) {
            continue;
        }
        let Some(peer) = machines
            .rows
            .iter()
            .find(|m| !m.is_local && m.machine_key_id == hint.peer_key_id.0)
        else {
            continue;
        };
        let machine = sanitize_dns_label(&peer.name);
        if joined.get(&machine) != Some(&hint.peer_ip) {
            continue;
        }
        let prefix = hint.route.prefix;
        let port = hint.route.port;
        let fqdn = format!("{prefix}.{machine}.{}", space.suffix);
        let url = format_https_url(&fqdn, port, "");
        if routes
            .iter()
            .any(|r| r.fqdn == fqdn && r.address == hint.peer_ip.to_string() && r.port == port)
        {
            continue;
        }
        routes.retain(|r| r.fqdn != fqdn);
        routes.push(MeshRouteRow {
            prefix,
            machine,
            fqdn,
            url,
            address: hint.peer_ip.to_string(),
            port,
            service_id: None,
            endpoint_id: None,
        });
    }
    routes.sort_by(|a, b| (&a.machine, &a.prefix).cmp(&(&b.machine, &b.prefix)));
    routes
}

/// Roster-filtered discovery hints (peer proof is still required): only accepts `_koi-route._tcp` mDNS offers
/// whose machine label belongs to `active_members` (the verified signed Certmesh roster),
/// deduplicating by `(prefix, machine)` while preferring IPv4 over IPv6.
pub fn select_verified_mesh_routes(
    suffix: &str,
    active_members: &HashSet<String>,
    offers: &[koi_wire::OfferRow],
) -> Vec<MeshRouteRow> {
    select_routes(suffix, active_members, offers, &BTreeMap::new())
}

fn select_routes(
    suffix: &str,
    members: &HashSet<String>,
    offers: &[koi_wire::OfferRow],
    joined: &BTreeMap<String, IpAddr>,
) -> Vec<MeshRouteRow> {
    let mut by_key = BTreeMap::new();
    for offer in offers {
        let Some((prefix, machine, ip)) = route_hint(offer) else {
            continue;
        };
        if !members.contains(&machine) {
            continue;
        }
        // Keep discovery visible while dialing. Prefer a current authenticated
        // address over a stale lease, then IPv4 among equivalent hints.
        let rank = (joined.get(&machine) == Some(&ip), ip.is_ipv4());
        let key = (machine.clone(), prefix.clone());
        if let Some((existing, _)) = by_key.get(&key)
            && *existing > rank
        {
            continue;
        }
        let fqdn = format!("{prefix}.{machine}.{suffix}");
        let url = format_https_url(&fqdn, offer.port, "");
        by_key.insert(
            key,
            (
                rank,
                MeshRouteRow {
                    prefix,
                    machine,
                    fqdn,
                    url,
                    address: ip.to_string(),
                    port: offer.port,
                    service_id: Some(service_id_for(&offer.owner, &offer.stable_id)),
                    endpoint_id: Some(offer.endpoint_id.clone()),
                },
            ),
        );
    }
    by_key.into_values().map(|(_, row)| row).collect()
}

use super::*;

// The task takes ownership of its channels and shared services at spawn.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_coordinator(
    mut worker: worker::Worker,
    member_dir: Option<PathBuf>,
    tls_bind: Option<SocketAddr>,
    operator_addr: Option<SocketAddr>,
    upstream_pond_addr: Option<SocketAddr>,
    certmesh_node: Arc<CertmeshNode>,
    dns_zone: Arc<DnsZone>,
    kernel: Arc<Kernel>,
    trust_cfg: SystemTrustConfig,
    operator_routes: Arc<OperatorRouteStore>,
    mut routes_rx: watch::Receiver<u64>,
    info: Arc<Mutex<HttpsInfoResponse>>,
    info_tx: watch::Sender<HttpsInfoResponse>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let member = member_dir.and_then(|dir| {
        let router =
            crate::surfaces::mesh::Router::new(certmesh_node.clone(), info_tx.subscribe(), dir);
        match router.listen() {
            Ok(guard) => Some((router, guard)),
            Err(err) => {
                tracing::warn!(%err,"Member IPC unavailable; ordinary HTTPS remains unverified");
                None
            }
        }
    });
    let mut machines_rx = kernel.store().machines.subscribe();
    let mut links_rx = kernel.store().links.subscribe();
    let mut offers_rx = kernel.store().offers.subscribe();
    let mut web_cert_rx = certmesh_node.subscribe_web_cert();
    let _ = machines_rx.borrow_and_update();
    let _ = links_rx.borrow_and_update();
    let _ = offers_rx.borrow_and_update();
    let _ = routes_rx.borrow_and_update();
    let _ = web_cert_rx.borrow_and_update();

    let route_table = TlsRouteTable::new();

    let onboarding_mode = trust_cfg.onboarding_mode;
    let window_expires_at_ms = kernel.now_ms().saturating_add(TIMED_ONBOARDING_WINDOW_MS);
    let mut active_front_door: Option<TlsFrontDoor> = None;
    let mut active_cert_identity: Option<(String, String, String)> = None;

    let mut lan_rx = kernel.lan();
    let mut door_advertised = None;
    let mut last_route_offers: Vec<OfferSpec> = Vec::new();
    let mut last_operator_route_offers: Vec<OfferSpec> = Vec::new();
    loop {
        let selected = lan_rx.borrow_and_update().clone();
        let lan_ip = selected.as_ref().map(|link| link.ip);
        let observed = worker.result.borrow_and_update().clone();
        let current_posture = if observed.link == selected {
            observed.posture
        } else {
            NetworkPosture::unknown()
        };
        let trust_status = observed.trust;
        if trust_cfg.enable_door_advertisement {
            let policy = OnboardingPolicy {
                mode: onboarding_mode,
                home_safe: current_posture.is_home_safe,
                window_expires_at_ms,
            };
            if certmesh_node.onboarding_policy() != policy {
                certmesh_node.set_onboarding_policy(policy);
            }
        }
        let summary = certmesh_node.space_summary();
        // Advertise `_koi-door._tcp` over mDNS ONLY when Outside a space AND on a home-safe LAN.
        if trust_cfg.enable_door_advertisement {
            let desired = listener_ip(lan_ip, certmesh_node.peer_addr())
                .filter(|_| summary.is_none() && can_advertise_door(&current_posture))
                .map(|ip| (ip, observed.local_name));
            if desired != door_advertised {
                match &desired {
                    Some((ip, name)) => publish_koi_door_offer(
                        &kernel,
                        &certmesh_node,
                        onboarding_mode,
                        *ip,
                        name.clone(),
                    ),
                    None => withdraw_koi_door_offer(&kernel),
                }
                door_advertised = desired;
            }
        }

        if let (Some(bind_addr), Some(space)) = (tls_bind, &summary)
            && (upstream_pond_addr.is_some() || operator_addr.is_some())
            && space.has_web_root
        {
            let label = sanitize_dns_label(&space.local_machine_name);
            let expected_domain = format!("{label}.{}", space.suffix);
            let auth_domain = space.web_authority_domain.clone().unwrap_or_default();
            let authority_matches = auth_domain.eq_ignore_ascii_case(&expected_domain);
            let identity = (space.suffix.clone(), label.clone(), auth_domain);
            if active_cert_identity.as_ref() != Some(&identity)
                && !label.is_empty()
                && authority_matches
            {
                let host_fqdn = format!("{label}.{}", space.suffix);
                let wildcard_fqdn = format!("*.{label}.{}", space.suffix);
                match certmesh_node.issue_member_leaf(
                    &label,
                    &[host_fqdn.clone(), wildcard_fqdn],
                    LEAF_VALIDITY_DAYS,
                ) {
                    Ok(leaf) => {
                        if let Some(existing) = &active_front_door {
                            match existing.swap_certificate(&leaf.full_chain_pem, &leaf.key_pem) {
                                Ok(()) => {
                                    let koi_fqdn = format!("koi.{label}.{}", space.suffix);
                                    tracing::info!(%koi_fqdn, "hot-swapped TLS 1.3 leaf certificate without dropping active streams");
                                    kernel.record_activity(
                                        "certmesh.https_rotated",
                                        koi_fqdn,
                                        "Hot-swapped TLS 1.3 leaf certificate in memory with zero downtime".to_owned(),
                                    );
                                    active_cert_identity = Some(identity);
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed to hot-swap TLS 1.3 leaf certificate");
                                }
                            }
                        } else {
                            match TlsFrontDoor::bind_with_mesh_and_metrics(
                                bind_addr,
                                &leaf.full_chain_pem,
                                &leaf.key_pem,
                                route_table.clone(),
                                member.as_ref().map(|(router, _)| {
                                    router.clone()
                                        as Arc<dyn crate::network::tls_front::MeshHandler>
                                }),
                                Some(Arc::clone(kernel.metrics())),
                            )
                            .await
                            {
                                Ok(front_door) => {
                                    let bound = front_door.local_addr();
                                    let koi_fqdn = format!("koi.{label}.{}", space.suffix);
                                    let primary_url = format_https_url(&koi_fqdn, bound.port(), "");
                                    tracing::info!(
                                        listen = %bound,
                                        %primary_url,
                                        "TLS 1.3 SNI front-door active"
                                    );
                                    println!("  TLS 1.3 SNI front-door live on {primary_url}");
                                    kernel.record_activity(
                                        "certmesh.https_ready",
                                        koi_fqdn,
                                        format!("TLS 1.3 SNI front-door active on {primary_url}"),
                                    );
                                    active_front_door = Some(front_door);
                                    active_cert_identity = Some(identity);
                                }
                                Err(err) => {
                                    tracing::warn!(%bind_addr, error = %err, "failed to bind TLS 1.3 SNI front-door");
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to issue wildcard TLS 1.3 leaf cert");
                    }
                }
            }
        }

        // Project explicit operator-mapped routes (`koi map`) into the kernel as
        // real offers (`owner = "operator-route"`) so `HealthProber`, `explain`,
        // `ask services`, and MCP all observe their live upstream readiness.
        let desired_op_offers =
            build_operator_route_offers(&summary, &operator_routes, &certmesh_node);
        if desired_op_offers != last_operator_route_offers {
            let _ = kernel.replace_offers(
                &CallerContext::local_operator(),
                ReplaceOffersRequest {
                    owner: OPERATOR_ROUTE_OWNER.to_owned(),
                    offers: desired_op_offers.clone(),
                },
            );
            last_operator_route_offers = desired_op_offers;
        }

        // Reconcile Koi's SNI routes (built-in `koi`, operator-mapped, and auto-projected local offers)
        // and feed every route FQDN straight into local DNS + OS split-DNS.
        let active_port = active_front_door
            .as_ref()
            .map(|d| d.local_addr().port())
            .or_else(|| tls_bind.map(|a| a.port()))
            .unwrap_or(443);
        let (route_rows, local_route_fqdns) = reconcile_routes(
            &summary,
            active_port,
            operator_addr,
            upstream_pond_addr.map(crate::surfaces::normalize_loopback),
            &operator_routes,
            &kernel,
            &route_table,
        );

        let lan_https = active_front_door.as_ref().and_then(|door| {
            let bind = door.local_addr();
            listener_ip(lan_ip, bind).map(|ip| std::net::SocketAddrV4::new(ip, bind.port()))
        });

        // Announce non-loopback HTTPS routes (`_koi-route._tcp`) and Koi's own read-only
        // MCP endpoint (`_mcp._tcp`) over mDNS when running live on a LAN.
        if trust_cfg.enable_door_advertisement {
            let desired_offers = build_mesh_route_offers(&summary, lan_https, &route_rows);
            if desired_offers != last_route_offers {
                let _ = kernel.replace_offers(
                    &CallerContext::local_operator(),
                    ReplaceOffersRequest {
                        owner: KOI_ROUTE_OWNER.to_owned(),
                        offers: desired_offers.clone(),
                    },
                );
                last_route_offers = desired_offers;
            }
        }

        let joined = if summary.is_some() && lan_ip.is_some() {
            joined_peers(&kernel)
        } else {
            BTreeMap::new()
        };
        let mesh_routes = if lan_ip.is_some() {
            reconcile_mesh_routes(&summary, &kernel, &joined)
        } else {
            Vec::new()
        };
        let hosts_records = reconcile_dns(
            &summary,
            lan_https.map(|a| *a.ip()),
            &local_route_fqdns,
            &mesh_routes,
            &dns_zone,
            &joined,
        );

        let desired = worker::Desired {
            link: selected,
            summary: summary.clone(),
            hosts_records,
            trusted: certmesh_node.trusted_networks(),
        };
        worker.jobs.send_if_modified(|state| {
            if state.as_ref() == Some(&desired) {
                return false;
            }
            *state = Some(desired);
            true
        });
        if update_info(
            &info,
            &info_tx,
            &summary,
            active_front_door.as_ref(),
            lan_ip,
            upstream_pond_addr,
            &trust_status,
            &current_posture,
            onboarding_mode,
            route_rows,
            mesh_routes,
        ) {
            // The same DNS name can change upstream or visibility. Wake
            // local publishers only after the new snapshot is readable.
            kernel.record_activity(
                "certmesh.https_changed",
                "https",
                "Local HTTPS availability or routes changed",
            );
        }

        tokio::select! {
            biased;
            _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => break,
            res=worker.result.changed()=>if res.is_err(){tracing::error!("OS integration worker stopped");break},
            res = lan_rx.changed() => {
                if res.is_err() { break; }

            }
            res = machines_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = machines_rx.borrow_and_update();
            }
            res = links_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = links_rx.borrow_and_update();
            }
            res = offers_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = offers_rx.borrow_and_update();
            }
            res = routes_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = routes_rx.borrow_and_update();
            }
            res = web_cert_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = web_cert_rx.borrow_and_update();
            }
        }
    }

    if let Some(front_door) = active_front_door {
        front_door.shutdown().await;
    }
}

// Build one status snapshot from independent live sources without retaining them.
#[allow(clippy::too_many_arguments)]
fn update_info(
    slot: &Mutex<HttpsInfoResponse>,
    info_tx: &watch::Sender<HttpsInfoResponse>,
    summary: &Option<SpaceSummary>,
    front_door: Option<&TlsFrontDoor>,
    lan_ip: Option<Ipv4Addr>,
    upstream_pond_addr: Option<SocketAddr>,
    trust_status: &SystemTrustStatus,
    posture: &NetworkPosture,
    onboarding_mode: OnboardingMode,
    routes: Vec<IngressRouteRow>,
    mesh_routes: Vec<MeshRouteRow>,
) -> bool {
    let mut next = HttpsInfoResponse {
        system_trust: trust_status.clone(),
        network_posture: posture.clone(),
        onboarding_mode,
        routes,
        mesh_routes,
        lan_ip: lan_ip.map(|ip| ip.to_string()),
        pond_port: upstream_pond_addr
            .filter(|a| listener_ip(lan_ip, *a).is_some())
            .map(|a| a.port()),
        ..HttpsInfoResponse::default()
    };
    if let Some(space) = summary {
        next.space_name = Some(space.space_name.clone());
        next.suffix = Some(space.suffix.clone());
        next.machine_name = Some(space.local_machine_name.clone());
        next.web_root_available = space.has_web_root;
        next.web_revocation_available = space.has_web_root;

        if let Some(door) = front_door {
            let bound = door.local_addr();
            let label = sanitize_dns_label(&space.local_machine_name);
            next.active = true;
            next.listen_addr = Some(bound.to_string());
            if !label.is_empty() {
                next.https_urls = vec![
                    format_https_url(&format!("koi.{label}.{}", space.suffix), bound.port(), ""),
                    format_https_url(
                        &format!("{label}.{}", space.suffix),
                        bound.port(),
                        "/koi/ui",
                    ),
                ];
            }
        }
    }
    let local_changed = {
        let mut guard = slot.lock_or_recover();
        if *guard == next {
            return false;
        }
        let local_changed = guard.active != next.active || guard.routes != next.routes;
        *guard = next.clone();
        local_changed
    };
    info_tx.send_replace(next);
    local_changed
}

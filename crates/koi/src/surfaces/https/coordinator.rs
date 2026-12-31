use super::*;
use time::OffsetDateTime;
use tokio::time::{Duration, Instant};

enum FrontDoorState {
    NoDoor {
        retry_at: Option<Instant>,
    },
    Serving {
        door: Box<TlsFrontDoor>,
        authority_fingerprint: String,
        suffix: String,
        label: String,
        not_after: OffsetDateTime,
        renew_at: Instant,
    },
}
impl FrontDoorState {
    fn door(&self) -> Option<&TlsFrontDoor> {
        match self {
            Self::Serving { door, .. } => Some(door),
            _ => None,
        }
    }
    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Serving { renew_at, .. } => Some(*renew_at),
            Self::NoDoor { retry_at } => *retry_at,
        }
    }
    async fn stop(&mut self) {
        if let Self::Serving { door, .. } = std::mem::replace(self, Self::NoDoor { retry_at: None })
        {
            door.shutdown().await;
        }
    }
}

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
    let mut clock_changes = kernel.clock_changes();
    let mut machines_rx = kernel.store().machines.subscribe();
    let mut links_rx = kernel.store().links.subscribe();
    let mut offers_rx = kernel.store().offers.subscribe();
    let mut gossip_rx = certmesh_node.subscribe_gossip();
    let mut web_cert_rx = certmesh_node.subscribe_web_cert();
    let _ = machines_rx.borrow_and_update();
    let _ = links_rx.borrow_and_update();
    let _ = offers_rx.borrow_and_update();
    let _ = routes_rx.borrow_and_update();
    let _ = web_cert_rx.borrow_and_update();

    let route_table = TlsRouteTable::new();

    let onboarding_mode = trust_cfg.onboarding_mode;
    let window_expires_at_ms = kernel.now_ms().saturating_add(TIMED_ONBOARDING_WINDOW_MS);
    let mut state = FrontDoorState::NoDoor { retry_at: None };
    let mut retry = Duration::from_secs(1);
    let mut lan_rx = kernel.lan();
    let mut door_advertised = None;
    let mut last_route_offers = None;
    let mut last_operator_route_offers = None;
    loop {
        let mut retry_publication = false;
        let selected = lan_rx.borrow_and_update().clone();
        let lan_ip = selected.as_ref().map(|link| link.ip);
        let observed = worker.result.borrow_and_update().clone();
        let trusted = certmesh_node.trusted_networks();
        let current_posture = if observed.link == selected
            && observed
                .applied
                .as_ref()
                .is_some_and(|job| job.trusted == trusted)
        {
            observed.posture
        } else {
            NetworkPosture::unknown()
        };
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
                let result = match &desired {
                    Some((ip, name)) => publish_koi_door_offer(
                        &kernel,
                        &certmesh_node,
                        onboarding_mode,
                        *ip,
                        name.clone(),
                    ),
                    None => withdraw_koi_door_offer(&kernel),
                };
                if let Err(error) = result {
                    tracing::warn!(%error,"door offer was not accepted");
                    retry_publication = true;
                } else {
                    door_advertised = desired;
                }
            }
        }

        let desired = tls_bind.zip(summary.as_ref()).filter(|(_, space)| {
            space.has_web_root && (upstream_pond_addr.is_some() || operator_addr.is_some())
        });
        if desired.is_none()
            || matches!(&state, FrontDoorState::Serving {not_after, ..} if *not_after <= OffsetDateTime::now_utc())
        {
            state.stop().await;
        }
        let due = state.deadline().is_none_or(|when| Instant::now() >= when);
        if let Some((bind_addr, space)) = desired
            && (due || state.door().is_some())
        {
            let label = sanitize_dns_label(&space.local_machine_name);
            let fqdn = format!("{label}.{}", space.suffix);
            let issuer = certmesh_node.web_authority_fingerprint(&label);
            let renamed = matches!(&state, FrontDoorState::Serving {suffix, label: old, ..}
                if suffix != &space.suffix || old != &label);
            let changed = matches!(&state, FrontDoorState::Serving {authority_fingerprint, ..}
                if issuer.as_ref().ok() != Some(authority_fingerprint));
            if due || changed || renamed {
                let result: Result<_, String> = async {
                    let fingerprint = issuer.map_err(|e| e.to_string())?;
                    let leaf = certmesh_node
                        .issue_member_leaf(
                            &label,
                            &[fqdn.clone(), format!("*.{fqdn}")],
                            LEAF_VALIDITY_DAYS,
                        )
                        .map_err(|e| e.to_string())?;
                    let end = crate::certmesh::web::not_after(&leaf.cert_pem)
                        .map_err(|e| e.to_string())?;
                    let bound = if let Some(existing) = state.door() {
                        existing
                            .swap_certificate(&leaf.full_chain_pem, &leaf.key_pem)
                            .map_err(|e| e.to_string())?;
                        None
                    } else {
                        Some(Box::new(
                            TlsFrontDoor::bind_with_mesh_and_metrics(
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
                            .map_err(|e| e.to_string())?,
                        ))
                    };
                    Ok((fingerprint, end, bound))
                }
                .await;
                match result {
                    Ok((authority_fingerprint, not_after, bound)) => {
                        let remaining = (not_after - OffsetDateTime::now_utc())
                            .whole_seconds()
                            .max(1) as u64;
                        let renew_at = Instant::now() + Duration::from_secs((remaining / 2).max(1));
                        let door = if let Some(door) = bound {
                            let url = format_https_url(
                                &format!("koi.{fqdn}"),
                                door.local_addr().port(),
                                "",
                            );
                            kernel.record_activity(
                                "certmesh.https_ready",
                                format!("koi.{fqdn}"),
                                format!("TLS 1.3 SNI front-door active on {url}"),
                            );
                            door
                        } else if let FrontDoorState::Serving { door, .. } = state {
                            kernel.record_activity(
                                "certmesh.https_rotated",
                                format!("koi.{fqdn}"),
                                "Hot-swapped TLS 1.3 leaf certificate",
                            );
                            door
                        } else {
                            unreachable!("swap requires an active listener")
                        };
                        state = FrontDoorState::Serving {
                            door,
                            authority_fingerprint,
                            suffix: space.suffix.clone(),
                            label,
                            not_after,
                            renew_at,
                        };
                        retry = Duration::from_secs(1);
                    }
                    Err(error) => {
                        tracing::warn!(%error,?retry,"HTTPS issuance or bind failed");
                        if renamed || changed {
                            state.stop().await;
                        }
                        match &mut state {
                            FrontDoorState::Serving {
                                renew_at,
                                not_after,
                                ..
                            } => {
                                *renew_at = Instant::now()
                                    + retry.min(
                                        (*not_after - OffsetDateTime::now_utc()).unsigned_abs(),
                                    )
                            }
                            FrontDoorState::NoDoor { retry_at } => {
                                *retry_at = Some(Instant::now() + retry)
                            }
                        }
                        retry = (retry * 2).min(Duration::from_secs(300));
                    }
                }
            }
        }
        let desired_op_offers =
            build_operator_route_offers(&summary, &operator_routes, &certmesh_node);
        retry_publication |= !publish_routes(
            &kernel,
            OPERATOR_ROUTE_OWNER,
            desired_op_offers,
            &mut last_operator_route_offers,
        );

        // Reconcile Koi's SNI routes (built-in `koi`, operator-mapped, and auto-projected local offers)
        // and feed every route FQDN straight into local DNS + OS split-DNS.
        let active_port = state
            .door()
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

        let lan_https = state.door().and_then(|door| {
            let bind = door.local_addr();
            listener_ip(lan_ip, bind).map(|ip| std::net::SocketAddrV4::new(ip, bind.port()))
        });

        // Announce non-loopback HTTPS routes (`_koi-route._tcp`) and Koi's own read-only
        // MCP endpoint (`_mcp._tcp`) over mDNS when running live on a LAN.
        if trust_cfg.enable_door_advertisement {
            let desired_offers = build_mesh_route_offers(&summary, lan_https, &route_rows);
            retry_publication |= !publish_routes(
                &kernel,
                KOI_ROUTE_OWNER,
                desired_offers,
                &mut last_route_offers,
            );
        }

        let public = state
            .door()
            .filter(|door| !door.local_addr().ip().is_loopback());
        let routes = route_rows
            .iter()
            .filter(|r| public.is_some() && !r.loopback_only)
            .take(crate::certmesh::transport::gossip::MAX_GOSSIP_ROUTES_PER_PEER)
            .map(|row| crate::certmesh::transport::GossipRoute {
                prefix: row.prefix.clone(),
                port: active_port,
                protocol: "https".into(),
                alpn_h2: false,
                ready: true,
            })
            .collect();
        certmesh_node.publish_local_gossip_routes(routes);
        let gossip = certmesh_node.gossip_routes();
        let mut joined = joined_peers(&kernel);
        let mesh_routes =
            reconcile_mesh_routes(&summary, &kernel, &joined, lan_ip.is_some(), gossip);
        if lan_ip.is_none() {
            joined.retain(|name, _| mesh_routes.iter().any(|route| &route.machine == name));
        }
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
            trusted,
        };
        let trust_status = if observed.applied.as_ref() == Some(&desired) {
            observed.trust
        } else {
            SystemTrustStatus {
                auto_trust_enabled: trust_cfg.auto_system_trust,
                detail: "Waiting for system trust and DNS verification".into(),
                ..Default::default()
            }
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
            state.door(),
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

        // A roster can expire with no peer links to generate a table change.
        let expiry = async {
            if let Some(koi_roster::Freshness::Fresh { valid_until_ms }) =
                summary.as_ref().map(|s| s.freshness)
            {
                let delay = valid_until_ms
                    .saturating_sub(kernel.now_ms())
                    .saturating_add(1);
                tokio::time::sleep(Duration::from_millis(delay)).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => break,
            _ = async {
                if let Some(at) = state.deadline() {
                    tokio::time::sleep_until(at).await
                } else {
                    std::future::pending().await
                }
            } => {},
            _=clock_changes.next()=>{},
            _=expiry=>{},
            _=tokio::time::sleep(Duration::from_secs(5)), if retry_publication=>{},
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
            res = gossip_rx.changed() => if res.is_err() { break },
            res = web_cert_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let _ = web_cert_rx.borrow_and_update();
                if let FrontDoorState::NoDoor { retry_at } = &mut state { *retry_at = None; }
            }
        }
    }

    certmesh_node.publish_local_gossip_routes(Vec::new());
    tokio::join!(worker.shutdown(), state.stop());
}

fn publish_routes(
    kernel: &Kernel,
    owner: &str,
    desired: Vec<OfferSpec>,
    last: &mut Option<Vec<OfferSpec>>,
) -> bool {
    if last.as_ref() == Some(&desired) {
        return true;
    }
    let caller = CallerContext::local_operator();
    if let Err(error) = kernel.replace_offers(
        &caller,
        ReplaceOffersRequest {
            owner: owner.into(),
            offers: desired.clone(),
        },
    ) {
        *last = None;
        tracing::warn!(%error,owner,"route inventory was not accepted");
        if let Err(err) = kernel.set_owner_coverage(
            &caller,
            koi_wire::OwnerCoverageUpdate {
                owner: owner.into(),
                coverage: koi_wire::Coverage::Unavailable {
                    reason: error.to_string(),
                },
            },
        ) {
            tracing::warn!(%err, owner,"could not invalidate route inventory");
        }
        return false;
    }
    *last = Some(desired);
    true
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
        if next.active {
            let mut remember = |name: &str, unchanged: bool| {
                let prior = guard.route_epochs.get(name).copied().filter(|_| unchanged);
                next.route_epochs
                    .insert(name.into(), prior.unwrap_or_else(rand::random));
            };
            for row in &next.routes {
                remember(&row.fqdn, guard.routes.contains(row));
            }
            for row in &next.mesh_routes {
                remember(&row.fqdn, guard.mesh_routes.contains(row));
            }
        }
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

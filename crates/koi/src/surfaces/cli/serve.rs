use super::*;

pub(super) async fn run(command: Command) -> Result<(), Box<dyn std::error::Error>> {
    let Command::Serve {
        bind,
        workload_bind,
        strict_workload_tokens,
        peer_bind,
        pond_bind,
        tls_bind,
        http_bind,
        lan_interface,
        dns_bind,
        os_dns,
        dns_zone,
        data_dir,
        no_log_file,
        require_token,
        seal_keys,
        no_mdns,
        no_oci,
        no_certmesh,
        auto_system_trust,
        no_auto_system_trust,
        onboarding,
    } = command
    else {
        return Err("expected a serve command".into());
    };

    if !bind.ip().is_loopback() {
        return Err("management listener requires loopback".into());
    }
    if bind.port() != 0 {
        // Pre-flight bind check before opening StateDir, mDNS, or Certmesh:
        // if another Koi daemon already owns `bind`, open it cleanly in interactive
        // sessions (ADR-049) or report a clear diagnostic when headless.
        if let Err(err) = tokio::net::TcpListener::bind(bind).await {
            if err.kind() == std::io::ErrorKind::AddrInUse {
                return handle_already_running_on_bind(bind, err).await;
            }
            return Err(err.into());
        }
    }

    let elevated = is_process_elevated();
    // ADR-049: Certmesh runs ONLY when Koi executes elevated / as a whole-machine service.
    #[cfg(unix)]
    let runtime = koi_wire::member::member_runtime()
        .ok()
        .filter(|(_, uid)| *uid == rustix::process::geteuid().as_raw())
        .map(|v| v.0);
    #[cfg(not(unix))]
    let runtime = elevated.then(std::path::PathBuf::new);
    let certmesh_enabled = !no_certmesh && (elevated || runtime.is_some());

    if seal_keys && !certmesh_enabled {
        return Err("--seal-keys requires an elevated Certmesh service".into());
    }
    // A manual launch against an installed state directory must retain its access policy.
    let require_token = require_token
        || data_dir
            .as_deref()
            .map(platform::profile::enabled)
            .transpose()?
            .unwrap_or(false);
    let kernel = Kernel::new();
    kernel.workload_tokens.set_strict(strict_workload_tokens);
    let host_name = crate::platform::detect_local_hostname();

    let cert_dir = data_dir
        .as_ref()
        .map(|root| root.join("certs"))
        .unwrap_or_default();
    let _membership_lock;
    let state_dir = match data_dir {
        Some(path) => {
            let mut dir = StateDir::open(path)?;
            _membership_lock = certmesh_enabled
                .then(|| dir.lock_membership())
                .transpose()?;
            if !no_log_file {
                crate::surfaces::logging::enable_file(dir.root())?;
            }
            if certmesh_enabled
                && let Some(key) = platform::seal::open(dir.root(), seal_keys, || {
                    CertmeshNode::check_unsealed(&dir)
                })?
            {
                dir = dir.with_journal_key(key);
            }
            let dir = Arc::new(dir);
            kernel.attach_state_dir(Arc::clone(&dir))?;
            Some(dir)
        }
        None => None,
    };

    kernel.configure_lan(lan_interface.map(String::from), tls_bind);
    let network = NetworkRuntime::start(Arc::clone(&kernel), dns_bind, dns_zone, !no_mdns).await;
    if let Some(dir) = &state_dir {
        network.dns_zone.attach_state_dir(Arc::clone(dir))?;
    }
    let certmesh_node = if !certmesh_enabled {
        None
    } else {
        let (name, kernel, dir) = (host_name.clone(), kernel.clone(), state_dir.clone());
        let publication = pond_bind
            .filter(|addr| !addr.ip().is_loopback() && addr.port() != 0 && tls_bind.is_some())
            .map(|addr| addr.port());
        Some(
            tokio::task::spawn_blocking(move || {
                CertmeshNode::start_with_pond(peer_bind, name, kernel, dir, publication)
            })
            .await??,
        )
    };

    let mut oci_watchers = Vec::new();
    if !no_oci {
        for (owner, endpoint) in OciEndpoint::discover_defaults() {
            oci_watchers.push(OciWatcher::spawn(
                owner,
                endpoint,
                host_name.clone(),
                Arc::clone(&kernel),
                OciConfig::default(),
            ));
        }
    }
    let dropin_watcher = state_dir.as_ref().map(|dir| {
        crate::workloads::spawn_dropin_watcher(
            dir.root().join("routes.d"),
            host_name.clone(),
            Arc::clone(&kernel),
        )
    });

    // Operator mappings exist even on standalone hosts without a Certmesh node.
    let https_pond = {
        let h = HttpsPondHandle::new();
        if let Some(dir) = &state_dir {
            h.attach_state_dir(Arc::clone(dir))?;
        }
        Some(h)
    };
    let providers = HttpProviders {
        dns_zone: Some(Arc::clone(&network.dns_zone)),
        udp: Some(Arc::clone(&network.udp)),
        certmesh: None,
        certmesh_node: certmesh_node.clone(),
        https_pond: https_pond.clone(),
    };
    let mut server = http::bind_operator(
        bind,
        Arc::clone(&kernel),
        providers.clone(),
        if require_token {
            Some(
                state_dir
                    .clone()
                    .ok_or("--require-token needs --data-dir")?,
            )
        } else {
            None
        },
    )
    .await?;
    let adapter = current_adapter();
    println!("Koi listening on http://{}/ui", server.addr);
    println!(
        "  Platform adapter: {} — {}",
        adapter.id(),
        adapter.summary()
    );
    if let Some(cm) = &certmesh_node {
        println!("  Certmesh ML-DSA-65 peer port on {}", cm.peer_addr());
    } else if no_certmesh {
        println!("  Certmesh disabled (--no-certmesh, ADR-049 per-user scope)");
    } else {
        println!(
            "  Certmesh disabled (ADR-049: requires whole-machine service — run `koi install --machine --apply` as Administrator/root)"
        );
    }

    let explicit_workload_server = if let Some(addr) = workload_bind {
        let ws = http::bind_and_serve_with_providers(
            addr,
            Arc::clone(&kernel),
            providers.clone(),
            CallerContext::container_bridge("workload-listener"),
        )
        .await?;
        println!("  Workload API (Role::Workload) on http://{}", ws.addr);
        Some(ws)
    } else {
        None
    };

    let (bridge_shutdown_tx, bridge_shutdown_rx) = tokio::sync::watch::channel(false);
    let bridge_task = spawn_container_bridge_coordinator(
        !no_oci,
        server.addr,
        workload_bind,
        Arc::clone(&kernel),
        providers.clone(),
        bridge_shutdown_rx,
    );

    // An explicit loopback-only Pond also works without the privileged
    // mesh. Never activate a public listener or TLS upstream implicitly.
    let pond_server = if !certmesh_enabled && !local_pond(pond_bind) {
        None
    } else {
        match (pond_bind, tls_bind) {
            (Some(addr), _) => {
                let pond = http::bind_and_serve_with_providers(
                    addr,
                    Arc::clone(&kernel),
                    providers,
                    CallerContext::pond_read_only(),
                )
                .await?;
                println!("  Pond read-only LAN view on http://{}/ui", pond.addr);
                Some(pond)
            }
            (None, Some(_)) => {
                // Internal loopback-only Pond upstream for the TLS 1.3 front-door.
                let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
                let pond = http::bind_and_serve_with_providers(
                    loopback,
                    Arc::clone(&kernel),
                    providers,
                    CallerContext::pond_read_only(),
                )
                .await?;
                Some(pond)
            }
            (None, None) => None,
        }
    };

    let operator_addr = Some(normalize_loopback(server.addr));
    let upstream_pond_addr = pond_server.as_ref().map(|p| p.addr);
    if let Some(hp) = &https_pond {
        let addr = http_bind.unwrap_or_else(|| {
            std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::UNSPECIFIED,
                if elevated || runtime.is_some() {
                    80
                } else {
                    8080
                },
            )
        });
        hp.start_direct(
            kernel.clone(),
            addr,
            http_bind.is_none(),
            !no_mdns,
            [
                Some(server.addr),
                workload_bind,
                Some(peer_bind),
                upstream_pond_addr,
                tls_bind,
            ]
            .into_iter()
            .flatten()
            .map(|addr| addr.port())
            .collect(),
        );
    }
    let effective_auto_trust = if no_auto_system_trust || no_certmesh {
        false
    } else {
        auto_system_trust || is_process_elevated()
    };
    let dns_bind_port = network
        .dns_server
        .as_ref()
        .filter(|d| {
            d.udp_addr.ip().is_unspecified() && d.udp_addr.is_ipv4()
                || d.udp_addr.ip() == std::net::Ipv4Addr::LOCALHOST
        })
        .map(|d| d.udp_addr.port());
    let onboarding_mode = onboarding.map(OnboardingMode::from).unwrap_or_default();
    if let (Some(hp), Some(cm)) = (&https_pond, &certmesh_node) {
        if tls_bind.is_some()
            && let Some(path) = runtime
        {
            hp.enable_member_routing(path);
        }
        hp.arm_with_trust(
            tls_bind,
            operator_addr,
            upstream_pond_addr,
            Arc::clone(cm),
            Arc::clone(&network.dns_zone),
            Arc::clone(&kernel),
            SystemTrustConfig {
                auto_system_trust: effective_auto_trust,
                dns_bind_port,
                os_dns,
                cert_dir,
                onboarding_mode,
                enable_door_advertisement: !no_mdns,
                watch_hostname: true,
            },
        );
        if let Some(addr) = tls_bind {
            println!(
                "  TLS 1.3 SNI front-door armed on {addr} (serves https://koi.<machine>.<suffix>/ui + mapped apps when Certmesh is active)"
            );
        }
        if effective_auto_trust && is_process_elevated() {
            println!(
                "  Elevated whole-machine Web Root trust active. OS DNS policy is {os_dns:?}."
            );
        }
    }

    if let Some(dns) = &network.dns_server {
        println!(
            "  local DNS zone `{}` on UDP {} / TCP {}",
            dns.zone.zone_name(),
            dns.udp_addr,
            dns.tcp_addr
        );
    }

    let tick_kernel = Arc::clone(&kernel);
    let tick_task = tokio::spawn(async move {
        loop {
            // A suspended monotonic timer alone cannot wake for an expired
            // lease. Bound detection even when the network stays quiet.
            // Normal observations (including LAN changes) also sample time.
            tokio::select! {
                _ = tick_kernel.wait_for_expiry() => { tick_kernel.tick(); }
                _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => { tick_kernel.now_ms(); }
            }
        }
    });

    platform::sd_notify::notify_ready();
    let watchdog_task = platform::sd_notify::watchdog_interval().map(|period| {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(period);
            loop {
                interval.tick().await;
                platform::sd_notify::notify_watchdog();
            }
        })
    });

    wait_for_shutdown().await?;
    platform::sd_notify::notify_stopping();
    server.begin_shutdown();
    tick_task.abort();
    if let Some(wd) = watchdog_task {
        wd.abort();
    }
    let _ = bridge_shutdown_tx.send(true);
    // Leave margin under the 15 second service-manager stop budget.
    let start = tokio::time::Instant::now();
    let deadline = start + Duration::from_secs(12);
    let listeners = start + Duration::from_secs(5);
    let mut failed = Vec::new();
    let stop_bridge = async {
        if let Some(mut task) = bridge_task {
            match tokio::time::timeout_at(listeners, &mut task).await {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(format!("bridge task: {error}")),
                Err(_) => {
                    task.abort();
                    Some("bridge task timeout".to_owned())
                }
            }
        } else {
            None
        }
    };
    let (bridge, workload, https, pond, operator, oci, dropins) = tokio::join!(
        stop_bridge,
        drain(listeners, "workload", async {
            if let Some(ws) = explicit_workload_server {
                ws.shutdown().await
            }
        }),
        drain(listeners, "HTTPS", async {
            if let Some(hp) = https_pond {
                hp.shutdown().await
            }
        }),
        drain(listeners, "Pond", async {
            if let Some(pond) = pond_server {
                pond.shutdown().await
            }
        }),
        drain(listeners, "Operator", server.shutdown()),
        futures_util::future::join_all(oci_watchers.into_iter().enumerate().map(|(i, w)| drain(
            listeners,
            format!("OCI watcher {i}"),
            w.shutdown()
        ))),
        drain(listeners, "drop-ins", async {
            if let Some(w) = dropin_watcher {
                w.shutdown().await
            }
        })
    );
    failed.extend(
        [bridge, workload, https, pond, operator, dropins]
            .into_iter()
            .chain(oci)
            .flatten(),
    );
    // Keep the network alive until membership has had a chance to drain.
    if let Some(cm) = certmesh_node {
        failed.extend(drain(deadline - Duration::from_secs(2), "Certmesh", cm.shutdown()).await);
    }
    failed.extend(drain(deadline, "network", network.shutdown()).await);
    if !failed.is_empty() {
        let message = format!("Incomplete shutdown: {}", failed.join(", "));
        tracing::error!("{message}");
        return Err(message.into());
    }
    Ok(())
}

async fn drain(
    deadline: tokio::time::Instant,
    name: impl std::fmt::Display,
    work: impl std::future::Future<Output = ()>,
) -> Option<String> {
    tokio::time::timeout_at(deadline, work)
        .await
        .err()
        .map(|_| format!("{name} timeout"))
}

#[tokio::test(start_paused = true)]
async fn stalled_owners_share_one_deadline() {
    let start = tokio::time::Instant::now();
    let deadline = start + Duration::from_secs(5);
    let mut results =
        futures_util::future::join_all((0..20).map(|i| drain(deadline, i, std::future::pending())))
            .await;
    assert_eq!(results.pop().flatten().as_deref(), Some("19 timeout"));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    assert!(drain(deadline, "finished", async {}).await.is_none());
}
async fn wait_for_shutdown() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

async fn handle_already_running_on_bind(
    bind: SocketAddr,
    bind_err: std::io::Error,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::IsTerminal as _;

    let probe_addr = normalize_loopback(bind);
    let base_url = format!("http://{probe_addr}");
    let client = operator_client(&base_url)?;
    let status = tokio::time::timeout(Duration::from_millis(1500), client.status()).await;
    match status {
        Ok(Ok(daemon)) => {
            let target_url = match tokio::time::timeout(
                Duration::from_millis(1500),
                fetch_local_http_get(&base_url, "/v1/certmesh/https-info"),
            )
            .await
            {
                Ok(Ok(bytes)) => serde_json::from_slice::<HttpsInfoResponse>(&bytes)
                    .ok()
                    .and_then(|info| resolve_trusted_https_ui_url(&info))
                    .unwrap_or_else(|| format!("{base_url}/ui")),
                _ => format!("{base_url}/ui"),
            };

            if std::io::stdout().is_terminal() {
                println!(
                    "Koi {} is already running on {base_url} — opening {target_url}",
                    daemon.version
                );
                let _ = open_in_browser(&target_url);
                Ok(())
            } else {
                Err(format!(
                    "Koi {} is already running on {base_url} (UI: {target_url})",
                    daemon.version
                )
                .into())
            }
        }
        _ => {
            Err(format!("address {bind} is already in use by another process ({bind_err})").into())
        }
    }
}

#[cfg(test)]
mod sealing_tests {
    use super::*;
    #[test]
    fn sealing_requires_machine_install_or_durable_certmesh() {
        for argv in [
            vec!["koi", "install", "--seal-keys"],
            vec!["koi", "serve", "--seal-keys"],
            vec![
                "koi",
                "serve",
                "--seal-keys",
                "--data-dir",
                "test",
                "--no-certmesh",
            ],
        ] {
            assert!(Cli::try_parse_from(argv).is_err());
        }
        assert!(Cli::try_parse_from(["koi", "install", "--machine", "--seal-keys"]).is_ok());
    }
}

fn local_pond(bind: Option<SocketAddr>) -> bool {
    bind.is_some_and(|addr| addr.ip().is_loopback())
}

#[cfg(test)]
mod pond_tests {
    use super::*;
    #[test]
    fn unprivileged_pond_requires_explicit_loopback() {
        assert!(!local_pond(None));
        for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:5643"] {
            assert!(!local_pond(Some(addr.parse().unwrap())))
        }
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            assert!(local_pond(Some(addr.parse().unwrap())))
        }
    }
}

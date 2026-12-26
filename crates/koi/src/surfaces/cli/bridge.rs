use super::*;

/// Automatically binds scoped `Role::Workload` HTTP/SSE listeners on local Linux container
/// bridge interfaces (`docker0`, `podman0`, `cni-podman0`) at `operator_addr.port()`, so
/// bridge-mode containers can use `http://host.docker.internal:5641` identically across
/// Windows, macOS, and Linux without LAN exposure or Operator privileges.
pub(super) fn spawn_container_bridge_coordinator(
    oci_enabled: bool,
    operator_addr: SocketAddr,
    explicit_workload_bind: Option<SocketAddr>,
    kernel: Arc<Kernel>,
    providers: HttpProviders,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !oci_enabled || operator_addr.ip().is_unspecified() {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut active: std::collections::BTreeMap<SocketAddr, http::BoundServer> =
            std::collections::BTreeMap::new();
        let port = operator_addr.port();

        loop {
            let discovered = current_adapter().discover_container_bridges();
            let mut desired: std::collections::BTreeMap<SocketAddr, String> =
                std::collections::BTreeMap::new();
            for (iface, ipv4) in discovered {
                let addr = SocketAddr::new(std::net::IpAddr::V4(ipv4), port);
                if addr == operator_addr || explicit_workload_bind == Some(addr) {
                    continue;
                }
                desired.insert(addr, iface);
            }

            // Shut down listeners whose bridge interface disappeared.
            let stale: Vec<SocketAddr> = active
                .keys()
                .copied()
                .filter(|a| !desired.contains_key(a))
                .collect();
            for addr in stale {
                if let Some(srv) = active.remove(&addr) {
                    srv.shutdown().await;
                }
            }

            // Bind newly discovered container bridge interfaces.
            for (addr, iface) in desired {
                if active.contains_key(&addr) {
                    continue;
                }
                let caller = CallerContext::container_bridge(format!("container-bridge:{iface}"));
                match http::bind_and_serve_with_providers(
                    addr,
                    Arc::clone(&kernel),
                    providers.clone(),
                    caller,
                )
                .await
                {
                    Ok(srv) => {
                        let bound = srv.addr;
                        let iface_fw = iface.clone();
                        match tokio::task::spawn_blocking(move || {
                            current_adapter().ensure_container_bridge_firewall_rule(&iface_fw, port)
                        })
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => {
                                tracing::warn!(%error,%iface,"bridge firewall rule not applied")
                            }
                            Err(error) => {
                                tracing::warn!(%error,%iface,"bridge firewall worker failed")
                            }
                        }
                        println!(
                            "  Container bridge (Role::Workload) live on http://{bound} ({iface})"
                        );
                        kernel.record_activity(
                            "workload.bridge_ready",
                            iface,
                            format!("Scoped Role::Workload API listening on http://{bound}"),
                        );
                        active.insert(addr, srv);
                    }
                    Err(err) => {
                        tracing::debug!(%addr, %iface, error = %err, "container bridge bind skipped");
                    }
                }
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => break,
            }
        }

        for (_, srv) in active {
            srv.shutdown().await;
        }
    }))
}

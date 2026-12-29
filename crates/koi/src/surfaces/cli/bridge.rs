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
        let mut active: std::collections::BTreeMap<SocketAddr, (String, http::BoundServer)> =
            std::collections::BTreeMap::new();
        let port = operator_addr.port();

        loop {
            let discovered = match current_adapter().discover_container_bridges() {
                Ok(crate::platform::BridgeScan::Unsupported) => break,
                Ok(crate::platform::BridgeScan::Observed(rows)) => rows,
                Err(error) => {
                    // Do not keep an unverified address exposed across a failed enumeration.
                    tracing::warn!(%error,"bridge scan failed, suspending workload listeners");
                    kernel.record_activity(
                        "workload.bridge_unavailable",
                        "bridges",
                        error.to_string(),
                    );
                    Vec::new()
                }
            };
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
            let stale = stale_listeners(&active, &desired);
            for addr in stale {
                if let Some((_, srv)) = active.remove(&addr) {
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
                            iface.clone(),
                            format!("Scoped Role::Workload API listening on http://{bound}"),
                        );
                        active.insert(addr, (iface, srv));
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

        for (_, (_, srv)) in active {
            srv.shutdown().await;
        }
    }))
}

fn stale_listeners<T>(
    active: &std::collections::BTreeMap<SocketAddr, (String, T)>,
    desired: &std::collections::BTreeMap<SocketAddr, String>,
) -> Vec<SocketAddr> {
    active
        .iter()
        .filter_map(|(addr, (iface, _))| (desired.get(addr) != Some(iface)).then_some(*addr))
        .collect()
}

#[test]
fn changed_interface_identity_retires_old_binding() {
    use std::collections::BTreeMap;
    let addr = SocketAddr::from(([192, 0, 2, 1], 5641));
    let active = BTreeMap::from([(addr, ("docker0".into(), ()))]);
    assert!(stale_listeners(&active, &BTreeMap::from([(addr, "docker0".into())])).is_empty());
    assert_eq!(
        stale_listeners(&active, &BTreeMap::from([(addr, "podman0".into())])),
        vec![addr]
    );
    assert_eq!(stale_listeners(&active, &BTreeMap::new()), vec![addr]);
}

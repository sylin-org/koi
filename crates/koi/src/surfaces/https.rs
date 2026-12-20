//! Reactive HTTPS Pond front-door and Certmesh → Local DNS auto-naming bridge.
//!
//! Lives in `surfaces` (composition root) so `network` and `certmesh` remain
//! completely decoupled bounded contexts.

use crate::certmesh::{CertmeshNode, SpaceSummary};
use crate::kernel::Kernel;
use crate::network::dns::DnsZone;
use crate::network::tls_front::TlsFrontDoor;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const LEAF_VALIDITY_DAYS: u32 = 30;
const WEB_ROOT_PATH: &str = "/v1/certmesh/web-root";

/// Public status payload served by `GET /v1/certmesh/https-info`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsInfoResponse {
    pub active: bool,
    pub listen_addr: Option<String>,
    pub space_name: Option<String>,
    pub suffix: Option<String>,
    pub machine_name: Option<String>,
    pub https_urls: Vec<String>,
    pub web_root_url: String,
    pub web_root_available: bool,
}

impl Default for HttpsInfoResponse {
    fn default() -> Self {
        Self {
            active: false,
            listen_addr: None,
            space_name: None,
            suffix: None,
            machine_name: None,
            https_urls: Vec::new(),
            web_root_url: WEB_ROOT_PATH.to_owned(),
            web_root_available: false,
        }
    }
}

/// Live coordinator that:
/// 1. Projects active Certmesh machine names (`<machine>.<suffix>` and
///    `koi.<machine>.<suffix>`) into Koi's cooperative local `DnsZone` at
///    Certmesh precedence (`80`).
/// 2. Automatically mints a name-constrained TLS 1.3 leaf certificate and binds
///    `TlsFrontDoor` onto `tls_bind` fronting the Pond read-only router as soon
///    as a Certmesh space with a Web Root is active.
pub struct HttpsPondHandle {
    info: Arc<Mutex<HttpsInfoResponse>>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for HttpsPondHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl HttpsPondHandle {
    /// Creates an unarmed handle that can be shared into `HttpProviders` before
    /// listeners bind, then activated with [`Self::arm`].
    pub fn new() -> Arc<Self> {
        let (shutdown_tx, _) = watch::channel(false);
        Arc::new(Self {
            info: Arc::new(Mutex::new(HttpsInfoResponse::default())),
            shutdown_tx,
            task: Mutex::new(None),
        })
    }

    /// Starts the reactive DNS + TLS 1.3 Pond coordinator on this handle.
    pub fn arm(
        &self,
        tls_bind: Option<SocketAddr>,
        upstream_pond_addr: Option<SocketAddr>,
        certmesh_node: Arc<CertmeshNode>,
        dns_zone: Arc<DnsZone>,
        kernel: Arc<Kernel>,
    ) {
        let shutdown_rx = self.shutdown_tx.subscribe();
        let info_for_task = Arc::clone(&self.info);
        let handle = tokio::spawn(run_coordinator(
            tls_bind,
            upstream_pond_addr,
            certmesh_node,
            dns_zone,
            kernel,
            info_for_task,
            shutdown_rx,
        ));
        *self.task.lock().expect("https pond task lock") = Some(handle);
    }

    /// Convenience constructor that creates and immediately arms the coordinator.
    pub fn start(
        tls_bind: Option<SocketAddr>,
        upstream_pond_addr: Option<SocketAddr>,
        certmesh_node: Arc<CertmeshNode>,
        dns_zone: Arc<DnsZone>,
        kernel: Arc<Kernel>,
    ) -> Arc<Self> {
        let handle = Self::new();
        handle.arm(tls_bind, upstream_pond_addr, certmesh_node, dns_zone, kernel);
        handle
    }

    /// Returns a snapshot of the current HTTPS Pond & Web Root state.
    pub fn info(&self) -> HttpsInfoResponse {
        self.info.lock().expect("https pond info lock").clone()
    }

    /// Stops the coordinator and shuts down any live `TlsFrontDoor`.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let task = self.task.lock().expect("https pond task lock").take();
        if let Some(handle) = task {
            let _ = handle.await;
        }
    }
}

async fn run_coordinator(
    tls_bind: Option<SocketAddr>,
    upstream_pond_addr: Option<SocketAddr>,
    certmesh_node: Arc<CertmeshNode>,
    dns_zone: Arc<DnsZone>,
    kernel: Arc<Kernel>,
    info: Arc<Mutex<HttpsInfoResponse>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut machines_rx = kernel.store().machines.subscribe();
    let mut links_rx = kernel.store().links.subscribe();
    let _ = machines_rx.borrow_and_update();
    let _ = links_rx.borrow_and_update();

    let mut active_front_door: Option<TlsFrontDoor> = None;
    let mut active_cert_identity: Option<(String, String)> = None;

    loop {
        let summary = certmesh_node.space_summary();
        reconcile_dns(&summary, &dns_zone, &kernel);

        if let (Some(bind_addr), Some(upstream), Some(space)) =
            (tls_bind, upstream_pond_addr, &summary)
            && space.has_web_root
        {
            let label = sanitize_dns_label(&space.local_machine_name);
            let identity = (space.suffix.clone(), label.clone());
            if active_cert_identity.as_ref() != Some(&identity) && !label.is_empty() {
                if let Some(old) = active_front_door.take() {
                    old.shutdown().await;
                }
                let koi_fqdn = format!("koi.{label}.{}", space.suffix);
                let host_fqdn = format!("{label}.{}", space.suffix);
                match certmesh_node.issue_member_leaf(
                    &label,
                    &[koi_fqdn.clone(), host_fqdn.clone()],
                    LEAF_VALIDITY_DAYS,
                ) {
                    Ok(leaf) => {
                        match TlsFrontDoor::bind_and_serve(
                            bind_addr,
                            &leaf.full_chain_pem,
                            &leaf.key_pem,
                            upstream,
                        )
                        .await
                        {
                            Ok(front_door) => {
                                let bound = front_door.local_addr();
                                let primary_url = format_https_ui_url(&koi_fqdn, bound.port());
                                tracing::info!(
                                    listen = %bound,
                                    %primary_url,
                                    "TLS 1.3 Pond front-door active"
                                );
                                println!("  TLS 1.3 Pond UI live on {primary_url}");
                                kernel.record_activity(
                                    "certmesh.https_ready",
                                    koi_fqdn,
                                    format!("TLS 1.3 Pond UI active on {primary_url}"),
                                );
                                active_front_door = Some(front_door);
                                active_cert_identity = Some(identity);
                            }
                            Err(err) => {
                                tracing::warn!(%bind_addr, error = %err, "failed to bind TLS 1.3 Pond front-door");
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to issue TLS 1.3 leaf cert for Pond UI");
                    }
                }
            }
        }

        update_info(&info, &summary, active_front_door.as_ref());

        tokio::select! {
            biased;
            _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => break,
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
        }
    }

    if let Some(front_door) = active_front_door {
        front_door.shutdown().await;
    }
}

fn update_info(
    slot: &Mutex<HttpsInfoResponse>,
    summary: &Option<SpaceSummary>,
    front_door: Option<&TlsFrontDoor>,
) {
    let mut next = HttpsInfoResponse::default();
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
                    format_https_ui_url(&format!("koi.{label}.{}", space.suffix), bound.port()),
                    format_https_ui_url(&format!("{label}.{}", space.suffix), bound.port()),
                ];
            }
        }
    }
    *slot.lock().expect("https pond info lock") = next;
}

fn reconcile_dns(summary: &Option<SpaceSummary>, dns_zone: &DnsZone, kernel: &Kernel) {
    let Some(space) = summary else {
        dns_zone.replace_certmesh_records_for_suffix(None, Vec::new());
        return;
    };

    let mut by_name: BTreeMap<String, IpAddr> = BTreeMap::new();
    let local_ip = preferred_lan_ipv4().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let local_label = sanitize_dns_label(&space.local_machine_name);
    if !local_label.is_empty() {
        by_name.insert(format!("{local_label}.{}", space.suffix), local_ip);
        by_name.insert(format!("koi.{local_label}.{}", space.suffix), local_ip);
    }

    let links = kernel.store().links.snapshot();
    for link in &links.rows {
        let Ok(sock) = link.address.parse::<SocketAddr>() else {
            continue;
        };
        let peer_label = sanitize_dns_label(&link.peer_name);
        if peer_label.is_empty() || peer_label == "unknown" {
            continue;
        }
        by_name.insert(format!("{peer_label}.{}", space.suffix), sock.ip());
        by_name.insert(format!("koi.{peer_label}.{}", space.suffix), sock.ip());
    }

    dns_zone.replace_certmesh_records_for_suffix(Some(&space.suffix), by_name.into_iter().collect());
}

fn format_https_ui_url(fqdn: &str, port: u16) -> String {
    if port == 443 {
        format!("https://{fqdn}/koi/ui")
    } else {
        format!("https://{fqdn}:{port}/koi/ui")
    }
}

fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            last_dash = false;
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out.truncate(63);
    out
}

fn preferred_lan_ipv4() -> Option<IpAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return None;
    };
    let mut candidates: Vec<Ipv4Addr> = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let IpAddr::V4(v4) = iface.ip()
            && !v4.is_link_local()
            && !v4.is_unspecified()
        {
            candidates.push(v4);
        }
    }
    // Prefer RFC 1918 private LAN addresses (192.168/16, 10/8, 172.16/12) over
    // virtual/CGNAT interfaces when multi-homed.
    if let Some(rfc1918) = candidates.iter().copied().find(|ip| {
        let o = ip.octets();
        (o[0] == 192 && o[1] == 168)
            || o[0] == 10
            || (o[0] == 172 && (16..=31).contains(&o[1]))
    }) {
        return Some(IpAddr::V4(rfc1918));
    }
    candidates.into_iter().next().map(IpAddr::V4)
}

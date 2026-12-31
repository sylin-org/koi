//! Ring 0. Reconcile explicit publications independently of TLS, DNS and
//! membership. The transport receives a closed table of eligible destinations.
use super::*;
use crate::kernel::grant::DIRECT_OWNER;
use crate::network::direct::{Table, Target, listen};
use serde_json::{Value, json};
use std::net::SocketAddrV4;
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct Status {
    revision: u64,
    urls: BTreeMap<String, String>,
    error: Option<String>,
    pending: BTreeMap<String, String>,
    sessions: BTreeMap<String, Target>,
}

pub(super) struct Direct {
    status: watch::Sender<Status>,
    task: Mutex<Option<JoinHandle<()>>>,
}
impl Default for Direct {
    fn default() -> Self {
        Self {
            status: watch::channel(Status::default()).0,
            task: Default::default(),
        }
    }
}

impl Direct {
    pub(super) async fn stop(&self) {
        let task = self.task.lock_or_recover().take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }
}

impl HttpsPondHandle {
    pub(crate) fn start_direct(
        &self,
        kernel: Arc<Kernel>,
        bind: SocketAddrV4,
        fallback: bool,
        mdns: bool,
        reserved: HashSet<u16>,
    ) {
        let worker = Coordinator {
            kernel,
            bind,
            fallback,
            mdns,
            reserved,
            store: self.operator_routes.clone(),
            revision: self.routes_tx.subscribe(),
            stop: self.shutdown_tx.subscribe(),
            status: self.direct.status.clone(),
        };
        *self.direct.task.lock_or_recover() = Some(tokio::spawn(worker.run()));
    }

    pub(crate) async fn direct_settled(&self) {
        if self.direct.task.lock_or_recover().is_none() {
            return;
        }
        let mut status = self.direct.status.subscribe();
        let revision = *self.routes_tx.borrow();
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            status.wait_for(|s| s.revision >= revision),
        )
        .await;
    }

    /// Operator-only view. Keep pending mappings visible when TLS is offline.
    pub(crate) fn publications(&self) -> Vec<Value> {
        let snapshot = self.info();
        let status = self.direct.status.borrow().clone();
        let mut rows: Vec<_> = snapshot
            .routes
            .iter()
            .filter(|r| r.source != "operator")
            .map(|r| {
                let mut v = json!(r);
                if let Some(url) = status.urls.get(&r.prefix) {
                    v["http_url"] = json!(url);
                }
                v
            })
            .collect();
        for (prefix, target) in &status.sessions {
            if !rows.iter().any(|r| r["prefix"] == *prefix) {
                let url = &status.urls[prefix];
                let fqdn = url
                    .parse::<hyper::Uri>()
                    .ok()
                    .and_then(|u| u.host().map(str::to_owned));
                rows.push(json!({"prefix":prefix,"source":"session","upstream":target.upstream,"loopback_only":target.local,"url":url,"http_url":url,"fqdn":fqdn}));
            }
        }
        for entry in self.operator_routes.snapshot_entries() {
            let tls = snapshot.routes.iter().find(|r| {
                snapshot.active
                    && entry.mode != PublicationMode::AsIs
                    && r.source == "operator"
                    && r.prefix == entry.prefix
                    && r.upstream == entry.upstream.to_string()
            });
            let mut row = if let Some(tls) = tls {
                json!(tls)
            } else {
                json!({"prefix":entry.prefix,"source":"operator","upstream":entry.upstream,"loopback_only":entry.loopback_only})
            };
            let direct = status
                .urls
                .get(&entry.prefix)
                .filter(|_| entry.mode != PublicationMode::Secure);
            // An as-is announcement has no proxied operator endpoint.
            if tls.is_none() && entry.mode != PublicationMode::AsIs {
                let (service_id, endpoint_id) = entry.ids();
                row["service_id"] = json!(service_id);
                row["endpoint_id"] = json!(endpoint_id);
            }
            row["mode"] = json!(entry.mode);
            row["http_url"] = json!(direct);
            row["https_url"] = json!(tls.map(|r| &r.url));
            if tls.is_none() {
                row["url"] = json!(direct);
                row["fqdn"] = json!(
                    direct
                        .and_then(|s| s.parse::<hyper::Uri>().ok())
                        .and_then(|u| u.host().map(str::to_owned))
                );
            }
            if entry.mode == PublicationMode::Secure && tls.is_none() {
                row["pending"] = json!("HTTPS required");
            }
            if entry.mode == PublicationMode::AsIs {
                row["upstream"] = json!(entry.upstream.port().to_string());
                if direct.is_none() {
                    row["pending"] = json!(
                        status
                            .pending
                            .get(&entry.prefix)
                            .map(String::as_str)
                            .unwrap_or("waiting for mDNS and an active LAN interface")
                    );
                }
            }
            if entry.mode == PublicationMode::Auto && direct.is_none() {
                row["http_status"] = json!(
                    status
                        .error
                        .as_deref()
                        .unwrap_or("waiting for an eligible listener or upstream")
                );
            }
            rows.push(row);
        }
        rows
    }
}

struct Coordinator {
    kernel: Arc<Kernel>,
    bind: SocketAddrV4,
    fallback: bool,
    mdns: bool,
    reserved: HashSet<u16>,
    store: Arc<OperatorRouteStore>,
    revision: watch::Receiver<u64>,
    stop: watch::Receiver<bool>,
    status: watch::Sender<Status>,
}

fn label(prefix: &str, machine: &str) -> String {
    let combined = format!("{prefix}-{machine}");
    if combined.len() <= 63 {
        return combined;
    }
    format!(
        "{}-{}",
        &combined[..50],
        &sha256_hex(combined.as_bytes())[..12]
    )
}

fn announcement(alias: &str, ip: Ipv4Addr, port: u16) -> OfferSpec {
    OfferSpec {
        stable_id: format!("direct:{alias}"),
        generation: format!("{ip}:{port}"),
        service_name: alias.into(),
        kind: "_http._tcp".into(),
        host: format!("{alias}.local"),
        address: ip.to_string(),
        port,
        locality: Locality::Lan,
        network_scope: "lan".into(),
        scheme: "http".into(),
        project: String::new(),
        exposure: ExposurePolicy::LanDiscoverable,
        lifetime: Lifetime::Session,
        lease_ttl_ms: None,
        readiness: ReadinessMode::Declared,
        origin: DIRECT_OWNER.into(),
    }
}

async fn bind_listener(bind: SocketAddrV4, fallback: bool) -> std::io::Result<TcpListener> {
    match TcpListener::bind(bind).await {
        Err(e)
            if fallback && e.kind() == std::io::ErrorKind::AddrInUse && bind.port() < u16::MAX =>
        {
            let next = SocketAddrV4::new(*bind.ip(), bind.port() + 1);
            tracing::warn!("HTTP {bind} in use, trying {next}");
            TcpListener::bind(next).await
        }
        result => result,
    }
}

impl Coordinator {
    fn candidates(&self) -> BTreeMap<String, (Target, String)> {
        let mut result = BTreeMap::new();
        let mut claimed = HashSet::new();
        for entry in self.store.snapshot_entries() {
            claimed.insert(entry.prefix.clone());
            if entry.mode == PublicationMode::Auto {
                result.insert(
                    entry.prefix,
                    (
                        Target {
                            upstream: entry.upstream,
                            local: entry.loopback_only,
                            generation: String::new(),
                        },
                        entry.path,
                    ),
                );
            }
        }
        // Session offers from koi run must also carry Operator provenance.
        // Discovery, workload and engine offers do not grant plaintext access.
        for r in &self.kernel.store().endpoints.snapshot().rows {
            if r.origin != "koi-run-http"
                || r.owner != r.service_name
                || r.owner == "koi"
                || r.address != "127.0.0.1"
                || r.kind != "_http._tcp"
                || !self.kernel.operator_published(&r.owner)
            {
                continue;
            }
            let prefix = sanitize_dns_label(&r.service_name);
            if !prefix.is_empty() && claimed.insert(prefix.clone()) {
                result.insert(
                    prefix,
                    (
                        Target {
                            upstream: SocketAddr::from(([127, 0, 0, 1], r.port)),
                            local: r.network_scope != "lan",
                            generation: r.generation.clone(),
                        },
                        String::new(),
                    ),
                );
            }
        }
        result.retain(|_, (target, _)| {
            let port = target.upstream.port();
            port != 0
                && port != self.bind.port()
                && !self.reserved.contains(&port)
                && crate::kernel::lan::usable_endpoint(target.upstream.ip())
        });
        result
    }

    // Discovery only. Never probe a caller-provided address or expose a loopback socket.
    async fn announce_native(
        &self,
        ip: Ipv4Addr,
        machine: &str,
        proxy: Option<u16>,
        status: &mut Status,
        out: &mut Vec<OfferSpec>,
    ) {
        if !self.mdns || machine.is_empty() {
            return;
        }
        for entry in self
            .store
            .snapshot_entries()
            .into_iter()
            .filter(|e| e.mode == PublicationMode::AsIs)
        {
            let port = entry.upstream.port();
            if Some(port) == proxy || self.reserved.contains(&port) {
                status
                    .pending
                    .insert(entry.prefix, "port belongs to Koi".into());
                continue;
            }
            let address = SocketAddrV4::new(ip, port);
            if !matches!(
                tokio::time::timeout(
                    Duration::from_millis(250),
                    tokio::net::TcpStream::connect(address)
                )
                .await,
                Ok(Ok(_))
            ) {
                status.pending.insert(entry.prefix,format!("no TCP listener reachable at {address}; as-is requires the app to listen on the LAN"));
                continue;
            }
            let mut offer = announcement(&label(&entry.prefix, machine), ip, port);
            offer.stable_id = format!("as-is:{}", entry.prefix);
            offer.host = format!("{machine}.local");
            status.urls.insert(
                entry.prefix,
                format!("http://{}:{port}{}", offer.host, entry.path),
            );
            out.push(offer);
        }
    }

    async fn run(mut self) {
        let mut lan = self.kernel.lan();
        let mut offers = self.kernel.store().endpoints.subscribe();
        let (table, _) = watch::channel(Table::default());
        let mut listener: Option<(SocketAddr, JoinHandle<()>)> = None;
        let mut previous = Vec::new();
        let mut model = platform::machine(&self.kernel).subscribe();
        let mut refresh = tokio::time::interval(Duration::from_secs(10));
        loop {
            let machine = sanitize_dns_label(&model.borrow_and_update().hostname);
            let revision = *self.revision.borrow_and_update();
            let link = lan.borrow_and_update().clone();
            let mut status = Status {
                revision,
                ..Default::default()
            };
            let mut next = Table {
                link: link.clone(),
                ..Default::default()
            };
            let mut announcements = Vec::new();
            let candidates = self.candidates();
            if candidates.is_empty() {
                if let Some((_, task)) = listener.take() {
                    task.abort();
                    let _ = task.await;
                }
            } else if listener.is_none() {
                match bind_listener(self.bind, self.fallback).await {
                    Ok(socket) => {
                        if let Ok(bound) = socket.local_addr() {
                            listener =
                                Some((bound, tokio::spawn(listen(socket, table.subscribe()))));
                        }
                    }
                    Err(e) => {
                        let message = format!("cannot listen on {}: {e}", self.bind);
                        if self.status.borrow().error.as_ref() != Some(&message) {
                            tracing::warn!("{message}");
                        }
                        status.error = Some(message);
                    }
                }
            }
            if let Some((bound, _)) = &listener {
                let port = bound.port();
                let suffix = if port == 80 {
                    String::new()
                } else {
                    format!(":{port}")
                };
                let address = listener_ip(link.as_ref().map(|l| l.ip), *bound);
                for (prefix, (target, path)) in candidates {
                    if target.upstream.port() == port {
                        continue;
                    }
                    let alias = label(&prefix, &machine);
                    let host = if target.local || bound.ip().is_loopback() {
                        if !bound.ip().is_unspecified() && !bound.ip().is_loopback() {
                            continue;
                        }
                        format!("{prefix}.localhost")
                    } else {
                        let Some(ip) = address else {
                            continue;
                        };
                        if machine.is_empty() {
                            continue;
                        }
                        if self.mdns {
                            announcements.push(announcement(&alias, ip, port));
                        }
                        format!("{alias}.local")
                    };
                    status
                        .urls
                        .insert(prefix.clone(), format!("http://{host}{suffix}{path}"));
                    if !target.generation.is_empty() {
                        status.sessions.insert(prefix, target.clone());
                    }
                    next.names.insert(host, target);
                }
            }
            table.send_if_modified(|current| {
                if *current == next {
                    false
                } else {
                    *current = next;
                    true
                }
            });
            if let Some(link) = link {
                self.announce_native(
                    link.ip,
                    &machine,
                    listener.as_ref().map(|(addr, _)| addr.port()),
                    &mut status,
                    &mut announcements,
                )
                .await;
            }
            if announcements != previous {
                match self.publish(announcements.clone()) {
                    Ok(()) => previous = announcements,
                    Err(e) => tracing::warn!("direct HTTP publication: {e}"),
                }
            }
            self.status.send_replace(status);
            tokio::select! {
                _=self.stop.wait_for(|v|*v)=>break,
                _=self.revision.changed()=>{},
                _=offers.changed()=>{},
                _=lan.changed()=>{},
                _=refresh.tick()=>{},
                changed=model.changed()=>if changed.is_err(){break},
            }
        }
        table.send_replace(Table::default());
        if let Some((_, task)) = listener {
            task.abort();
            let _ = task.await;
        }
        if !previous.is_empty() {
            let _ = self.publish(Vec::new());
        }
    }

    fn publish(&self, offers: Vec<OfferSpec>) -> Result<(), String> {
        self.kernel
            .replace_offers(
                &CallerContext::local_operator(),
                ReplaceOffersRequest {
                    owner: DIRECT_OWNER.into(),
                    offers,
                },
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
#[path = "direct_tests.rs"]
mod tests;

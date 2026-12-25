//! Cooperative local DNS zone (`.internal` / configurable suffix) serving real
//! UDP and TCP queries with deterministic owner precedence.
//!
//! Precedence order:
//! - Operator durable records (`100`) always win collisions
//! - Certmesh verified member names (`80`)
//! - Runtime / offer derived names (`40`)

use crate::kernel::Kernel;
use crate::kernel::persist::{PersistError, StateDir};
use crate::kernel::sync::MutexRecoverExt;
use futures_util::StreamExt;
use koi_wire::{Coverage, DnsRecordRow, DnsRecordSpec, OfferRow};
use simple_dns::rdata::{A, AAAA, RData, TXT};
use simple_dns::{CLASS, Name, Packet, PacketFlag, QTYPE, RCODE, ResourceRecord, TYPE};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

pub const DEFAULT_DNS_ZONE: &str = "internal";
pub const PRECEDENCE_OPERATOR: u32 = 100;
pub const PRECEDENCE_CERTMESH: u32 = 80;
/// Health-aware mesh-wide floating service names (`<service>.<suffix>`, e.g. `koi.internal`).
pub const PRECEDENCE_FLOATING: u32 = 60;
pub const PRECEDENCE_OFFER: u32 = 40;
const OFFER_TTL_SECS: u32 = 30;
const MAX_DNS_UDP_BYTES: usize = 1232;
const DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("invalid DNS record `{0}`")]
    InvalidRecord(String),
    #[error("DNS persistence error: {0}")]
    Persist(#[from] PersistError),
    #[error("DNS bind error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ZoneEntry {
    fqdn: String,
    rtype: String,
    value: String,
    owner: String,
    precedence: u32,
    local_only: bool,
    ttl_secs: u32,
}

#[derive(Default)]
struct ZoneState {
    operator: Vec<ZoneEntry>,
    certmesh: Vec<ZoneEntry>,
    floating: Vec<ZoneEntry>,
    certmesh_suffix: Option<String>,
    /// Local machine's own FQDNs (lowercase) that answer `127.0.0.1` to local
    /// loopback DNS clients so local browsers hit the loopback Operator path on TLS.
    local_loopback_fqdns: HashSet<String>,
    offers: Vec<ZoneEntry>,
    /// Effective resolved view keyed by `(fqdn_lower, rtype)` -> winning entries.
    effective: BTreeMap<(String, String), Vec<ZoneEntry>>,
}

/// One candidate instance behind a floating mesh service name (`<service>.<suffix>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloatingBackend {
    pub ip: IpAddr,
    pub ready: bool,
    pub is_local: bool,
}

/// Pure, lock-encapsulated local DNS zone with deterministic owner precedence.
pub struct DnsZone {
    zone: String,
    state: Mutex<ZoneState>,
    state_dir: Mutex<Option<Arc<StateDir>>>,
    kernel: Arc<Kernel>,
}

impl DnsZone {
    pub fn new(zone: impl Into<String>, kernel: Arc<Kernel>) -> Arc<Self> {
        let zone = zone.into().trim_matches('.').to_ascii_lowercase();
        Arc::new(Self {
            zone,
            state: Mutex::new(ZoneState::default()),
            state_dir: Mutex::new(None),
            kernel,
        })
    }

    /// Attaches a durable `StateDir` and immediately restores any previously
    /// saved operator records before publishing.
    pub fn attach_state_dir(&self, dir: Arc<StateDir>) -> Result<(), DnsError> {
        let mut dir_guard = self.state_dir.lock_or_recover();
        let specs = dir.load_dns_records()?;
        if !specs.is_empty() {
            let mut guard = self.state.lock_or_recover();
            for spec in &specs {
                if let Ok(entry) =
                    validate_and_build_entry(&self.zone, spec, "operator", PRECEDENCE_OPERATOR)
                {
                    guard
                        .operator
                        .retain(|e| !(e.fqdn == entry.fqdn && e.rtype == entry.rtype));
                    guard.operator.push(entry);
                }
            }
            self.recompute_locked(&mut guard);
        }
        *dir_guard = Some(dir);
        Ok(())
    }

    fn persist_operator_entries(
        dir: Option<&Arc<StateDir>>,
        entries: &[ZoneEntry],
    ) -> Result<(), DnsError> {
        if let Some(dir) = dir {
            let specs: Vec<DnsRecordSpec> = entries
                .iter()
                .map(|e| DnsRecordSpec {
                    name: e.fqdn.clone(),
                    rtype: e.rtype.clone(),
                    value: e.value.clone(),
                    ttl_secs: e.ttl_secs,
                })
                .collect();
            dir.save_dns_records(&specs)?;
        }
        Ok(())
    }

    pub fn zone_name(&self) -> &str {
        &self.zone
    }

    /// Upserts an operator-owned durable DNS record (highest precedence).
    ///
    /// Transactional: when a durable [`StateDir`] is attached, `dns_records.json`
    /// must be written atomically before in-memory zone state or revisions change.
    pub fn put_operator_record(&self, spec: &DnsRecordSpec) -> Result<u64, DnsError> {
        let entry = validate_and_build_entry(&self.zone, spec, "operator", PRECEDENCE_OPERATOR)?;
        let dir_guard = self.state_dir.lock_or_recover();
        let mut candidate = self.state.lock_or_recover().operator.clone();
        candidate.retain(|e| !(e.fqdn == entry.fqdn && e.rtype == entry.rtype));
        candidate.push(entry);
        Self::persist_operator_entries(dir_guard.as_ref(), &candidate)?;

        let mut guard = self.state.lock_or_recover();
        guard.operator = candidate;
        self.recompute_locked(&mut guard);
        Ok(self.kernel.store().revision())
    }

    /// Removes an operator-owned DNS record by name and type.
    ///
    /// Transactional: when a durable [`StateDir`] is attached, `dns_records.json`
    /// must be written atomically before in-memory zone state or revisions change.
    pub fn remove_operator_record(&self, name: &str, rtype: &str) -> Result<u64, DnsError> {
        let fqdn = qualify_name(&self.zone, name);
        let rtype_upper = rtype.to_ascii_uppercase();
        let dir_guard = self.state_dir.lock_or_recover();
        let mut candidate = self.state.lock_or_recover().operator.clone();
        let before = candidate.len();
        candidate.retain(|e| !(e.fqdn == fqdn && e.rtype == rtype_upper));
        if candidate.len() != before {
            Self::persist_operator_entries(dir_guard.as_ref(), &candidate)?;
            let mut guard = self.state.lock_or_recover();
            guard.operator = candidate;
            self.recompute_locked(&mut guard);
        }
        Ok(self.kernel.store().revision())
    }

    /// Atomically replaces Certmesh-owned member records inside the default zone.
    pub fn replace_certmesh_records(&self, records: Vec<(String, IpAddr)>) {
        self.replace_certmesh_records_for_suffix(None, records);
    }

    /// Atomically replaces Certmesh-owned member records and optionally registers
    /// the active space suffix so DNS queries for `<machine>.<suffix>` resolve even
    /// when the space suffix differs from the daemon's default `--dns-zone`.
    pub fn replace_certmesh_records_for_suffix(
        &self,
        suffix: Option<&str>,
        records: Vec<(String, IpAddr)>,
    ) {
        self.replace_certmesh_records_with_local_loopback(suffix, records, HashSet::new());
    }

    /// Same as [`Self::replace_certmesh_records_for_suffix`], plus marks `local_loopback_fqdns`
    /// so loopback DNS queries (`127.0.0.1` / `::1`) receive `127.0.0.1` while LAN DNS
    /// queries receive the host's LAN IP.
    pub fn replace_certmesh_records_with_local_loopback(
        &self,
        suffix: Option<&str>,
        records: Vec<(String, IpAddr)>,
        local_loopback_fqdns: HashSet<String>,
    ) {
        let normalized_suffix = suffix
            .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let zone_for_entries = normalized_suffix.as_deref().unwrap_or(&self.zone);
        let entries: Vec<ZoneEntry> = records
            .into_iter()
            .map(|(name, ip)| {
                let (rtype, value) = match ip {
                    IpAddr::V4(v4) => ("A".to_owned(), v4.to_string()),
                    IpAddr::V6(v6) => ("AAAA".to_owned(), v6.to_string()),
                };
                ZoneEntry {
                    fqdn: qualify_name(zone_for_entries, &name),
                    rtype,
                    value,
                    owner: "certmesh".to_owned(),
                    precedence: PRECEDENCE_CERTMESH,
                    local_only: false,
                    ttl_secs: OFFER_TTL_SECS,
                }
            })
            .collect();
        let normalized_local: HashSet<String> = local_loopback_fqdns
            .into_iter()
            .map(|n| qualify_name(zone_for_entries, &n))
            .filter(|n| !n.is_empty())
            .collect();
        let mut guard = self.state.lock_or_recover();
        if guard.certmesh == entries
            && guard.certmesh_suffix == normalized_suffix
            && guard.local_loopback_fqdns == normalized_local
        {
            return;
        }
        guard.certmesh_suffix = normalized_suffix;
        guard.local_loopback_fqdns = normalized_local;
        guard.certmesh = entries;
        self.recompute_locked(&mut guard);
    }

    /// Atomically replaces health-aware floating service records (`<service>.<suffix>`,
    /// e.g. `ollama.internal` or `koi.internal`).
    ///
    /// When at least one candidate reports `ready == true`, unhealthy candidates are
    /// automatically excluded; otherwise all declared candidates are kept. Answers are
    /// ordered with local-first affinity for lowest latency.
    pub fn replace_floating_service_records(
        &self,
        suffix: Option<&str>,
        services: Vec<(String, Vec<FloatingBackend>)>,
    ) {
        let normalized_suffix = suffix
            .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let zone_for_entries = normalized_suffix.as_deref().unwrap_or(&self.zone);
        let mut entries = Vec::new();

        for (service_name, mut candidates) in services {
            let label = koi_wire::sanitize_dns_label(&service_name);
            if label.is_empty() || candidates.is_empty() {
                continue;
            }
            let any_ready = candidates.iter().any(|c| c.ready);
            if any_ready {
                candidates.retain(|c| c.ready);
            }
            // Prefer local instances first, then deterministic IP order.
            candidates.sort_by(|a, b| {
                b.is_local
                    .cmp(&a.is_local)
                    .then_with(|| a.ip.to_string().cmp(&b.ip.to_string()))
            });
            let fqdn = qualify_name(zone_for_entries, &label);
            for backend in candidates {
                let (rtype, value) = match backend.ip {
                    IpAddr::V4(v4) => ("A".to_owned(), v4.to_string()),
                    IpAddr::V6(v6) => ("AAAA".to_owned(), v6.to_string()),
                };
                if !entries
                    .iter()
                    .any(|e: &ZoneEntry| e.fqdn == fqdn && e.rtype == rtype && e.value == value)
                {
                    entries.push(ZoneEntry {
                        fqdn: fqdn.clone(),
                        rtype,
                        value,
                        owner: "floating".to_owned(),
                        precedence: PRECEDENCE_FLOATING,
                        local_only: false,
                        ttl_secs: OFFER_TTL_SECS,
                    });
                }
            }
        }

        let mut guard = self.state.lock_or_recover();
        if guard.floating == entries {
            return;
        }
        guard.floating = entries;
        self.recompute_locked(&mut guard);
    }

    /// Reconciles published offers into derived zone records without ever
    /// overwriting operator or Certmesh records.
    pub fn replace_offer_records(&self, offers: &[OfferRow]) {
        let mut entries = Vec::new();
        for offer in offers {
            let Ok(ip) = offer.address.parse::<IpAddr>() else {
                continue;
            };
            let label = koi_wire::sanitize_dns_label(&offer.service_name);
            if label.is_empty() {
                continue;
            }
            let fqdn = qualify_name(&self.zone, &label);
            let (rtype, value) = match ip {
                IpAddr::V4(v4) => ("A".to_owned(), v4.to_string()),
                IpAddr::V6(v6) => ("AAAA".to_owned(), v6.to_string()),
            };
            entries.push(ZoneEntry {
                fqdn,
                rtype,
                value,
                owner: format!("offer:{}", offer.owner),
                precedence: PRECEDENCE_OFFER,
                local_only: !crate::kernel::discovery::announce_on_lan(offer),
                ttl_secs: OFFER_TTL_SECS,
            });
        }
        let mut guard = self.state.lock_or_recover();
        if guard.offers == entries {
            return;
        }
        guard.offers = entries;
        self.recompute_locked(&mut guard);
    }

    /// Answers a raw DNS wire query packet synchronously from in-memory state.
    pub fn answer_wire(&self, request_bytes: &[u8]) -> Option<Vec<u8>> {
        self.answer_wire_for_client(request_bytes, false)
    }

    /// Answers a raw DNS wire query packet, substituting the IPv4 or IPv6 loopback for this
    /// host's own Certmesh FQDNs when `client_is_loopback` is true.
    pub fn answer_wire_for_client(
        &self,
        request_bytes: &[u8],
        client_is_loopback: bool,
    ) -> Option<Vec<u8>> {
        self.answer(request_bytes, client_is_loopback, false)
    }

    fn answer(&self, request_bytes: &[u8], client_is_loopback: bool, udp: bool) -> Option<Vec<u8>> {
        let Ok(request) = Packet::parse(request_bytes) else {
            self.kernel.metrics().inc_dns_failed();
            return None;
        };
        if request.has_flags(PacketFlag::RESPONSE) || request.questions.len() != 1 {
            self.kernel.metrics().inc_dns_failed();
            return None;
        }
        self.kernel.metrics().inc_dns_served();
        let size = request
            .opt()
            .filter(|o| o.version == 0)
            .map(|o| usize::from(o.udp_packet_size).clamp(512, MAX_DNS_UDP_BYTES));
        let mut reply = request.into_reply();
        // Do not reflect answers, authority sections or arbitrary OPT data.
        reply.answers.clear();
        reply.name_servers.clear();
        reply.additional_records.clear();
        if let Some(size) = size {
            *reply.opt_mut() = Some(simple_dns::rdata::OPT {
                udp_packet_size: size as u16,
                version: 0,
                opt_codes: vec![],
            });
        }
        reply.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);

        let Some(question) = reply.questions.first().cloned() else {
            return reply.build_bytes_vec().ok();
        };

        let qname = question
            .qname
            .to_string()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let guard = self.state.lock_or_recover();
        let in_default_zone = qname == self.zone || qname.ends_with(&format!(".{}", self.zone));
        let in_certmesh_zone = guard
            .certmesh_suffix
            .as_deref()
            .is_some_and(|s| qname == s || qname.ends_with(&format!(".{s}")));
        if !(in_default_zone || in_certmesh_zone) {
            *reply.rcode_mut() = RCODE::Refused;
            return reply.build_bytes_vec().ok();
        }

        let want_type = match question.qtype {
            QTYPE::TYPE(TYPE::A) => Some("A"),
            QTYPE::TYPE(TYPE::AAAA) => Some("AAAA"),
            QTYPE::TYPE(TYPE::TXT) => Some("TXT"),
            QTYPE::ANY => None,
            _ => None,
        };

        let name_exists = guard.effective.keys().any(|(fqdn, _)| fqdn == &qname);

        // A name that exists exclusively for a local listener must not
        // redirect a LAN client to its own loopback interface.
        let local_only = !client_is_loopback
            && guard.local_loopback_fqdns.contains(&qname)
            && guard.certmesh.iter().any(|entry| {
                entry.fqdn == qname
                    && entry
                        .value
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| ip.to_canonical().is_loopback())
            });
        if !name_exists || local_only {
            *reply.rcode_mut() = RCODE::NameError;
            return reply.build_bytes_vec().ok();
        }

        let loopback_override = client_is_loopback && guard.local_loopback_fqdns.contains(&qname);

        if let Some(wt) = want_type {
            let matching: Vec<&ZoneEntry> = guard
                .effective
                .iter()
                .filter(|((fqdn, rtype), _)| fqdn == &qname && rtype == wt)
                .flat_map(|(_, list)| list.iter())
                .collect();

            for entry in matching {
                // The local resolver can still use local offers. Never expose a
                // backend, bridge or retained address through a LAN DNS alias.
                if !client_is_loopback
                    && entry.precedence == PRECEDENCE_OFFER
                    && (entry.local_only || !self.kernel.selected_address(&entry.value))
                {
                    continue;
                }
                if loopback_override && matches!(entry.rtype.as_str(), "A" | "AAAA") {
                    let mut local_entry = entry.clone();
                    local_entry.value = if entry.rtype == "A" {
                        Ipv4Addr::LOCALHOST.to_string()
                    } else {
                        Ipv6Addr::LOCALHOST.to_string()
                    };
                    if let Some(rr) = entry_to_rr(&local_entry) {
                        reply.answers.push(rr);
                    }
                } else if let Some(rr) = entry_to_rr(entry) {
                    reply.answers.push(rr);
                }
            }
        }

        drop(guard);
        let bytes = reply.build_bytes_vec().ok()?;
        if udp && bytes.len() > size.unwrap_or(512) {
            reply.answers.clear();
            reply.set_flags(PacketFlag::TRUNCATION);
            return reply.build_bytes_vec().ok();
        }
        Some(bytes)
    }

    fn recompute_locked(&self, guard: &mut ZoneState) {
        let mut by_key: BTreeMap<(String, String), Vec<ZoneEntry>> = BTreeMap::new();

        for entry in guard
            .operator
            .iter()
            .chain(guard.certmesh.iter())
            .chain(guard.floating.iter())
            .chain(guard.offers.iter())
        {
            let key = (entry.fqdn.clone(), entry.rtype.clone());
            let slot = by_key.entry(key).or_default();
            match slot.first() {
                None => slot.push(entry.clone()),
                Some(existing) if entry.precedence > existing.precedence => {
                    slot.clear();
                    slot.push(entry.clone());
                }
                Some(existing)
                    if entry.precedence == existing.precedence
                        && !slot.iter().any(|e| e.value == entry.value) =>
                {
                    slot.push(entry.clone());
                }
                _ => {}
            }
        }

        guard.effective = by_key;

        let mut rows: Vec<DnsRecordRow> = guard
            .effective
            .values()
            .flatten()
            .map(|e| DnsRecordRow {
                record_id: format!("{}:{}:{}", e.fqdn, e.rtype, e.value),
                zone: self.zone.clone(),
                fqdn: e.fqdn.clone(),
                rtype: e.rtype.clone(),
                value: e.value.clone(),
                owner: e.owner.clone(),
                precedence: e.precedence,
                ttl_secs: e.ttl_secs,
            })
            .collect();
        rows.sort_by(|a, b| a.record_id.cmp(&b.record_id));

        self.kernel.store().dns_records.publish_if_changed(
            rows,
            Coverage::Available,
            self.kernel.store().global_rev_counter(),
        );
    }
}

/// Running local DNS server owning UDP, TCP, and offer-reconciliation tasks.
pub struct DnsServer {
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    pub zone: Arc<DnsZone>,
    shutdown: Option<watch::Sender<bool>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl DnsServer {
    /// Binds UDP and TCP DNS sockets before returning (explicit readiness fence).
    pub async fn bind_and_serve(
        bind_addr: SocketAddr,
        zone_name: impl Into<String>,
        kernel: Arc<Kernel>,
    ) -> Result<Self, DnsError> {
        let udp = Arc::new(UdpSocket::bind(bind_addr).await?);
        let udp_addr = udp.local_addr()?;
        let tcp_bind = if bind_addr.port() == 0 {
            SocketAddr::new(bind_addr.ip(), 0)
        } else {
            bind_addr
        };
        let tcp = TcpListener::bind(tcp_bind).await?;
        let tcp_addr = tcp.local_addr()?;

        let zone = DnsZone::new(zone_name, Arc::clone(&kernel));
        let (tx, rx) = watch::channel(false);

        // 1. Standing LinqR watch reconciling published offers into local DNS.
        let rec_zone = Arc::clone(&zone);
        let rec_kernel = Arc::clone(&kernel);
        let mut rec_rx = rx.clone();
        let rec_task = tokio::spawn(async move {
            let mut demand = rec_kernel.watch_published_offers();
            loop {
                tokio::select! {
                    biased;
                    _ = rec_rx.wait_for(|v| *v) => break,
                    maybe_offers = demand.next() => {
                        let Some(offers) = maybe_offers else { break; };
                        rec_zone.replace_offer_records(&offers);
                    }
                }
            }
        });

        // 2. UDP query loop.
        let udp_zone = Arc::clone(&zone);
        let mut udp_rx = rx.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; MAX_DNS_UDP_BYTES + 1];
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = udp_rx.wait_for(|v| *v).await; } => break,
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else {tokio::time::sleep(super::limited::ERROR_BACKOFF).await;continue;};
                        if n<=MAX_DNS_UDP_BYTES && let Some(reply) = udp_zone.answer(&buf[..n], peer.ip().to_canonical().is_loopback(),true) {
                            let _ = tokio::time::timeout(DNS_TIMEOUT,udp.send_to(&reply, peer)).await;
                        }
                    }
                }
            }
        });

        // 3. TCP query loop (RFC 1035 2-byte length prefix).
        let tcp_zone = Arc::clone(&zone);
        let tcp_task = tokio::spawn(super::limited::serve(
            tcp,
            rx,
            128,
            move |mut stream, peer| {
                let zone = tcp_zone.clone();
                async move {
                    let request = async {
                        let len = usize::from(stream.read_u16().await?);
                        if !(1..=4096).contains(&len) {
                            return Ok::<_, std::io::Error>(());
                        }
                        let mut msg = vec![0; len];
                        stream.read_exact(&mut msg).await?;
                        if let Some(reply) = zone
                            .answer_wire_for_client(&msg, peer.ip().to_canonical().is_loopback())
                            && let Ok(len) = u16::try_from(reply.len())
                        {
                            stream.write_u16(len).await?;
                            stream.write_all(&reply).await?;
                        }
                        Ok(())
                    };
                    let _ = tokio::time::timeout(DNS_TIMEOUT, request).await;
                }
            },
        ));

        Ok(Self {
            udp_addr,
            tcp_addr,
            zone,
            shutdown: Some(tx),
            tasks: vec![rec_task, udp_task, tcp_task],
        })
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        for handle in self.tasks {
            let _ = handle.await;
        }
    }
}

fn validate_and_build_entry(
    zone: &str,
    spec: &DnsRecordSpec,
    owner: &str,
    precedence: u32,
) -> Result<ZoneEntry, DnsError> {
    let fqdn = qualify_name(zone, &spec.name);
    if fqdn.is_empty() || !fqdn.ends_with(zone) {
        return Err(DnsError::InvalidRecord(format!(
            "name `{}` must reside inside zone `{zone}`",
            spec.name
        )));
    }
    let rtype = spec.rtype.trim().to_ascii_uppercase();
    match rtype.as_str() {
        "A" => {
            let _: Ipv4Addr = spec
                .value
                .parse()
                .map_err(|_| DnsError::InvalidRecord(format!("invalid IPv4 `{}`", spec.value)))?;
        }
        "AAAA" => {
            let _: Ipv6Addr = spec
                .value
                .parse()
                .map_err(|_| DnsError::InvalidRecord(format!("invalid IPv6 `{}`", spec.value)))?;
        }
        "TXT" => {
            if spec.value.len() > 255 {
                return Err(DnsError::InvalidRecord(
                    "TXT value exceeds 255 bytes".into(),
                ));
            }
        }
        other => {
            return Err(DnsError::InvalidRecord(format!(
                "unsupported record type `{other}` (use A, AAAA, or TXT)"
            )));
        }
    }
    Ok(ZoneEntry {
        fqdn,
        rtype,
        value: spec.value.clone(),
        owner: owner.to_owned(),
        precedence,
        local_only: false,
        ttl_secs: spec.ttl_secs,
    })
}

fn qualify_name(zone: &str, name: &str) -> String {
    let trimmed = name.trim().trim_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == zone || trimmed.ends_with(&format!(".{zone}")) {
        trimmed
    } else {
        format!("{trimmed}.{zone}")
    }
}

fn entry_to_rr(entry: &ZoneEntry) -> Option<ResourceRecord<'static>> {
    let name = Name::new(&entry.fqdn).ok()?.into_owned();
    let rdata = match entry.rtype.as_str() {
        "A" => {
            let v4: Ipv4Addr = entry.value.parse().ok()?;
            RData::A(A {
                address: u32::from(v4),
            })
        }
        "AAAA" => {
            let v6: Ipv6Addr = entry.value.parse().ok()?;
            RData::AAAA(AAAA {
                address: u128::from(v6),
            })
        }
        "TXT" => {
            let mut txt = TXT::new();
            txt.add_string(&entry.value).ok()?;
            RData::TXT(txt.into_owned())
        }
        _ => return None,
    };
    Some(ResourceRecord::new(name, CLASS::IN, entry.ttl_secs, rdata))
}

#[cfg(test)]
mod safety {
    use super::*;
    use simple_dns::{QCLASS, Question, rdata::OPT};
    use std::time::Duration;
    use tokio::net::TcpStream;
    fn query(kind: QTYPE, edns: bool) -> Vec<u8> {
        let mut packet = Packet::new_query(7);
        packet.questions.push(Question::new(
            Name::new("here.internal").unwrap(),
            kind,
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        if edns {
            *packet.opt_mut() = Some(OPT {
                udp_packet_size: 1232,
                version: 0,
                opt_codes: vec![],
            });
        }
        packet.build_bytes_vec().unwrap()
    }
    #[test]
    fn aaaa_local_override_and_any_do_not_leak_or_amplify() {
        let zone = DnsZone::new("internal", Kernel::new());
        let locals = HashSet::from(["here.internal".to_string()]);
        let aaaa = query(QTYPE::TYPE(TYPE::AAAA), false);
        zone.replace_certmesh_records_with_local_loopback(
            None,
            vec![("here".into(), "fd00::4".parse().unwrap())],
            locals.clone(),
        );
        let answer = zone.answer_wire_for_client(&aaaa, true).unwrap();
        assert!(
            matches!(&Packet::parse(&answer).unwrap().answers[0].rdata,RData::AAAA(aaaa) if aaaa.address==1)
        );
        let any = zone.answer_wire(&query(QTYPE::ANY, false)).unwrap();
        assert!(Packet::parse(&any).unwrap().answers.is_empty());
        zone.replace_certmesh_records_with_local_loopback(
            None,
            vec![("here".into(), "::1".parse().unwrap())],
            locals,
        );
        let lan = zone.answer_wire(&aaaa).unwrap();
        assert!(Packet::parse(&lan).unwrap().answers.is_empty());
    }

    #[test]
    fn floating_service_names_prefer_ready_and_local_without_overriding_operator() {
        let zone = DnsZone::new("internal", Kernel::new());
        let remote_healthy: IpAddr = "10.0.0.20".parse().unwrap();
        let remote_unhealthy: IpAddr = "10.0.0.21".parse().unwrap();
        let local_healthy: IpAddr = "10.0.0.10".parse().unwrap();

        zone.replace_floating_service_records(
            Some("internal"),
            vec![
                (
                    "ollama".into(),
                    vec![
                        FloatingBackend {
                            ip: remote_healthy,
                            ready: true,
                            is_local: false,
                        },
                        FloatingBackend {
                            ip: remote_unhealthy,
                            ready: false,
                            is_local: false,
                        },
                        FloatingBackend {
                            ip: local_healthy,
                            ready: true,
                            is_local: true,
                        },
                    ],
                ),
                (
                    "koi".into(),
                    vec![FloatingBackend {
                        ip: local_healthy,
                        ready: true,
                        is_local: true,
                    }],
                ),
            ],
        );

        let mut pkt = Packet::new_query(11);
        pkt.questions.push(Question::new(
            Name::new("ollama.internal").unwrap(),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        let wire1 = zone.answer_wire(&pkt.build_bytes_vec().unwrap()).unwrap();
        let ans = Packet::parse(&wire1).unwrap();
        // Unhealthy 10.0.0.21 excluded; local 10.0.0.10 ordered ahead of remote 10.0.0.20.
        assert_eq!(ans.answers.len(), 2);
        assert!(
            matches!(&ans.answers[0].rdata, RData::A(a) if Ipv4Addr::from(a.address) == Ipv4Addr::new(10, 0, 0, 10))
        );
        assert!(
            matches!(&ans.answers[1].rdata, RData::A(a) if Ipv4Addr::from(a.address) == Ipv4Addr::new(10, 0, 0, 20))
        );

        // Operator override at precedence 100 always wins over floating service records (60).
        zone.put_operator_record(&DnsRecordSpec {
            name: "ollama".into(),
            rtype: "A".into(),
            value: "10.0.0.99".into(),
            ttl_secs: 60,
        })
        .unwrap();
        let wire2 = zone.answer_wire(&pkt.build_bytes_vec().unwrap()).unwrap();
        let ans2 = Packet::parse(&wire2).unwrap();
        assert_eq!(ans2.answers.len(), 1);
        assert!(
            matches!(&ans2.answers[0].rdata, RData::A(a) if Ipv4Addr::from(a.address) == Ipv4Addr::new(10, 0, 0, 99))
        );
    }

    async fn server() -> DnsServer {
        DnsServer::bind_and_serve("127.0.0.1:0".parse().unwrap(), "internal", Kernel::new())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn oversized_udp_answers_truncate_at_negotiated_size_and_tcp_stays_complete() {
        let srv = server().await;
        let records = (1..=20)
            .map(|n| ("here".to_owned(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))))
            .collect();
        srv.zone.replace_certmesh_records(records);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for edns in [false, true] {
            let wire = query(QTYPE::TYPE(TYPE::A), edns);
            socket.send_to(&wire, srv.udp_addr).await.unwrap();
            let mut bytes = [0; 4096];
            let n = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert!(n <= if edns { 1232 } else { 512 });
            let reply = Packet::parse(&bytes[..n]).unwrap();
            assert_eq!(reply.has_flags(PacketFlag::TRUNCATION), !edns);
            if edns {
                assert_eq!(reply.answers.len(), 20);
            } else {
                let mut tcp = TcpStream::connect(srv.tcp_addr).await.unwrap();
                tcp.write_u16(wire.len() as u16).await.unwrap();
                tcp.write_all(&wire).await.unwrap();
                let len = tcp.read_u16().await.unwrap() as usize;
                tcp.read_exact(&mut bytes[..len]).await.unwrap();
                assert_eq!(Packet::parse(&bytes[..len]).unwrap().answers.len(), 20);
            }
        }
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_shutdown_reclaims_clients_stalled_mid_length() {
        let srv = server().await;
        let mut tcp = TcpStream::connect(srv.tcp_addr).await.unwrap();
        tcp.write_u8(0).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        srv.shutdown().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(500), tcp.read_u8())
                .await
                .unwrap()
                .is_err()
        );
    }
}

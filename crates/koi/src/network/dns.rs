//! Cooperative local DNS zone (`.internal` / configurable suffix) serving real
//! UDP and TCP queries with deterministic owner precedence.
//!
//! Precedence order:
//! - Operator durable records (`100`) always win collisions
//! - Certmesh verified member names (`80`)
//! - Runtime / offer derived names (`40`)

use crate::kernel::Kernel;
use crate::kernel::persist::{PersistError, StateDir};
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
pub const PRECEDENCE_OFFER: u32 = 40;
const OFFER_TTL_SECS: u32 = 30;
const MAX_DNS_UDP_BYTES: usize = 512;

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
    certmesh_suffix: Option<String>,
    /// Local machine's own FQDNs (lowercase) that answer `127.0.0.1` to local
    /// loopback DNS clients so local browsers hit the loopback Operator path on TLS.
    local_loopback_fqdns: HashSet<String>,
    offers: Vec<ZoneEntry>,
    /// Effective resolved view keyed by `(fqdn_lower, rtype)` -> winning entries.
    effective: BTreeMap<(String, String), Vec<ZoneEntry>>,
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
        let mut dir_guard = self.state_dir.lock().expect("dns state_dir lock");
        let specs = dir.load_dns_records()?;
        if !specs.is_empty() {
            let mut guard = self.state.lock().expect("dns zone lock poisoned");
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
        let dir_guard = self.state_dir.lock().expect("dns state_dir lock");
        let mut candidate = self
            .state
            .lock()
            .expect("dns zone lock poisoned")
            .operator
            .clone();
        candidate.retain(|e| !(e.fqdn == entry.fqdn && e.rtype == entry.rtype));
        candidate.push(entry);
        Self::persist_operator_entries(dir_guard.as_ref(), &candidate)?;

        let mut guard = self.state.lock().expect("dns zone lock poisoned");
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
        let dir_guard = self.state_dir.lock().expect("dns state_dir lock");
        let mut candidate = self
            .state
            .lock()
            .expect("dns zone lock poisoned")
            .operator
            .clone();
        let before = candidate.len();
        candidate.retain(|e| !(e.fqdn == fqdn && e.rtype == rtype_upper));
        if candidate.len() != before {
            Self::persist_operator_entries(dir_guard.as_ref(), &candidate)?;
            let mut guard = self.state.lock().expect("dns zone lock poisoned");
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
        let mut guard = self.state.lock().expect("dns zone lock poisoned");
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
        let mut guard = self.state.lock().expect("dns zone lock poisoned");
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

    /// Answers a raw DNS wire query packet, substituting `127.0.0.1` for this
    /// host's own Certmesh FQDNs when `client_is_loopback` is true.
    pub fn answer_wire_for_client(
        &self,
        request_bytes: &[u8],
        client_is_loopback: bool,
    ) -> Option<Vec<u8>> {
        let request = Packet::parse(request_bytes).ok()?;
        let mut reply = request.into_reply();
        reply.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);

        let Some(question) = reply.questions.first().cloned() else {
            return reply.build_bytes_vec().ok();
        };

        let qname = question
            .qname
            .to_string()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let guard = self.state.lock().expect("dns zone lock poisoned");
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
            QTYPE::ANY => Some("ANY"),
            _ => None,
        };

        let name_exists = guard.effective.keys().any(|(fqdn, _)| fqdn == &qname);

        // A name that exists exclusively for a local listener must not
        // redirect a LAN client to its own loopback interface.
        let local_only = !client_is_loopback
            && guard.local_loopback_fqdns.contains(&qname)
            && guard
                .certmesh
                .iter()
                .any(|entry| entry.fqdn == qname && entry.value == "127.0.0.1");
        if !name_exists || local_only {
            *reply.rcode_mut() = RCODE::NameError;
            return reply.build_bytes_vec().ok();
        }

        let loopback_override = client_is_loopback && guard.local_loopback_fqdns.contains(&qname);

        if let Some(wt) = want_type {
            let matching: Vec<&ZoneEntry> = guard
                .effective
                .iter()
                .filter(|((fqdn, rtype), _)| fqdn == &qname && (wt == "ANY" || rtype == wt))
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
                if loopback_override && entry.rtype == "A" {
                    let mut local_entry = entry.clone();
                    local_entry.value = Ipv4Addr::LOCALHOST.to_string();
                    if let Some(rr) = entry_to_rr(&local_entry) {
                        reply.answers.push(rr);
                    }
                } else if let Some(rr) = entry_to_rr(entry) {
                    reply.answers.push(rr);
                }
            }
        }

        reply.build_bytes_vec().ok()
    }

    fn recompute_locked(&self, guard: &mut ZoneState) {
        let mut by_key: BTreeMap<(String, String), Vec<ZoneEntry>> = BTreeMap::new();

        for entry in guard
            .operator
            .iter()
            .chain(guard.certmesh.iter())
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
            let mut buf = [0u8; MAX_DNS_UDP_BYTES];
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = udp_rx.wait_for(|v| *v).await; } => break,
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { continue; };
                        if let Some(reply) = udp_zone.answer_wire_for_client(&buf[..n], peer.ip().is_loopback()) {
                            let _ = udp.send_to(&reply, peer).await;
                        }
                    }
                }
            }
        });

        // 3. TCP query loop (RFC 1035 2-byte length prefix).
        let tcp_zone = Arc::clone(&zone);
        let mut tcp_rx = rx;
        let tcp_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = tcp_rx.wait_for(|v| *v) => break,
                    res = tcp.accept() => {
                        let Ok((mut stream, peer)) = res else { continue; };
                        let z = Arc::clone(&tcp_zone);
                        let is_loopback = peer.ip().is_loopback();
                        tokio::spawn(async move {
                            let mut len_buf = [0u8; 2];
                            if stream.read_exact(&mut len_buf).await.is_err() {
                                return;
                            }
                            let len = u16::from_be_bytes(len_buf) as usize;
                            if len == 0 || len > 4096 {
                                return;
                            }
                            let mut msg = vec![0u8; len];
                            if stream.read_exact(&mut msg).await.is_err() {
                                return;
                            }
                            if let Some(reply) = z.answer_wire_for_client(&msg, is_loopback)
                                && let Ok(reply_len) = u16::try_from(reply.len())
                            {
                                let _ = stream.write_all(&reply_len.to_be_bytes()).await;
                                let _ = stream.write_all(&reply).await;
                            }
                        });
                    }
                }
            }
        });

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

//! Pure sans-I/O DNS-SD / mDNS cache + real multicast/loopback engine.
//!
//! - `MdnsCache` parses real RFC 6762/6763 wire packets (`PTR`, `SRV`, `TXT`,
//!   `A`, `AAAA`), matches goodbyes and gives shared PTRs a one-second grace period, expires
//!   entries deterministically by injected clock, and projects both raw
//!   `MdnsRecordRow`s and `origin = "mdns"` `OfferSpec`s into `Kernel`.
//! - `MdnsEngine` owns the UDP socket, listens passively, supports bounded
//!   active browse queries, and reconciles `kernel.watch_published_offers()`
//!   into live mDNS announcements + clean `TTL = 0` goodbyes on withdrawal or
//!   shutdown.

use crate::kernel::Kernel;
pub use crate::kernel::discovery::MDNS_OWNER;
use crate::kernel::discovery::{
    KOI_DOOR_SERVICE_TYPE, KOI_MCP_SERVICE_TYPE, KOI_ROUTE_SERVICE_TYPE, announce_on_lan,
};
use crate::kernel::grant::CallerContext;
use crate::kernel::lan::{Link, usable_address};
use crate::kernel::sync::MutexRecoverExt;
use futures_util::StreamExt;
use koi_wire::{
    Coverage, ExposurePolicy, Lifetime, Locality, MdnsRecordRow, OfferRow, OfferSpec,
    ReadinessMode, ReplaceOffersRequest,
};
use simple_dns::rdata::{A, AAAA, PTR, RData, SRV, TXT};
use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, ResourceRecord, TYPE};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub(super) fn unavailable(kernel: &Kernel, reason: &str) {
    if let Err(error) = kernel.replace_observation(
        &CallerContext::local_operator(),
        ReplaceOffersRequest {
            owner: MDNS_OWNER.into(),
            offers: vec![],
        },
        Coverage::Unavailable {
            reason: reason.into(),
        },
    ) {
        tracing::warn!(%error,"failed to invalidate mDNS inventory");
    }
    kernel.store().mdns_records.publish_if_changed(
        Vec::new(),
        Coverage::Unavailable {
            reason: reason.to_owned(),
        },
        kernel.store().global_rev_counter(),
    );
}

/// RFC 6762 §5.2 exponential startup PTR browse schedule (`0s`, `+1s` -> `1s`, `+2s` -> `3s`).
pub const MDNS_STARTUP_BROWSE_DELAYS: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_secs(1),
    Duration::from_secs(2),
];

/// Core Koi DNS-SD service types queried on startup and interface recovery.
pub const MDNS_STARTUP_BROWSE_SERVICES: [&str; 3] = [
    KOI_DOOR_SERVICE_TYPE,
    KOI_ROUTE_SERVICE_TYPE,
    KOI_MCP_SERVICE_TYPE,
];

/// Owns multicast membership across startup retries and interface changes.
pub struct MdnsSupervisor {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl MdnsSupervisor {
    pub(super) async fn start<F, Fut>(kernel: Arc<Kernel>, mut bind: F) -> Self
    where
        F: FnMut(Arc<Kernel>) -> Fut + Send + 'static,
        Fut: Future<Output = std::io::Result<MdnsEngine>> + Send,
    {
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let mut lan = kernel.lan();
        let _ = lan.borrow_and_update();
        let mut attempt = bind(kernel.clone()).await;
        if let Err(err) = &attempt {
            unavailable(&kernel, "mDNS multicast unavailable, retrying");
            tracing::warn!(error = %err, "mDNS join failed, retrying in background");
        }
        let task = tokio::spawn(async move {
            let mut delay = Duration::from_secs(1);
            loop {
                match attempt {
                    Ok(engine) => {
                        delay = Duration::from_secs(1);
                        let mut shutdown = false;
                        let mut lan_changed = false;
                        // RFC 6762 §5.2 exponential startup querying (0s, 1s, 3s) so
                        // restarting peers converge quickly even across single-packet loss.
                        for wait in MDNS_STARTUP_BROWSE_DELAYS {
                            if !wait.is_zero() {
                                tokio::select! {
                                    biased;
                                    _ = &mut stopped => { shutdown = true; break; }
                                    res = lan.changed() => {
                                        shutdown = res.is_err();
                                        lan_changed = true;
                                        break;
                                    }
                                    _ = tokio::time::sleep(wait) => {}
                                }
                            }
                            for service in MDNS_STARTUP_BROWSE_SERVICES {
                                if let Err(err) = engine.browse(service).await {
                                    tracing::debug!(error = %err, service, "mDNS browse failed");
                                }
                            }
                        }
                        if !shutdown && !lan_changed {
                            shutdown = tokio::select! {
                                biased;
                                _ = &mut stopped => true,
                                res = lan.changed() => res.is_err(),
                            };
                        }
                        engine.shutdown().await;
                        if shutdown {
                            return;
                        }
                        // The old receive loop can no longer republish stale
                        // data. Withdraw only its observations, preserving
                        // locally owned offers for the next announcement.
                        unavailable(&kernel, "mDNS interfaces changed, rejoining");
                    }
                    Err(_) => {
                        tokio::select! {
                            biased;
                            _ = &mut stopped => return,
                            res = lan.changed() => {
                                if res.is_err() { return; }
                                delay = Duration::from_secs(1);
                            }
                            _ = tokio::time::sleep(delay) => {
                                delay = (delay * 2).min(Duration::from_secs(30));
                            }
                        }
                    }
                }
                let _ = lan.borrow_and_update();
                attempt = bind(kernel.clone()).await;
                if attempt.is_ok() {
                    tracing::info!("mDNS discovery recovered");
                }
            }
        });
        Self { stop, task }
    }

    pub async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

pub const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const MDNS_ANNOUNCE_TTL_SECS: u32 = 120;
#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedInstance {
    interface: String,
    service_type: String,
    instance: String,
    host: String,
    port: u16,
    ttl_secs: u32,
    expires_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedHostAddr {
    address: IpAddr,
    expires_at_ms: u64,
}

const MAX_INSTANCES: usize = 2048;
const MAX_HOSTS: usize = 1024;

// Keep eviction deterministic for equal TTLs. Only a new key at capacity
// needs a scan, and no stale expiry index can grow on repeated refreshes.
fn insert_bounded<K: Ord + Clone, V>(
    map: &mut BTreeMap<K, V>,
    key: K,
    value: V,
    limit: usize,
    expiry: impl Fn(&V) -> u64,
) {
    if map.len() >= limit
        && !map.contains_key(&key)
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| expiry(v))
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
    map.insert(key, value);
}

/// Pure sans-I/O RFC 6762 / RFC 6763 DNS-SD observation cache.
#[derive(Default)]
pub struct MdnsCache {
    link: Option<Link>,
    /// Keyed by `(interface, fq_instance_lower)`.
    instances: BTreeMap<(String, String), CachedInstance>,
    /// Keyed by `(interface, host_lower)`.
    hosts: BTreeMap<(String, String), CachedHostAddr>,
}

impl MdnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingests one raw DNS-SD wire packet and returns `true` if cache state changed.
    pub fn ingest_packet(&mut self, interface: &str, bytes: &[u8], now_ms: u64) -> bool {
        let Ok(packet) = Packet::parse(bytes) else {
            return false;
        };
        let mut changed = false;

        // A legacy peer can announce a loopback upstream and a LAN front door
        // with the same target. Neither may borrow the other's address.
        // An old SRV goodbye can include the same address still in use by
        // the replacement. Keep that address through the PTR grace period.
        let stale_hosts: std::collections::HashSet<_> = packet
            .answers
            .iter()
            .chain(&packet.additional_records)
            .filter_map(|rr| {
                let RData::SRV(srv) = &rr.rdata else {
                    return None;
                };
                if rr.ttl != 0 {
                    return None;
                }
                let key = (
                    interface.to_owned(),
                    rr.name
                        .to_string()
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                );
                let cached = self.instances.get(&key)?;
                let host = srv
                    .target
                    .to_string()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                (cached.host == host && cached.port != srv.port).then_some(host)
            })
            .collect();
        let mut targets = BTreeMap::new();
        for rr in packet
            .answers
            .iter()
            .chain(packet.additional_records.iter())
        {
            let address = match &rr.rdata {
                RData::A(a) => IpAddr::V4(Ipv4Addr::from(a.address)),
                RData::AAAA(a) => IpAddr::V6(std::net::Ipv6Addr::from(a.address)),
                _ => continue,
            };
            let host_lower = rr
                .name
                .to_string()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let usable = usable_address(address)
                && match (self.link.as_ref(), address.to_canonical()) {
                    (Some(link), IpAddr::V4(ip)) => link.on_link(ip),
                    _ => true,
                };
            if rr.ttl > 0 {
                *targets.entry(host_lower.clone()).or_insert(false) |= usable;
            }
            if !usable {
                continue;
            }
            let key = (interface.to_owned(), host_lower);
            if rr.ttl == 0 {
                // A delayed goodbye for the old address cannot evict its replacement.
                if !stale_hosts.contains(&key.1)
                    && self.hosts.get(&key).is_some_and(|h| h.address == address)
                {
                    self.hosts.remove(&key);
                    changed = true;
                }
                continue;
            }
            if address.is_ipv6()
                && self
                    .hosts
                    .get(&key)
                    .is_some_and(|h| h.address.is_ipv4() && h.expires_at_ms > now_ms)
            {
                continue;
            }
            let entry = CachedHostAddr {
                address,
                expires_at_ms: now_ms.saturating_add(u64::from(rr.ttl.min(4500)) * 1000),
            };
            if self.hosts.get(&key) != Some(&entry) {
                insert_bounded(&mut self.hosts, key, entry, MAX_HOSTS, |h| h.expires_at_ms);
                changed = true;
            }
        }

        // Next process SRV records (instance -> host + port) and PTR goodbyes.
        for rr in packet
            .answers
            .iter()
            .chain(packet.additional_records.iter())
        {
            match &rr.rdata {
                RData::SRV(srv) => {
                    let fq_instance = rr.name.to_string().trim_end_matches('.').to_owned();
                    let fq_lower = fq_instance.to_ascii_lowercase();
                    let key = (interface.to_owned(), fq_lower);
                    if rr.ttl == 0 {
                        let host = srv.target.to_string();
                        if self.instances.get(&key).is_some_and(|old| {
                            old.port == srv.port
                                && old.host.eq_ignore_ascii_case(host.trim_end_matches('.'))
                        }) {
                            changed |= self.instances.remove(&key).is_some();
                        }
                    } else {
                        let (instance, service_type) = split_instance_and_type(&fq_instance);
                        let host = srv
                            .target
                            .to_string()
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        if targets.get(&host) == Some(&false) {
                            continue;
                        }
                        let entry = CachedInstance {
                            interface: interface.to_owned(),
                            service_type,
                            instance,
                            host,
                            port: srv.port,
                            ttl_secs: rr.ttl.min(4500),
                            expires_at_ms: now_ms
                                .saturating_add(u64::from(rr.ttl.min(4500)) * 1000),
                        };
                        if self.instances.get(&key) != Some(&entry) {
                            insert_bounded(&mut self.instances, key, entry, MAX_INSTANCES, |s| {
                                s.expires_at_ms
                            });
                            changed = true;
                        }
                    }
                }
                RData::PTR(ptr) if rr.ttl == 0 => {
                    let fq_lower = ptr.0.to_string().trim_end_matches('.').to_ascii_lowercase();
                    let key = (interface.to_owned(), fq_lower);
                    if let Some(entry) = self.instances.get_mut(&key) {
                        let end = entry.expires_at_ms.min(now_ms.saturating_add(1000));
                        changed |= end != entry.expires_at_ms;
                        entry.expires_at_ms = end;
                    }
                }
                _ => {}
            }
        }

        changed
    }

    pub fn next_expiry(&self) -> Option<u64> {
        self.instances
            .values()
            .map(|v| v.expires_at_ms)
            .chain(self.hosts.values().map(|v| v.expires_at_ms))
            .min()
    }

    /// Evicts expired records deterministically at `now_ms`.
    pub fn expire(&mut self, now_ms: u64) -> bool {
        let before_i = self.instances.len();
        let before_h = self.hosts.len();
        self.instances.retain(|_, v| v.expires_at_ms > now_ms);
        self.hosts.retain(|_, v| v.expires_at_ms > now_ms);
        self.instances.len() != before_i || self.hosts.len() != before_h
    }

    /// Projects raw `MdnsRecordRow`s and corresponding `origin = "mdns"` `OfferSpec`s.
    pub fn project(&self) -> (Vec<MdnsRecordRow>, Vec<OfferSpec>) {
        let mut mdns_rows = Vec::new();
        let mut offers = Vec::new();

        for ((iface, fq_lower), inst) in &self.instances {
            if inst.port == 0
                || inst.instance.is_empty()
                || inst.host.is_empty()
                || inst.service_type.is_empty()
            {
                continue;
            }
            let record_id = format!(
                "{}:{}",
                koi_wire::id_segment(iface),
                koi_wire::id_segment(fq_lower)
            );
            let addr = self
                .hosts
                .get(&(iface.clone(), inst.host.clone()))
                .map(|h| h.address);
            let addr_str = addr.map(|ip| ip.to_string()).unwrap_or_default();

            mdns_rows.push(MdnsRecordRow {
                record_id: record_id.clone(),
                interface: iface.clone(),
                service_type: inst.service_type.clone(),
                instance: inst.instance.clone(),
                host: inst.host.clone(),
                address: addr_str.clone(),
                port: inst.port,
                network_scope: "lan".into(),
                ttl_secs: inst.ttl_secs,
            });

            if let Some(ip) = addr {
                offers.push(OfferSpec {
                    stable_id: record_id,
                    generation: format!("{ip}:{}", inst.port),
                    service_name: inst.instance.clone(),
                    kind: strip_local_suffix(&inst.service_type),
                    host: inst.host.clone(),
                    address: addr_str,
                    port: inst.port,
                    locality: if ip.is_loopback() {
                        Locality::Loopback
                    } else {
                        Locality::Lan
                    },
                    network_scope: "lan".into(),
                    scheme: String::new(),
                    project: String::new(),
                    exposure: ExposurePolicy::LocalOnly,
                    lifetime: Lifetime::Session,
                    lease_ttl_ms: None,
                    readiness: ReadinessMode::Declared,
                    origin: MDNS_OWNER.to_owned(),
                });
            }
        }

        mdns_rows.sort_by(|a, b| a.record_id.cmp(&b.record_id));
        (mdns_rows, offers)
    }
}

/// Builds a standard RFC 6762/6763 DNS-SD announcement (or `ttl = 0` goodbye)
/// packet for a published offer.
pub fn build_announcement_packet(offer: &OfferRow, ttl_secs: u32) -> Option<Vec<u8>> {
    announcement_packet(offer, ttl_secs, true)
}

fn announcement_packet(offer: &OfferRow, ttl_secs: u32, include_address: bool) -> Option<Vec<u8>> {
    let ip: IpAddr = offer.address.parse().ok()?;
    let service_type = ensure_local_suffix(&offer.kind);
    let fq_instance = format!("{}.{}", offer.service_name, service_type);
    let host_fqdn = ensure_local_suffix(if offer.host.is_empty() {
        "koi-host"
    } else {
        &offer.host
    });

    let type_name = Name::new(&service_type).ok()?.into_owned();
    let inst_name = Name::new(&fq_instance).ok()?.into_owned();
    let host_name = Name::new(&host_fqdn).ok()?.into_owned();

    let mut packet = Packet::new_reply(0);
    packet.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);

    packet.answers.push(ResourceRecord::new(
        type_name,
        CLASS::IN,
        ttl_secs,
        RData::PTR(PTR(inst_name.clone())),
    ));
    packet.answers.push(ResourceRecord::new(
        inst_name.clone(),
        CLASS::IN,
        ttl_secs,
        RData::SRV(SRV {
            priority: 0,
            weight: 0,
            port: offer.port,
            target: host_name.clone(),
        }),
    ));

    let id_txt = format!("koi.id={}", offer.stable_id);
    let mut txt = TXT::new();
    let _ = txt.add_string(&id_txt);
    packet.answers.push(ResourceRecord::new(
        inst_name,
        CLASS::IN,
        ttl_secs,
        RData::TXT(txt.into_owned()),
    ));

    // The OS and other services can still own the as-is SRV target.
    if !include_address
        || (ttl_secs == 0
            && offer.owner == crate::kernel::grant::DIRECT_OWNER
            && offer.stable_id.starts_with("as-is:"))
    {
        return packet.build_bytes_vec().ok();
    }
    let addr_rdata = match ip {
        IpAddr::V4(v4) => RData::A(A {
            address: u32::from(v4),
        }),
        IpAddr::V6(v6) => RData::AAAA(AAAA {
            address: u128::from(v6),
        }),
    };
    packet.additional_records.push(
        ResourceRecord::new(host_name, CLASS::IN, ttl_secs, addr_rdata)
            .with_cache_flush(offer.owner == crate::kernel::grant::DIRECT_OWNER),
    );

    packet.build_bytes_vec().ok()
}

/// Builds an RFC 6762 PTR browse query packet for `service_type` (e.g. `_http._tcp`).
pub fn build_browse_query(service_type: &str) -> Option<Vec<u8>> {
    let fq_type = ensure_local_suffix(service_type);
    let name = Name::new(&fq_type).ok()?.into_owned();
    let mut packet = Packet::new_query(0);
    packet.questions.push(Question::new(
        name,
        QTYPE::TYPE(TYPE::PTR),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    packet.build_bytes_vec().ok()
}

#[derive(Default)]
struct Publications {
    offers: BTreeMap<String, (OfferRow, tokio::time::Instant)>,
}

impl Publications {
    // Browsers ask for the address directly, without a preceding DNS-SD browse.
    // Only answer for names Koi itself owns on this link. A workload may supply
    // arbitrary DNS-SD metadata and must not thereby claim host names.
    fn address_answers(
        &self,
        query: &Packet<'_>,
        peer: SocketAddr,
        multicast: SocketAddr,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        let legacy = peer.port() != 5353;
        let mut replies = Vec::new();
        for question in query.questions.iter().take(32) {
            if !matches!(question.qclass, QCLASS::CLASS(CLASS::IN) | QCLASS::ANY)
                || !matches!(question.qtype, QTYPE::TYPE(TYPE::A) | QTYPE::ANY)
            {
                continue;
            }
            let name = question.qname.to_string();
            let Some((offer, _)) = self.offers.values().find(|(o, _)| {
                o.owner == crate::kernel::grant::DIRECT_OWNER
                    && o.host.eq_ignore_ascii_case(name.trim_end_matches('.'))
            }) else {
                continue;
            };
            let Ok(ip) = offer.address.parse::<Ipv4Addr>() else {
                continue;
            };
            let mut answer = Packet::new_reply(if legacy { query.id() } else { 0 });
            answer.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
            if legacy {
                answer.questions.push(question.clone());
            }
            answer.answers.push(
                ResourceRecord::new(
                    question.qname.clone(),
                    CLASS::IN,
                    if legacy { 10 } else { 30 },
                    RData::A(A {
                        address: u32::from(ip),
                    }),
                )
                .with_cache_flush(!legacy),
            );
            if let Ok(bytes) = answer.build_bytes_vec() {
                let to = if legacy || question.unicast_response {
                    peer
                } else {
                    multicast
                };
                replies.push((to, bytes));
            }
        }
        replies
    }

    fn reconcile(&mut self, active: &BTreeMap<String, OfferRow>) {
        self.offers.retain(|id, _| active.contains_key(id));
        for (id, offer) in active {
            if self
                .offers
                .get(id)
                .is_none_or(|(current, _)| current != offer)
            {
                self.offers
                    .insert(id.clone(), (offer.clone(), tokio::time::Instant::now()));
            }
        }
    }

    fn due(&mut self, kinds: Option<&BTreeSet<String>>) -> Vec<OfferRow> {
        let now = tokio::time::Instant::now();
        self.offers
            .values_mut()
            .filter_map(|(offer, sent)| {
                if now.duration_since(*sent) < Duration::from_secs(1)
                    || kinds.is_some_and(|q| {
                        !q.contains(&ensure_local_suffix(&offer.kind).to_ascii_lowercase())
                    })
                {
                    return None;
                }
                *sent = now;
                Some(offer.clone())
            })
            .collect()
    }
}

/// Running mDNS engine supporting both standard multicast (`224.0.0.251:5353`)
/// and deterministic loopback peer sockets for isolated testing.
pub struct MdnsEngine {
    pub local_addr: SocketAddr,
    target_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    shutdown: Option<watch::Sender<bool>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl MdnsEngine {
    /// Join and transmit on the same link. Never let the OS silently choose
    /// another adapter if selection, membership or transmit pinning fails.
    pub async fn start_multicast(kernel: Arc<Kernel>) -> std::io::Result<Self> {
        let link = kernel
            .lan()
            .borrow()
            .clone()
            .ok_or(std::io::ErrorKind::AddrNotAvailable)?;
        let udp = Self::bind_multicast(link.ip, MDNS_PORT)?;
        let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));
        Self::start_with_socket(udp, target, link.name.clone(), Some(link), kernel)
    }

    fn bind_multicast(ip: Ipv4Addr, port: u16) -> std::io::Result<UdpSocket> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        // FreeBSD requires SO_REUSEPORT on every cooperating wildcard
        // listener. Use ordinary port sharing, never load-balanced delivery.
        #[cfg(target_os = "freebsd")]
        sock.set_reuse_port(true)?;
        sock.set_nonblocking(true)?;
        sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;

        // Linux otherwise delivers traffic for memberships of other processes too.
        #[cfg(target_os = "linux")]
        sock.set_multicast_all_v4(false)?;
        sock.join_multicast_v4(&MDNS_MULTICAST_V4, &ip)?;
        sock.set_multicast_if_v4(&ip)?;
        sock.set_multicast_loop_v4(true)?;

        UdpSocket::from_std(sock.into())
    }

    /// Starts an mDNS engine on an explicit UDP socket & peer target (ideal for
    /// deterministic loopback tests that never touch the LAN).
    pub async fn start_loopback(
        bind_addr: SocketAddr,
        target_addr: SocketAddr,
        interface_label: impl Into<String>,
        kernel: Arc<Kernel>,
    ) -> std::io::Result<Self> {
        let udp = UdpSocket::bind(bind_addr).await?;
        Self::start_with_socket(udp, target_addr, interface_label.into(), None, kernel)
    }

    fn start_with_socket(
        udp: UdpSocket,
        target_addr: SocketAddr,
        interface_label: String,
        link: Option<Link>,
        kernel: Arc<Kernel>,
    ) -> std::io::Result<Self> {
        let local_addr = udp.local_addr()?;
        // Publish before the receiver starts so a fast reply cannot be erased.
        replace_learned_offers(&kernel, vec![]);
        kernel.store().mdns_records.publish_if_changed(
            Vec::new(),
            Coverage::Available,
            kernel.store().global_rev_counter(),
        );
        let socket = Arc::new(udp);
        let published = Arc::new(Mutex::new(Publications::default()));
        let (tx, rx) = watch::channel(false);

        // 1. Passive receive loop + response to incoming PTR queries for our own offers.
        let recv_sock = Arc::clone(&socket);
        let recv_pub = Arc::clone(&published);
        let recv_kernel = Arc::clone(&kernel);
        let mut recv_rx = rx.clone();
        let recv_link = link.clone();
        let recv_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let mut cache = MdnsCache {
                link: recv_link,
                ..Default::default()
            };
            let mut clock = recv_kernel.clock_changes();
            let mut next_expiry = None;
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = recv_rx.wait_for(|v| *v).await; } => break,
                    _ = clock.next()=>continue,
                    _ = recv_kernel.sleep_until_ms(next_expiry) => {
                        let changed=cache.expire(recv_kernel.elapsed_ms());
                        next_expiry=cache.next_expiry();
                        if changed {
                            let (rows, offers) = cache.project();
                            sync_cache_to_kernel(&recv_kernel, rows, offers);
                        }
                    }
                    res = recv_sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else {tokio::time::sleep(super::limited::ERROR_BACKOFF).await;continue;};
                        if let Some(link) = &cache.link
                            && !matches!(peer.ip(), IpAddr::V4(ip) if link.on_link(ip)) {
                            recv_kernel.metrics().inc_mdns_dropped();
                            continue;
                        }
                        let bytes = &buf[..n];

                        // Answer matching PTR browse queries for our published offers.
                        if let Ok(pkt) = Packet::parse(bytes)
                            && !pkt.has_flags(PacketFlag::RESPONSE)
                        {
                            let replies=recv_pub.lock_or_recover().address_answers(&pkt,peer,target_addr);
                            for (to,reply) in replies{let _=recv_sock.send_to(&reply,to).await;}
                            let kinds:BTreeSet<_>=pkt.questions.iter().filter(|q|q.qtype==QTYPE::TYPE(TYPE::PTR)
                                && q.qclass==QCLASS::CLASS(CLASS::IN))
                                .map(|q|q.qname.to_string().trim_end_matches('.').to_ascii_lowercase()).collect();
                            if !kinds.is_empty(){
                                let due=recv_pub.lock_or_recover().due(Some(&kinds));
                                for offer in due {
                                    if let Some(reply)=build_announcement_packet(&offer,MDNS_ANNOUNCE_TTL_SECS){
                                        let _=recv_sock.send_to(&reply,target_addr).await;
                                    }
                                }
                            }
                        }

                        // Ingest any response records into our cache.
                        let now_ms = recv_kernel.elapsed_ms();
                        if cache.ingest_packet(&interface_label, bytes, now_ms) {
                            next_expiry=cache.next_expiry();
                            let (mdns_rows, offers) = cache.project();
                            sync_cache_to_kernel(&recv_kernel, mdns_rows, offers);
                        }
                    }
                }
            }
        });

        // 2. Standing LinqR watch reconciling published offers into live announcements & goodbyes.
        let ann_sock = Arc::clone(&socket);
        let ann_pub = Arc::clone(&published);
        let ann_kernel = Arc::clone(&kernel);
        let mut ann_rx = rx;
        let ann_task = tokio::spawn(async move {
            let mut demand = ann_kernel.watch_published_offers();
            let mut active: BTreeMap<String, OfferRow> = BTreeMap::new();
            let mut refresh = tokio::time::interval(std::time::Duration::from_secs(
                u64::from(MDNS_ANNOUNCE_TTL_SECS / 2).max(15),
            ));
            refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = async { let _ = ann_rx.wait_for(|v| *v).await; } => break,
                    _ = refresh.tick() => {
                        let due=ann_pub.lock_or_recover().due(None);
                        for offer in due {
                            if let Some(pkt) = build_announcement_packet(&offer, MDNS_ANNOUNCE_TTL_SECS) {
                                let _ = ann_sock.send_to(&pkt, target_addr).await;
                            }
                        }
                    }
                    maybe_offers = demand.next() => {
                        let Some(offers) = maybe_offers else { break; };
                        let next_map: BTreeMap<String, OfferRow> = offers
                            .into_iter()
                            .filter(announce_on_lan)
                            // Retained offers can still contain the old address on rejoin.
                            .filter(|o| link.as_ref().is_none_or(|l| l.matches(&o.address)))
                            .map(|o| (o.offer_id.clone(), o))
                            .collect();

                        ann_pub.lock_or_recover().reconcile(&next_map);
                        // Send TTL=0 goodbye for withdrawn or replaced offers.
                        for (id, prev) in &active {
                            if next_map.get(id) != Some(prev)
                                && let Some(bye) = withdrawal_packet(prev, &next_map)
                            {
                                let _ = ann_sock.send_to(&bye, target_addr).await;
                            }
                        }

                        // Announce newly added or updated offers.
                        for (id, next) in &next_map {
                            if active.get(id) != Some(next)
                                && let Some(pkt) = build_announcement_packet(next, MDNS_ANNOUNCE_TTL_SECS)
                            {
                                let _ = ann_sock.send_to(&pkt, target_addr).await;
                            }
                        }

                        active = next_map;
                    }
                }
            }

            // Send clean TTL=0 goodbyes for all owned announcements on shutdown.
            for offer in active.values() {
                if let Some(bye) = build_announcement_packet(offer, 0) {
                    let _ = ann_sock.send_to(&bye, target_addr).await;
                }
            }
        });

        Ok(Self {
            local_addr,
            target_addr,
            socket,
            shutdown: Some(tx),
            tasks: vec![recv_task, ann_task],
        })
    }

    /// Sends one bounded active browse query for `service_type` (e.g. `_http._tcp`).
    pub async fn browse(&self, service_type: &str) -> std::io::Result<()> {
        if let Some(pkt) = build_browse_query(service_type) {
            self.socket.send_to(&pkt, self.target_addr).await?;
        }
        Ok(())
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

fn withdrawal_packet(prev: &OfferRow, remaining: &BTreeMap<String, OfferRow>) -> Option<Vec<u8>> {
    // Withdrawing one route must not withdraw the A/AAAA shared by its siblings.
    let shared = remaining.values().any(|next| {
        next.address == prev.address
            && ensure_local_suffix(&next.host) == ensure_local_suffix(&prev.host)
    });
    announcement_packet(prev, 0, !shared)
}

fn sync_cache_to_kernel(kernel: &Kernel, mdns_rows: Vec<MdnsRecordRow>, offers: Vec<OfferSpec>) {
    kernel.store().mdns_records.publish_if_changed(
        mdns_rows,
        Coverage::Available,
        kernel.store().global_rev_counter(),
    );
    replace_learned_offers(kernel, offers);
}

fn replace_learned_offers(kernel: &Kernel, offers: Vec<OfferSpec>) {
    if let Err(error) = kernel.replace_offers(
        &CallerContext::local_operator(),
        ReplaceOffersRequest {
            owner: MDNS_OWNER.to_owned(),
            offers,
        },
    ) {
        tracing::warn!(%error,"failed to publish learned mDNS offers");
        if let Err(err) = kernel.set_owner_coverage(
            &CallerContext::local_operator(),
            koi_wire::OwnerCoverageUpdate {
                owner: MDNS_OWNER.into(),
                coverage: Coverage::Unavailable {
                    reason: error.to_string(),
                },
            },
        ) {
            tracing::warn!(%err,"could not invalidate learned mDNS offers");
        }
    }
}

fn ensure_local_suffix(name: &str) -> String {
    let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.ends_with(".local") {
        trimmed
    } else {
        format!("{trimmed}.local")
    }
}

fn strip_local_suffix(name: &str) -> String {
    name.trim()
        .trim_end_matches('.')
        .strip_suffix(".local")
        .unwrap_or(name.trim().trim_end_matches('.'))
        .to_owned()
}

fn split_instance_and_type(fq: &str) -> (String, String) {
    // Standard DNS-SD: "<instance>._http._tcp.local"
    if let Some(idx) = fq.find("._") {
        (fq[..idx].to_owned(), fq[idx + 1..].to_ascii_lowercase())
    } else {
        (fq.to_owned(), String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "freebsd")]
    #[tokio::test]
    async fn multicast_copies_reach_both_listeners_after_either_restarts() {
        // Use the production wildcard bind on an ephemeral port, confined to lo0.
        let mut first = MdnsEngine::bind_multicast(Ipv4Addr::LOCALHOST, 0).unwrap();
        let port = first.local_addr().unwrap().port();
        let target = SocketAddrV4::new(MDNS_MULTICAST_V4, port);
        let query = build_browse_query("_koi-test._tcp").unwrap();

        // Keep the newer listener running as the older one leaves and rejoins.
        for _ in 0..3 {
            let second = MdnsEngine::bind_multicast(Ipv4Addr::LOCALHOST, port).unwrap();
            first.set_multicast_ttl_v4(0).unwrap();
            first.send_to(&query, target).await.unwrap();
            for listener in [&first, &second] {
                let mut buf = [0; 512];
                let (n, peer) =
                    tokio::time::timeout(Duration::from_secs(2), listener.recv_from(&mut buf))
                        .await
                        .expect("missing multicast copy")
                        .unwrap();
                assert!(peer.ip().is_loopback());
                assert_eq!(&buf[..n], query);
            }
            first = second;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn late_lan_retries_browse_and_replay_existing_routes() {
        let kernel = Kernel::new();
        let (_tx, rx) = watch::channel(Some(Link::test_link()));
        kernel.inject_lan(rx);
        let observer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = observer.local_addr().unwrap();
        let mut attempts = 0;
        let supervisor = MdnsSupervisor::start(kernel.clone(), move |k| {
            attempts += 1;
            async move {
                if attempts < 3 {
                    return Err(std::io::ErrorKind::AddrNotAvailable.into());
                }
                let socket = UdpSocket::bind("127.0.0.1:0").await?;
                MdnsEngine::start_with_socket(
                    socket,
                    addr,
                    "eth0".into(),
                    Some(Link::test_link()),
                    k,
                )
            }
        })
        .await;
        let records = &kernel.store().mdns_records;
        let failed = records.snapshot();
        assert!(matches!(failed.coverage, Coverage::Unavailable { .. }));
        kernel
            .replace_offers(
                &CallerContext::local_operator(),
                ReplaceOffersRequest {
                    owner: "koi-routes".into(),
                    offers: ["192.0.2.5", "192.0.2.4", "172.17.0.1"]
                        .into_iter()
                        .map(|ip| OfferSpec {
                            stable_id: format!("route:sample--peer:{ip}"),
                            generation: "g1".into(),
                            service_name: "sample--peer".into(),
                            kind: "_koi-route._tcp".into(),
                            host: "peer".into(),
                            address: ip.into(),
                            port: 443,
                            locality: Locality::Lan,
                            network_scope: "lan".into(),
                            scheme: "https".into(),
                            project: String::new(),
                            exposure: ExposurePolicy::LanDiscoverable,
                            lifetime: Lifetime::Session,
                            lease_ttl_ms: None,
                            readiness: ReadinessMode::Declared,
                            origin: "koi-routes".into(),
                        })
                        .collect(),
                },
            )
            .unwrap();
        for seconds in [1, 2] {
            tokio::task::yield_now().await;
            assert_eq!(records.snapshot().revision, failed.revision);
            tokio::time::advance(Duration::from_secs(seconds)).await;
        }
        tokio::task::yield_now().await;
        assert_eq!(records.snapshot().coverage, Coverage::Available);
        tokio::time::resume();
        let mut buf = [0; 4096];
        let mut browsed = std::collections::BTreeSet::new();
        let mut cache = MdnsCache::new();
        for _ in 0..4 {
            let n = tokio::time::timeout(Duration::from_secs(2), observer.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            for q in Packet::parse(&buf[..n]).unwrap().questions {
                browsed.insert(q.qname.to_string().trim_end_matches('.').to_owned());
            }
            cache.ingest_packet("test", &buf[..n], 0);
        }
        assert_eq!(
            browsed,
            [
                "_koi-door._tcp.local",
                "_koi-route._tcp.local",
                "_mcp._tcp.local"
            ]
            .map(String::from)
            .into()
        );
        assert_eq!(cache.project().0[0].instance, "sample--peer");
        assert_eq!(cache.project().1[0].address, "192.0.2.5");
        supervisor.shutdown().await;
        let n = tokio::time::timeout(Duration::from_secs(2), observer.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        cache.ingest_packet("test", &buf[..n], 1);
        assert!(cache.project().0.is_empty());
    }

    #[tokio::test]
    async fn interface_replacement_retires_old_records_and_rebinds() {
        tokio::time::timeout(Duration::from_secs(15), test_replacement())
            .await
            .expect("rejoin deadline");
    }

    async fn test_replacement() {
        let kernel = Kernel::new();
        let (change, rx) = watch::channel(Some(Link::test_link()));
        kernel.inject_lan(rx);
        let observer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = observer.local_addr().unwrap();
        let (events, mut attempts) = tokio::sync::mpsc::unbounded_channel();
        let mut n = 0;
        let supervisor = MdnsSupervisor::start(kernel.clone(), move |k| {
            n += 1;
            let events = events.clone();
            async move {
                if n == 2 {
                    events.send(None).unwrap();
                    return Err(std::io::ErrorKind::AddrNotAvailable.into());
                }
                let engine =
                    MdnsEngine::start_loopback("127.0.0.1:0".parse().unwrap(), peer, "test", k)
                        .await?;
                events.send(Some(engine.local_addr)).unwrap();
                Ok(engine)
            }
        })
        .await;
        let first = attempts.recv().await.unwrap().unwrap();
        let record = build_announcement_packet(&route("sample", "192.0.2.5"), 120).unwrap();
        let mut records = kernel.store().mdns_records.subscribe();
        observer.send_to(&record, first).await.unwrap();
        records.wait_for(|s| s.rows.len() == 1).await.unwrap();
        change.send_replace(None);
        assert!(attempts.recv().await.unwrap().is_none());
        assert!(kernel.store().mdns_records.snapshot().rows.is_empty());
        assert!(kernel.store().offers.snapshot().rows.is_empty());
        assert!(matches!(
            kernel.store().mdns_records.snapshot().coverage,
            Coverage::Unavailable { .. }
        ));
        change.send_replace(Some(Link::test_link()));
        let second = attempts.recv().await.unwrap().unwrap();
        observer.send_to(&record, second).await.unwrap();
        records.wait_for(|s| s.rows.len() == 1).await.unwrap();
        assert_eq!(
            kernel.store().mdns_records.snapshot().coverage,
            Coverage::Available
        );
        supervisor.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_cancels_multicast_backoff() {
        let kernel = Kernel::new();
        let (_tx, rx) = watch::channel(None);
        kernel.inject_lan(rx);
        let supervisor = MdnsSupervisor::start(kernel, |_| async {
            Err(std::io::ErrorKind::AddrNotAvailable.into())
        })
        .await;
        tokio::time::timeout(Duration::from_millis(1), supervisor.shutdown())
            .await
            .unwrap();
    }

    fn route(name: &str, addr: &str) -> OfferRow {
        OfferRow {
            offer_id: name.into(),
            endpoint_id: name.into(),
            owner: "koi-routes".into(),
            stable_id: name.into(),
            generation: "1".into(),
            service_name: format!("{name}--peer"),
            kind: "_koi-route._tcp".into(),
            host: "peer".into(),
            address: addr.into(),
            port: 443,
            locality: "lan".into(),
            network_scope: "lan".into(),
            scheme: "https".into(),
            exposure: "lan_discoverable".into(),
            lifetime: "session".into(),
            project: String::new(),
            readiness_mode: "declared".into(),
            readiness_path: String::new(),
        }
    }

    #[test]
    fn observation_flood_evicts_expiring_records_and_preserves_limits() {
        let mut cache = MdnsCache::new();
        for n in 0..2060 {
            let mut item = route(&format!("item-{n}"), "192.0.2.12");
            item.host = format!("node-{n}");
            let packet = build_announcement_packet(&item, 120).unwrap();
            cache.ingest_packet("link", &packet, n);
        }
        assert_eq!(cache.instances.len(), 2048);
        assert_eq!(cache.hosts.len(), 1024);
        assert!(
            cache
                .instances
                .values()
                .all(|entry| entry.expires_at_ms >= 120012)
        );
        assert!(
            cache
                .hosts
                .values()
                .all(|entry| entry.expires_at_ms >= 121036)
        );
    }

    #[tokio::test]
    async fn duplicate_ptr_questions_and_rapid_repeats_send_one_answer() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let kernel = Kernel::new();
        let engine = MdnsEngine::start_loopback(
            "127.0.0.1:0".parse().unwrap(),
            socket.local_addr().unwrap(),
            "lab",
            kernel.clone(),
        )
        .await
        .unwrap();
        let offer = route("fixture", "192.0.2.1");
        let wire = build_browse_query(&offer.kind).unwrap();
        let mut query = Packet::parse(&wire).unwrap();
        query.questions.push(query.questions[0].clone());
        let wire = query.build_bytes_vec().unwrap();
        kernel.store().offers.publish_if_changed(
            vec![offer],
            Coverage::Available,
            kernel.store().global_rev_counter(),
        );
        let mut buf = [0; 2048];
        tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1050)).await;
        for _ in 0..2 {
            socket.send_to(&wire, engine.local_addr).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), socket.recv(&mut buf))
                .await
                .is_err()
        );
        engine.shutdown().await;
    }

    #[test]
    fn received_addresses_stay_on_the_selected_link() {
        let mut cache = MdnsCache {
            link: Some(Link::test_link()),
            ..Default::default()
        };
        for (name, ip) in [
            ("docker", "172.17.0.1"),
            ("link", "fe80::2"),
            ("mapped", "::ffff:192.0.2.24"),
            ("other", "192.0.2.24"),
            ("ula", "fd00::cafe"),
        ] {
            cache.ingest_packet(
                "eth0",
                &build_announcement_packet(&route(name, ip), 120).unwrap(),
                1,
            );
        }
        let (_, offers) = cache.project();
        assert!(
            offers
                .iter()
                .all(|o| o.address == "192.0.2.24" && o.stable_id.starts_with("eth0:"))
        );
        assert_eq!(offers.len(), 2);
        // Independent host with only a ULA remains addressable.
        let mut ula = route("ula", "fd00::cafe");
        ula.host = "other".into();
        cache.ingest_packet("eth0", &build_announcement_packet(&ula, 120).unwrap(), 2);
        assert!(cache.project().1.iter().any(|o| o.address == "fd00::cafe"));
    }

    #[tokio::test]
    async fn no_selected_link_never_joins_the_default_device() {
        let kernel = Kernel::new();
        let (_tx, rx) = watch::channel(None);
        kernel.inject_lan(rx);
        assert!(
            matches!(MdnsEngine::start_multicast(kernel).await, Err(e) if e.kind()==std::io::ErrorKind::AddrNotAvailable)
        );
    }

    #[test]
    fn loopback_upstreams_cannot_replace_or_borrow_a_shared_lan_address() {
        let mut cache = MdnsCache::new();
        for name in ["koi", "demo", "demo-mcp"] {
            let front = route(name, "192.0.2.5");
            assert!(announce_on_lan(&front));
            cache.ingest_packet("lan", &build_announcement_packet(&front, 120).unwrap(), 0);
        }
        let initial = cache.project();
        assert_eq!(initial.1.len(), 3);
        let mut up = route("backend", "192.0.2.5");
        up.kind = "_http._tcp".into();
        up.port = 7788;
        up.exposure = "mesh_https".into();
        assert!(!announce_on_lan(&up));
        up.exposure = "lan_discoverable".into();
        for addr in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "::",
            "::ffff:127.0.0.1",
            "169.254.0.3",
            "fe80::1",
            "::ffff:169.254.2.1",
        ] {
            up.address = addr.into();
            assert!(!announce_on_lan(&up));
            for ttl in [120, 0] {
                let packet = build_announcement_packet(&up, ttl).unwrap();
                cache.ingest_packet("lan", &packet, 1000);
                assert_eq!(cache.project(), initial);
            }
        }
        let moved = route("demo", "192.0.2.6");
        cache.ingest_packet(
            "lan",
            &build_announcement_packet(&moved, 120).unwrap(),
            2000,
        );
        assert!(cache.project().1.iter().all(|o| o.address == "192.0.2.6"));
        cache.expire(122_000);
        assert!(cache.project().1.is_empty());
    }

    #[test]
    fn withdrawing_a_service_preserves_its_siblings_address() {
        let mut cache = MdnsCache::new();
        let a = route("koi", "192.0.2.5");
        let b = route("demo", "192.0.2.5");
        for r in [&a, &b] {
            cache.ingest_packet("lan", &build_announcement_packet(r, 120).unwrap(), 0);
        }
        let remaining = BTreeMap::from([(a.offer_id.clone(), a)]);
        cache.ingest_packet("lan", &withdrawal_packet(&b, &remaining).unwrap(), 500);
        let (_, offers) = cache.project();
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].service_name, "koi--peer");
    }

    #[tokio::test(start_paused = true)]
    async fn supervisor_emits_rfc6762_exponential_startup_ptr_queries() {
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        let kernel = Kernel::new();
        let (_tx, rx) = watch::channel(None);
        kernel.inject_lan(rx);

        let supervisor = MdnsSupervisor::start(Arc::clone(&kernel), move |k| async move {
            MdnsEngine::start_loopback("127.0.0.1:0".parse().unwrap(), peer_addr, "lo", k).await
        })
        .await;

        async fn recv_burst(peer_sock: &UdpSocket, expected: usize) -> BTreeSet<String> {
            let mut seen = BTreeSet::new();
            let mut buf = [0u8; 2048];
            for _ in 0..expected {
                let (n, _) =
                    tokio::time::timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf))
                        .await
                        .expect("expected startup PTR query")
                        .unwrap();
                let pkt = Packet::parse(&buf[..n]).unwrap();
                assert!(!pkt.has_flags(PacketFlag::RESPONSE));
                for q in pkt.questions {
                    seen.insert(
                        q.qname
                            .to_string()
                            .trim_end_matches('.')
                            .to_ascii_lowercase(),
                    );
                }
            }
            seen
        }

        // Burst 1 at t = 0s
        let b1 = recv_burst(&peer_sock, MDNS_STARTUP_BROWSE_SERVICES.len()).await;
        assert_eq!(b1.len(), MDNS_STARTUP_BROWSE_SERVICES.len());

        // Advance +1s -> Burst 2 at t = 1s
        tokio::time::advance(Duration::from_secs(1)).await;
        let b2 = recv_burst(&peer_sock, MDNS_STARTUP_BROWSE_SERVICES.len()).await;
        assert_eq!(b2, b1);

        // Advance +1s (t = 2s) -> no burst yet
        tokio::time::advance(Duration::from_secs(1)).await;
        let mut buf = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), peer_sock.recv_from(&mut buf))
                .await
                .is_err()
        );

        // Advance +1s (t = 3s) -> Burst 3
        tokio::time::advance(Duration::from_secs(1)).await;
        let b3 = recv_burst(&peer_sock, MDNS_STARTUP_BROWSE_SERVICES.len()).await;
        assert_eq!(b3, b1);

        supervisor.shutdown().await;
    }
}

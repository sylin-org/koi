//! The daemon has a single IPv4 discovery link. Interface names and route
//! preference guide publication only. Neither is evidence of peer identity.
use super::Kernel;
use if_addrs::{IfAddr, Interface};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;
use tokio::sync::watch;

pub(crate) const WORKLOAD_BRIDGES: [&str; 3] = ["docker0", "podman0", "cni-podman0"];

/// Only these known bridges get the separate, restricted Workload listener.
pub fn is_container_bridge_interface(name: &str) -> bool {
    WORKLOAD_BRIDGES
        .iter()
        .any(|b| name.trim().eq_ignore_ascii_case(b))
}

fn internal(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    is_container_bridge_interface(&n)
        || (n.starts_with("veth") && !n.starts_with("vethernet"))
        || n.starts_with("virbr")
        || n.starts_with("docker")
        || n.starts_with("podman")
        || n.starts_with("cni")
        || n.strip_prefix("br-")
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()))
        || n.starts_with("vethernet (wsl")
        || n.starts_with("vethernet (docker")
        || n == "vethernet (default switch)"
        || n == "wsl"
}

/// Addresses in offers and DNS carry no IPv6 scope identifier.
pub(crate) fn usable_address(ip: IpAddr) -> bool {
    ip == ip.to_canonical() && !ip.is_loopback() && usable_endpoint(ip)
}

// Local endpoints can be loopback, but still need a usable, scoped address.
pub(crate) fn usable_endpoint(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !(ip.is_unspecified()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast() || v4.octets()[0] == 0,
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        })
}

pub(crate) fn listener_ip(selected: Option<Ipv4Addr>, bind: SocketAddr) -> Option<Ipv4Addr> {
    selected.filter(|ip| bind.is_ipv4() && (bind.ip().is_unspecified() || bind.ip() == *ip))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Link {
    pub name: String,
    pub ip: Ipv4Addr,
    pub index: Option<u32>,
    pub netmask: Ipv4Addr,
}

impl Link {
    #[cfg(test)]
    pub(crate) fn test_link() -> Self {
        Self {
            name: "eth0".into(),
            index: Some(1),
            ip: Ipv4Addr::new(192, 0, 2, 5),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
        }
    }

    pub(crate) fn matches(&self, address: &str) -> bool {
        address.parse::<Ipv4Addr>() == Ok(self.ip)
    }

    pub(crate) fn on_link(&self, ip: Ipv4Addr) -> bool {
        (ip & self.netmask) == (self.ip & self.netmask)
    }
}

#[derive(Default)]
struct Policy {
    name: Option<String>,
    address: Option<Ipv4Addr>,
}

impl Policy {
    fn select(&self, interfaces: Vec<Interface>, route: Option<Ipv4Addr>) -> Option<Link> {
        interfaces
            .into_iter()
            .filter_map(|iface| {
                if !iface.is_oper_up() || !usable_address(iface.ip()) {
                    return None;
                }
                let IfAddr::V4(v4) = iface.addr else {
                    return None;
                };
                if self.address.is_some_and(|ip| ip != v4.ip) {
                    return None;
                }
                if let Some(name) = &self.name {
                    if *name != iface.name {
                        return None;
                    }
                } else if self.address.is_none() && (internal(&iface.name) || iface.is_p2p) {
                    return None;
                }
                Some(Link {
                    name: iface.name,
                    index: iface.index,
                    ip: v4.ip,
                    netmask: v4.netmask,
                })
            })
            .min_by(|a, b| (Some(a.ip) != route, a).cmp(&(Some(b.ip) != route, b)))
    }

    fn current(&self) -> Option<Link> {
        let interfaces = if_addrs::get_if_addrs().ok()?;
        // Ask the local routing table for a preferred source. No packet is sent.
        let route = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .and_then(|s| {
                s.connect((Ipv4Addr::new(192, 0, 2, 1), 80))?;
                s.local_addr()
            })
            .ok()
            .and_then(|a| match a.ip() {
                IpAddr::V4(v) => Some(v),
                _ => None,
            });
        self.select(interfaces, route)
    }

    fn observe(self, refresh: std::sync::Arc<tokio::sync::Notify>) -> Subscription {
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        let changes = address_events::subscribe(refresh.clone());
        #[cfg(windows)]
        let changes = if_watch::tokio::IfWatcher::new();
        let initial = self.current();
        tracing::info!(link = ?initial, "Initial LAN selection");
        let (tx, rx) = watch::channel(initial);
        tokio::spawn(async move {
            // Closing this handle wakes the blocking watcher even on runtime shutdown.
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            let _watch = changes.map_err(|error| {
                tracing::debug!(%error, "LAN events unavailable, using scheduled reconciliation");
            });
            #[cfg(windows)]
            let mut changes = changes.inspect_err(|error| {
                tracing::warn!(%error, "Windows interface notifications unavailable, using scheduled reconciliation");
            }).ok();
            let policy = std::sync::Arc::new(self);
            let mut stable = 0usize;
            const DELAYS: [u64; 4] = [2, 5, 15, 30];
            loop {
                #[cfg(windows)]
                let event = interface_changed(&mut changes);
                #[cfg(not(windows))]
                let event = std::future::pending::<()>();
                let forced = tokio::select! {
                    _ = tx.closed() => return,
                    _ = refresh.notified()=>true,
                    _ = event => true,
                    _ = tokio::time::sleep(Duration::from_secs(DELAYS[stable])) => false,
                };
                let policy = policy.clone();
                let next = tokio::task::spawn_blocking(move || policy.current())
                    .await
                    .unwrap_or_default();
                let changed = *tx.borrow() != next;
                stable = if forced || changed || next.is_none() {
                    0
                } else {
                    (stable + 1).min(DELAYS.len() - 1)
                };
                if changed {
                    tracing::info!(link = ?next, "LAN selection changed");
                    tx.send_replace(next);
                }
            }
        });
        rx
    }
}

// Windows IP Helper callbacks are owned by the watcher. Dropping the LAN
// task cancels the subscription. Coalesce notifications before reselecting.
#[cfg(windows)]
async fn interface_changed(changes: &mut Option<if_watch::tokio::IfWatcher>) {
    use futures_util::{FutureExt, StreamExt};
    let Some(watcher) = changes.as_mut() else {
        return std::future::pending().await;
    };
    if !matches!(watcher.next().await, Some(Ok(_))) {
        tracing::warn!("Windows interface notifications ended, using scheduled reconciliation");
        *changes = None;
        return;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..128 {
        if !matches!(watcher.next().now_or_never(), Some(Some(Ok(_)))) {
            break;
        }
    }
    tracing::debug!("reselecting LAN after Windows interface notification");
}

// Notifications only invalidate the selection. Re-read interfaces and the
// preferred route through Policy, never trust addresses in a notification.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
mod address_events {
    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::net::{self, AddressFamily, RecvFlags, SocketFlags, SocketType};
    use std::{io, os::unix::net::UnixStream, sync::Arc, time::Duration};
    use tokio::sync::Notify;

    pub(super) fn subscribe(refresh: Arc<Notify>) -> io::Result<UnixStream> {
        let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
        #[cfg(target_os = "linux")]
        let fd = {
            use net::netlink::SocketAddrNetlink;
            // NETLINK_ROUTE: RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE.
            let fd = net::socket_with(AddressFamily::NETLINK, SocketType::DGRAM, flags, None)?;
            net::bind(&fd, &SocketAddrNetlink::new(0, 1 | 0x10 | 0x40))?;
            fd
        };
        #[cfg(target_os = "freebsd")]
        let fd = net::socket_with(AddressFamily::ROUTE, SocketType::RAW, flags, None)?;
        let (cancel, stop) = UnixStream::pair()?;
        std::thread::Builder::new()
            .name("koi-lan".into())
            .spawn(move || {
                let mut events = [
                    PollFd::new(&stop, PollFlags::IN),
                    PollFd::new(&fd, PollFlags::IN),
                ];
                loop {
                    match poll(&mut events, None) {
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => return,
                        Ok(_) if !events[0].revents().is_empty() => return,
                        Ok(_) => (),
                    }
                    // Coalesce DHCP bursts and bound work during route churn.
                    std::thread::sleep(Duration::from_millis(100));
                    let mut changed = false;
                    for _ in 0..128 {
                        let mut header = [0_u8; 4];
                        match net::recv(&fd, &mut header[..], RecvFlags::empty()) {
                            Err(rustix::io::Errno::AGAIN) => break,
                            Err(rustix::io::Errno::INTR) => continue,
                            Err(rustix::io::Errno::NOBUFS) => {
                                changed = true;
                                break;
                            }
                            Err(_) | Ok((0, _)) => return,
                            #[cfg(target_os = "freebsd")]
                            // RTM_NEWADDR, RTM_DELADDR and RTM_IFINFO. Ignore ARP churn.
                            Ok(_) if !matches!(header[3], 12..=14) => continue,
                            Ok(_) => changed = true,
                        }
                    }
                    if changed {
                        refresh.notify_one();
                    }
                }
            })?;
        Ok(cancel)
    }
}

pub(crate) type Subscription = watch::Receiver<Option<Link>>;

impl Kernel {
    /// Supply a trusted LAN selection watch for a simulation before starting providers.
    /// Keep its sender alive for the lifetime of the kernel.
    ///
    /// # Panics
    /// Panics if a LAN selector has already been initialized.
    pub fn inject_lan(&self, rx: watch::Receiver<Option<Link>>) {
        self.lan
            .set(rx)
            .expect("configure LAN before starting providers");
    }

    /// Request a fresh interface selection and restart the acquisition cadence.
    pub fn refresh_lan(&self) {
        self.lan_refresh.notify_one();
    }

    pub(crate) fn configure_lan(&self, name: Option<String>, tls: Option<SocketAddr>) {
        let address = match tls {
            Some(SocketAddr::V4(addr))
                if !addr.ip().is_unspecified() && !addr.ip().is_loopback() =>
            {
                Some(*addr.ip())
            }
            _ => None,
        };
        self.lan
            .set(Policy { name, address }.observe(self.lan_refresh.clone()))
            .expect("configure LAN before starting services");
    }

    pub(crate) fn lan(&self) -> Subscription {
        self.lan
            .get_or_init(|| Policy::default().observe(self.lan_refresh.clone()))
            .clone()
    }

    // DNS responses must be a read of the existing snapshot, including
    // synchronous uses of DnsZone without any running network providers.
    pub(crate) fn selected_address(&self, address: &str) -> bool {
        self.lan
            .get()
            .is_some_and(|rx| rx.borrow().as_ref().is_some_and(|l| l.matches(address)))
    }

    pub(crate) fn lan_ip(&self) -> Option<Ipv4Addr> {
        self.lan().borrow().as_ref().map(|link| link.ip)
    }
}

/// How the node responds to incoming space/mesh invitations on a safe LAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingMode {
    Ask,
    Timed,
    Relaxed,
}

impl Default for OnboardingMode {
    fn default() -> Self {
        if cfg!(any(target_os = "linux", target_os = "freebsd")) {
            Self::Timed
        } else {
            Self::Ask
        }
    }
}

impl OnboardingMode {
    /// Returns the canonical lowercase string representation of this onboarding mode.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Timed => "timed",
            Self::Relaxed => "relaxed",
        }
    }
}

impl OnboardingMode {
    pub fn auto_accept(self, home_safe: bool, window_open: bool) -> bool {
        home_safe
            && match self {
                Self::Relaxed => true,
                Self::Timed => window_open,
                Self::Ask => false,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use if_addrs::{IfOperStatus, Ifv4Addr};

    fn link(name: &str, ip: &str) -> Interface {
        Interface {
            name: name.into(),
            index: Some(1),
            is_p2p: false,
            oper_status: IfOperStatus::Up,
            #[cfg(windows)]
            adapter_name: String::new(),
            addr: IfAddr::V4(Ifv4Addr {
                ip: ip.parse().unwrap(),
                netmask: Link::test_link().netmask,
                prefixlen: 24,
                broadcast: None,
            }),
        }
    }

    #[test]
    fn route_preference_only_breaks_ties_between_eligible_links() {
        let policy = Policy::default();
        let physical = link("eth0", "172.22.5.7");
        let preferred = link("wlan0", "10.1.0.2");
        let wifi = Some("10.1.0.2".parse().unwrap());
        for name in [
            "docker0",
            "veth0",
            "br-abc012",
            "virbr0",
            "cni0",
            "podman0",
            "vEthernet (WSL)",
            "vEthernet (Default Switch)",
            "vEthernet (DockerNAT)",
            "WSL",
        ] {
            let bridge = link(name, "192.168.99.1");
            let route = Some("192.168.99.1".parse().unwrap());
            assert!(
                policy.select(vec![bridge.clone()], route).is_none(),
                "{name}"
            );
            let mut pair = vec![bridge, physical.clone()];
            for _ in 0..2 {
                assert_eq!(policy.select(pair.clone(), route).unwrap().name, "eth0");
                pair.reverse();
            }
        }
        let pair = vec![preferred, physical];
        assert_eq!(policy.select(pair.clone(), wifi).unwrap().name, "wlan0");
        assert_eq!(policy.select(pair, None).unwrap().name, "eth0");
        assert!(
            policy
                .select(vec![link("vEthernet (External)", "172.22.5.7")], None)
                .is_some()
        );
    }

    #[test]
    fn explicit_choice_waits_without_falling_back() {
        let mut bridge = link("docker0", "172.17.0.1");
        let eth = link("eth0", "192.168.50.5");
        let mut pin = Policy {
            name: Some("docker0".into()),
            address: None,
        };
        assert!(pin.select(vec![eth.clone()], None).is_none());
        assert_eq!(
            pin.select(vec![bridge.clone(), eth.clone()], None)
                .unwrap()
                .name,
            "docker0"
        );
        pin.address = Some("192.168.50.5".parse().unwrap());
        assert!(
            pin.select(vec![bridge.clone(), eth.clone()], None)
                .is_none()
        );
        pin.address = None;
        bridge.oper_status = IfOperStatus::Down;
        assert!(pin.select(vec![bridge, eth], None).is_none());
        let mut tun = link("tun0", "10.0.0.1");
        tun.is_p2p = true;
        assert!(Policy::default().select(vec![tun], None).is_none());
        for ip in [
            "169.254.1.1",
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.251",
            "255.255.255.255",
        ] {
            assert!(pin.select(vec![link("docker0", ip)], None).is_none());
        }
    }

    #[test]
    fn selection_tracks_device_replacement_and_listener_scope() {
        let p = Policy::default();
        let mut eth = link("eth0", "192.0.2.5");
        let first = p.select(vec![eth.clone()], None).unwrap();
        eth.index = Some(4);
        assert_ne!(p.select(vec![eth], None), Some(first.clone()));
        assert!(first.on_link("192.0.2.44".parse().unwrap()));
        assert!(!first.on_link("172.17.0.1".parse().unwrap()));
        for (addr, eligible) in [
            ("0.0.0.0:443", true),
            ("192.0.2.5:443", true),
            ("127.0.0.1:443", false),
            ("192.0.2.4:443", false),
            ("[::]:443", false),
        ] {
            let addr = addr.parse().unwrap();
            assert_eq!(listener_ip(Some(first.ip), addr).is_some(), eligible);
            assert!(listener_ip(None, addr).is_none());
        }
    }
}

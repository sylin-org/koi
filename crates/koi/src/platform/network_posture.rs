//! OS network posture detection and LAN onboarding safety evaluation.
//!
//! Boundary law: may import only `std` and `serde`. Never imports sibling
//! domain contexts (`kernel`, `network`, `certmesh`, `workloads`, `surfaces`).

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// OS-reported network trust profile for the active default-route interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfile {
    Private,
    Public,
    Domain,
    Unknown,
}

pub use crate::kernel::OnboardingMode;

/// Detected network environment and whether LAN onboarding/advertising is safe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPosture {
    pub profile: NetworkProfile,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub fingerprint: Option<String>,
    pub is_home_safe: bool,
    pub reason: String,
}

impl NetworkPosture {
    pub(crate) fn unknown() -> Self {
        parse_windows_posture_output("", &[])
    }
}

pub(super) fn classify_unix_profile(
    zone: Option<&str>,
    is_wireless: Option<bool>,
    is_portable_chassis: Option<bool>,
    gateway_ip: Option<&str>,
    gateway_mac: Option<&str>,
) -> NetworkProfile {
    match zone
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "public" | "external" | "dmz" | "drop" | "block" => NetworkProfile::Public,
        "home" | "internal" | "trusted" | "work" => NetworkProfile::Private,
        _ if is_wireless == Some(false)
            && is_portable_chassis == Some(false)
            && gateway_ip
                .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
                .is_some_and(|ip| ip.is_private())
            && build_fingerprint(gateway_mac).is_some() =>
        {
            NetworkProfile::Private
        }
        _ => NetworkProfile::Unknown,
    }
}

impl NetworkPosture {
    pub(super) fn with_unix_signals(
        mut self,
        zone: Option<&str>,
        wireless: Option<bool>,
        portable: Option<bool>,
        trusted: &[String],
    ) -> Self {
        self.profile = classify_unix_profile(
            zone,
            wireless,
            portable,
            self.gateway_ip.as_deref(),
            self.gateway_mac.as_deref(),
        );
        (self.is_home_safe, self.reason) =
            evaluate_home_safety(self.profile, self.fingerprint.as_deref(), trusted);
        self
    }
}

pub(super) fn ethernet_media(info: &str) -> Option<bool> {
    let s = info.to_ascii_lowercase();
    if s.contains("802.11") || s.contains("ssid ") || s.starts_with("wlan") {
        Some(true)
    } else if s.contains("media: ethernet") {
        Some(false)
    } else {
        None
    }
}

pub(super) fn macos_on(
    selected: &str,
    route: &str,
    arp: &str,
    trusted: &[String],
) -> NetworkPosture {
    let field = |key: &str| {
        route.lines().find_map(|line| {
            let (k, v) = line.trim().split_once(':')?;
            (k == key).then_some(v.trim())
        })
    };
    let (Some(gw), Some(interface)) = (field("gateway"), field("interface")) else {
        return NetworkPosture::unknown();
    };
    if interface != selected {
        return NetworkPosture::unknown();
    }
    bsd_on(
        Some(selected),
        &format!("default {gw} UGS {interface}"),
        arp,
        trusted,
    )
}

/// PowerShell snippet used by [`crate::platform::windows::WindowsAdapter`] to probe the
/// active default-route interface category, gateway IP, and neighbor MAC.
pub(crate) const WINDOWS_POSTURE_SCRIPT: &str = "\
    $route = Get-NetRoute -InterfaceIndex $selected -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | \
    Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; \
    $gw = if ($route) { $route.NextHop } else { '' }; \
    $ifIdx = if ($route) { $route.InterfaceIndex } else { $null }; \
    $prof = if ($ifIdx) { \
        Get-NetConnectionProfile -InterfaceIndex $ifIdx -ErrorAction SilentlyContinue | \
        Select-Object -First 1 -ExpandProperty NetworkCategory \
    } else { '' }; \
    $mac = if ($gw -and $ifIdx) { \
        Get-NetNeighbor -IPAddress $gw -InterfaceIndex $ifIdx -ErrorAction SilentlyContinue | \
        Select-Object -First 1 -ExpandProperty LinkLayerAddress \
    } else { '' }; \
    \"CATEGORY=$prof\"; \
    \"GATEWAY_IP=$gw\"; \
    \"GATEWAY_MAC=$mac\"";

/// Parses PowerShell network-profile/route/neighbor output into a `NetworkPosture`.
pub fn parse_windows_posture_output(raw: &str, trusted_fingerprints: &[String]) -> NetworkPosture {
    let mut profile = NetworkProfile::Unknown;
    let mut gateway_ip: Option<String> = None;
    let mut gateway_mac: Option<String> = None;

    for line in raw.lines() {
        let Some((key, value)) = split_kv(line) else {
            continue;
        };
        match key.to_ascii_uppercase().as_str() {
            "CATEGORY" | "NETWORKCATEGORY" => {
                profile = parse_windows_category(value);
            }
            "GATEWAY_IP" | "NEXTHOP" => {
                gateway_ip = normalize_ipv4(value);
            }
            "GATEWAY_MAC" | "LINKLAYERADDRESS" => {
                gateway_mac = normalize_mac(value);
            }
            _ => {}
        }
    }

    let fingerprint = build_fingerprint(gateway_mac.as_deref());
    let (is_home_safe, reason) =
        evaluate_home_safety(profile, fingerprint.as_deref(), trusted_fingerprints);

    NetworkPosture {
        profile,
        gateway_ip,
        gateway_mac,
        fingerprint,
        is_home_safe,
        reason,
    }
}

/// Parses Linux `/proc/net/route` and `/proc/net/arp` contents into a `NetworkPosture`.
pub fn parse_linux_proc_net(
    route_txt: &str,
    arp_txt: &str,
    trusted_fingerprints: &[String],
) -> NetworkPosture {
    linux_on(None, route_txt, arp_txt, trusted_fingerprints)
}

pub(super) fn linux_on(
    selected: Option<&str>,
    route_txt: &str,
    arp_txt: &str,
    trusted_fingerprints: &[String],
) -> NetworkPosture {
    let default_route = select_linux_default_route(route_txt, selected);
    let gateway_ip_addr = default_route.as_ref().map(|(_, ip)| *ip);
    let gateway_ip = gateway_ip_addr.map(|ip| ip.to_string());
    let route_iface = default_route.as_ref().map(|(iface, _)| *iface);

    let gateway_mac = gateway_ip
        .as_deref()
        .and_then(|ip| lookup_linux_arp_mac(arp_txt, ip, route_iface));

    let profile = NetworkProfile::Unknown;
    let fingerprint = build_fingerprint(gateway_mac.as_deref());
    let (is_home_safe, reason) =
        evaluate_home_safety(profile, fingerprint.as_deref(), trusted_fingerprints);

    NetworkPosture {
        profile,
        gateway_ip,
        gateway_mac,
        fingerprint,
        is_home_safe,
        reason,
    }
}

/// Evaluates whether the detected network is safe for LAN onboarding and door advertising.
pub fn evaluate_home_safety(
    profile: NetworkProfile,
    fingerprint: Option<&str>,
    trusted_fingerprints: &[String],
) -> (bool, String) {
    if profile == NetworkProfile::Public {
        return (
            false,
            "Public network detected — LAN onboarding paused".to_owned(),
        );
    }

    if let Some(fp) = fingerprint
        .filter(|fp| strong_fingerprint(fp) && trusted_fingerprints.iter().any(|t| t == fp))
    {
        return (true, format!("Trusted home network ({fp})"));
    }

    if !trusted_fingerprints.is_empty() {
        return (
            false,
            "Unrecognized away network — LAN onboarding paused".to_owned(),
        );
    }

    match profile {
        NetworkProfile::Private | NetworkProfile::Domain => {
            (true, "Private LAN detected".to_owned())
        }
        NetworkProfile::Unknown => (false, "Unknown network — LAN onboarding paused".to_owned()),
        NetworkProfile::Public => (
            false,
            "Public network detected — LAN onboarding paused".to_owned(),
        ),
    }
}

/// Returns `true` when the node may advertise its LAN onboarding door.
pub fn can_advertise_door(posture: &NetworkPosture) -> bool {
    posture.is_home_safe
}

/// Returns `true` when an incoming invite may be auto-accepted given `mode`, `posture`,
/// and whether the timed onboarding window is currently open.
pub fn can_auto_accept_invite(
    mode: OnboardingMode,
    posture: &NetworkPosture,
    window_open: bool,
) -> bool {
    mode.auto_accept(posture.is_home_safe, window_open)
}

fn build_fingerprint(mac: Option<&str>) -> Option<String> {
    mac.and_then(normalize_mac)
        .filter(|m| u8::from_str_radix(&m[..2], 16).is_ok_and(|v| v & 1 == 0))
        .map(|mac| format!("gw-mac:{mac}"))
}

pub(crate) fn strong_fingerprint(fp: &str) -> bool {
    build_fingerprint(fp.strip_prefix("gw-mac:")).as_deref() == Some(fp)
}

fn split_kv(line: &str) -> Option<(&str, &str)> {
    if let Some((k, v)) = line.split_once('=') {
        return Some((k.trim(), v.trim()));
    }
    if let Some((k, v)) = line.split_once(':') {
        let key = k.trim();
        if matches!(
            key.to_ascii_uppercase().as_str(),
            "CATEGORY"
                | "NETWORKCATEGORY"
                | "GATEWAY_IP"
                | "NEXTHOP"
                | "GATEWAY_MAC"
                | "LINKLAYERADDRESS"
        ) {
            return Some((key, v.trim()));
        }
    }
    None
}

fn parse_windows_category(raw: &str) -> NetworkProfile {
    match raw.trim().to_ascii_lowercase().as_str() {
        "private" => NetworkProfile::Private,
        "public" => NetworkProfile::Public,
        "domainauthenticated" | "domain_authenticated" | "domain" => NetworkProfile::Domain,
        _ => NetworkProfile::Unknown,
    }
}

fn normalize_ipv4(raw: &str) -> Option<String> {
    let addr: Ipv4Addr = raw.trim().parse().ok()?;
    if addr.is_unspecified() {
        return None;
    }
    Some(addr.to_string())
}

fn normalize_mac(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase().replace('-', ":");
    let normalized = normalized
        .split(':')
        .map(|s| {
            if s.len() == 1 {
                format!("0{s}")
            } else {
                s.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(":");
    let mut octet_count = 0usize;
    for octet in normalized.split(':') {
        octet_count += 1;
        if octet.len() != 2 || !octet.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    if octet_count != 6 || normalized == "00:00:00:00:00:00" || normalized == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(normalized)
}

fn select_linux_default_route<'a>(
    route_txt: &'a str,
    selected: Option<&str>,
) -> Option<(&'a str, Ipv4Addr)> {
    const RTF_UP: u16 = 0x1;

    let mut best: Option<(u32, &str, Ipv4Addr)> = None;

    for line in route_txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }

        let iface = cols[0];
        if selected.is_some_and(|name| name != iface) {
            continue;
        }
        let Ok(dest) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(gw_raw) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        let Ok(flags) = u16::from_str_radix(cols[3], 16) else {
            continue;
        };

        if dest != 0 || gw_raw == 0 || (flags & RTF_UP) == 0 {
            continue;
        }

        if let Some(mask_hex) = cols.get(7)
            && u32::from_str_radix(mask_hex, 16) != Ok(0)
        {
            continue;
        }

        let metric = cols
            .get(6)
            .and_then(|m| m.parse::<u32>().ok())
            .unwrap_or(u32::MAX);
        // `/proc/net/route` encodes IPv4 addresses as little-endian 32-bit hex values.
        let gw_ip = Ipv4Addr::from(gw_raw.to_le_bytes());

        if best.is_none_or(|(best_metric, _, _)| metric < best_metric) {
            best = Some((metric, iface, gw_ip));
        }
    }

    best.map(|(_, iface, ip)| (iface, ip))
}

fn lookup_linux_arp_mac(
    arp_txt: &str,
    gateway_ip: &str,
    preferred_iface: Option<&str>,
) -> Option<String> {
    for line in arp_txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4
            || cols[0] != gateway_ip
            || !u32::from_str_radix(cols[2].trim_start_matches("0x"), 16)
                .is_ok_and(|bits| bits & 2 != 0)
        {
            continue;
        }

        let Some(mac) = normalize_mac(cols[3]) else {
            continue;
        };

        if preferred_iface.is_some() && cols.get(5).copied() == preferred_iface {
            return Some(mac);
        }
    }
    None
}

/// Pure parser for FreeBSD `netstat -rn -f inet` and `arp -an` output.
pub fn parse_freebsd_route_and_arp(
    route_out: &str,
    arp_out: &str,
    trusted_fingerprints: &[String],
) -> NetworkPosture {
    bsd_on(None, route_out, arp_out, trusted_fingerprints)
}

pub(super) fn bsd_on(
    selected: Option<&str>,
    route_out: &str,
    arp_out: &str,
    trusted_fingerprints: &[String],
) -> NetworkPosture {
    let mut gateway_ip: Option<Ipv4Addr> = None;
    let mut gateway_iface: Option<String> = None;

    for line in route_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4
            && cols[0] == "default"
            && selected.is_none_or(|iface| cols[3] == iface)
            && let Ok(ip) = cols[1].parse::<Ipv4Addr>()
        {
            gateway_ip = Some(ip);
            gateway_iface = Some(cols[3].to_owned());
            break;
        }
    }

    let gateway_ip_str = gateway_ip.map(|ip| ip.to_string());
    let mut gateway_mac: Option<String> = None;

    if let Some(gw) = gateway_ip_str.as_deref() {
        let needle = format!("({gw})");
        for line in arp_out.lines() {
            if !line.contains(&needle) {
                continue;
            }
            let cols: Vec<&str> = line.split_whitespace().collect();
            // FreeBSD `arp -an`: `? (192.168.1.1) at 02:00:00:00:0a:01 on re0 expires ...`
            if let Some(at_pos) = cols.iter().position(|&c| c == "at")
                && let Some(raw_mac) = cols.get(at_pos + 1)
                && let Some(mac) = normalize_mac(raw_mac)
            {
                let on_iface = cols
                    .iter()
                    .position(|&c| c == "on")
                    .and_then(|p| cols.get(p + 1))
                    .copied();
                if gateway_iface.as_deref().is_some() && on_iface == gateway_iface.as_deref() {
                    gateway_mac = Some(mac);
                    break;
                }
            }
        }
    }
    let profile = NetworkProfile::Unknown;
    let fingerprint = build_fingerprint(gateway_mac.as_deref());
    let (is_home_safe, reason) =
        evaluate_home_safety(profile, fingerprint.as_deref(), trusted_fingerprints);

    NetworkPosture {
        profile,
        gateway_ip: gateway_ip_str,
        gateway_mac,
        fingerprint,
        is_home_safe,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_posture_parses_public_private_domain_and_gateway_mac() {
        let public_raw = "\
CATEGORY=Public\r\n\
GATEWAY_IP=192.168.1.1\r\n\
GATEWAY_MAC=02-00-00-00-0A-01\r\n";

        let public = parse_windows_posture_output(public_raw, &[]);
        assert_eq!(public.profile, NetworkProfile::Public);
        assert_eq!(public.gateway_ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(public.gateway_mac.as_deref(), Some("02:00:00:00:0a:01"));
        assert_eq!(
            public.fingerprint.as_deref(),
            Some("gw-mac:02:00:00:00:0a:01")
        );
        assert!(!public.is_home_safe);
        assert_eq!(
            public.reason,
            "Public network detected — LAN onboarding paused"
        );

        let private_raw = "\
CATEGORY=Private\n\
GATEWAY_IP=10.0.0.1\n\
GATEWAY_MAC=AA-BB-CC-DD-EE-FF\n";

        let private = parse_windows_posture_output(private_raw, &[]);
        assert_eq!(private.profile, NetworkProfile::Private);
        assert_eq!(private.gateway_ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(private.gateway_mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(
            private.fingerprint.as_deref(),
            Some("gw-mac:aa:bb:cc:dd:ee:ff")
        );
        assert!(private.is_home_safe);
        assert_eq!(private.reason, "Private LAN detected");

        let domain_raw = "\
CATEGORY=DomainAuthenticated\n\
GATEWAY_IP=172.16.10.1\n\
GATEWAY_MAC=\n";

        let domain = parse_windows_posture_output(domain_raw, &[]);
        assert_eq!(domain.profile, NetworkProfile::Domain);
        assert_eq!(domain.gateway_ip.as_deref(), Some("172.16.10.1"));
        assert_eq!(domain.gateway_mac, None);
        assert_eq!(domain.fingerprint.as_deref(), None);
        assert!(domain.is_home_safe);
        assert_eq!(domain.reason, "Private LAN detected");
    }

    #[test]
    fn windows_posture_ignores_zero_mac_and_empty_output() {
        let zero_mac_raw = "\
CATEGORY=Private\n\
GATEWAY_IP=192.168.50.1\n\
GATEWAY_MAC=00-00-00-00-00-00\n";

        let posture = parse_windows_posture_output(zero_mac_raw, &[]);
        assert_eq!(posture.gateway_mac, None);
        assert_eq!(posture.fingerprint.as_deref(), None);

        let empty = parse_windows_posture_output("", &[]);
        assert_eq!(empty.profile, NetworkProfile::Unknown);
        assert_eq!(empty.gateway_ip, None);
        assert_eq!(empty.gateway_mac, None);
        assert_eq!(empty.fingerprint, None);
        assert!(!empty.is_home_safe);
        assert_eq!(empty.reason, "Unknown network — LAN onboarding paused");
    }

    #[test]
    fn unix_private_fallback_requires_complete_evidence() {
        let profile = |zone, w, p, ip, mac| {
            classify_unix_profile(zone, Some(w), Some(p), Some(ip), Some(mac))
        };
        for zone in ["public", "external", "dmz", "drop", "block"] {
            assert_eq!(
                profile(Some(zone), false, false, "10.0.0.1", "02:01:02:03:04:05"),
                NetworkProfile::Public
            );
        }
        for zone in ["home", "trusted", "internal", "work"] {
            assert_eq!(
                profile(Some(zone), true, true, "203.0.113.1", ""),
                NetworkProfile::Private
            );
        }
        for (w, p, ip, mac) in [
            (true, false, "10.0.0.1", "02:01:02:03:04:05"),
            (false, true, "10.0.0.1", "02:01:02:03:04:05"),
            (false, false, "203.0.113.1", "02:01:02:03:04:05"),
            (false, false, "10.0.0.1", "01:01:01:01:01:01"),
            (false, false, "10.0.0.1", ""),
        ] {
            assert_eq!(profile(None, w, p, ip, mac), NetworkProfile::Unknown);
        }
        let media = ethernet_media("media: Ethernet autoselect (1000baseT <full-duplex>)");
        let base = bsd_on(
            Some("re0"),
            "default 10.0.0.1 UGS re0",
            "? (10.0.0.1) at 02:01:02:03:04:05 on re0 expires in 60 seconds",
            &[],
        );
        assert!(
            base.clone()
                .with_unix_signals(None, media, Some(false), &[])
                .is_home_safe
        );
        assert!(
            !base
                .with_unix_signals(
                    None,
                    media,
                    Some(false),
                    &["gw-mac:02:01:02:03:04:06".into()]
                )
                .is_home_safe
        );
        assert_eq!(
            ethernet_media("media: IEEE 802.11 Wireless Ethernet"),
            Some(true)
        );
    }

    #[test]
    fn wired_notebook_approval_is_per_gateway_and_does_not_reclassify_the_os() {
        let routes = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
                      eth0 00000000 0100000A 0003 0 0 100 00000000 0 0 0\n";
        let observe = |mac: &str, pins: &[String]| {
            let arp = format!(
                "IP address HW type Flags HW address Mask Device\n10.0.0.1 0x1 0x2 {mac} * eth0\n"
            );
            linux_on(Some("eth0"), routes, &arp, pins).with_unix_signals(
                None,
                Some(false),
                Some(true),
                pins,
            )
        };
        let home = "02:01:02:03:04:05";
        let first = observe(home, &[]);
        assert_eq!(first.profile, NetworkProfile::Unknown);
        assert!(!can_advertise_door(&first));
        let pins = [first.fingerprint.expect("resolved gateway")];
        let approved = observe(home, &pins);
        assert_eq!(approved.profile, NetworkProfile::Unknown);
        assert!(can_advertise_door(&approved));
        for changed in ["02:01:02:03:04:06", "00:00:00:00:00:00"] {
            let away = observe(changed, &pins);
            assert!(!can_advertise_door(&away));
            assert!(!can_auto_accept_invite(OnboardingMode::Timed, &away, true));
        }
    }

    #[test]
    fn linux_proc_net_parses_hex_gateway_and_arp_mac() {
        let route_txt = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
wlan0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
";
        let arp_txt = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.2.1      0x1         0x2         11:22:33:44:55:66     *        wlan0
192.168.1.1      0x1         0x2         AA:BB:CC:DD:EE:01     *        eth0
";

        let posture = parse_linux_proc_net(route_txt, arp_txt, &[]);
        assert_eq!(posture.profile, NetworkProfile::Unknown);
        assert_eq!(posture.gateway_ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(posture.gateway_mac.as_deref(), Some("aa:bb:cc:dd:ee:01"));
        assert_eq!(
            posture.fingerprint.as_deref(),
            Some("gw-mac:aa:bb:cc:dd:ee:01")
        );
        assert!(!posture.is_home_safe);
        assert_eq!(posture.reason, "Unknown network — LAN onboarding paused");
    }

    #[test]
    fn linux_proc_net_handles_public_ip_gateway_as_unknown() {
        // 203.0.113.1 -> little-endian hex 017100CB
        let route_txt = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t017100CB\t0003\t0\t0\t100\t00000000\t0\t0\t0
";
        let arp_txt = "\
IP address       HW type     Flags       HW address            Mask     Device
203.0.113.1      0x1         0x0         00:00:00:00:00:00     *        eth0
";

        let posture = parse_linux_proc_net(route_txt, arp_txt, &[]);
        assert_eq!(posture.profile, NetworkProfile::Unknown);
        assert_eq!(posture.gateway_ip.as_deref(), Some("203.0.113.1"));
        assert_eq!(posture.gateway_mac, None);
        assert_eq!(posture.fingerprint.as_deref(), None);
        assert!(!posture.is_home_safe);
    }

    #[test]
    fn evaluate_home_safety_covers_trusted_away_and_public_wifi() {
        let trusted = vec!["gw-mac:aa:bb:cc:dd:ee:ff".to_owned()];

        // An explicit public profile vetoes even a recognized router.
        let (safe, reason) = evaluate_home_safety(
            NetworkProfile::Public,
            Some("gw-mac:aa:bb:cc:dd:ee:ff"),
            &trusted,
        );
        assert!(!safe);
        assert!(reason.starts_with("Public network detected"));

        // Unrecognized private/away network is unsafe once a trusted home exists.
        let (safe, reason) = evaluate_home_safety(
            NetworkProfile::Private,
            Some("gw-mac:11:22:33:44:55:66"),
            &trusted,
        );
        assert!(!safe);
        assert_eq!(reason, "Unrecognized away network — LAN onboarding paused");

        // Unrecognized Public network is unsafe with Public Wi-Fi reason.
        let (safe, reason) = evaluate_home_safety(
            NetworkProfile::Public,
            Some("gw-mac:11:22:33:44:55:66"),
            &trusted,
        );
        assert!(!safe);
        assert_eq!(reason, "Public network detected — LAN onboarding paused");

        // Initial setup (no trusted fingerprints yet).
        assert_eq!(
            evaluate_home_safety(NetworkProfile::Private, None, &[]),
            (true, "Private LAN detected".to_owned())
        );
        assert_eq!(
            evaluate_home_safety(NetworkProfile::Domain, None, &[]),
            (true, "Private LAN detected".to_owned())
        );
        assert_eq!(
            evaluate_home_safety(NetworkProfile::Unknown, None, &[]),
            (false, "Unknown network — LAN onboarding paused".to_owned())
        );
        assert_eq!(
            evaluate_home_safety(NetworkProfile::Public, None, &[]),
            (
                false,
                "Public network detected — LAN onboarding paused".to_owned()
            )
        );
    }

    #[test]
    fn onboarding_gates_enforce_mode_and_home_safety() {
        let safe_posture = NetworkPosture {
            profile: NetworkProfile::Private,
            gateway_ip: Some("192.168.1.1".to_owned()),
            gateway_mac: Some("aa:bb:cc:dd:ee:ff".to_owned()),
            fingerprint: Some("gw-mac:aa:bb:cc:dd:ee:ff".to_owned()),
            is_home_safe: true,
            reason: "Trusted home network (gw-mac:aa:bb:cc:dd:ee:ff)".to_owned(),
        };
        let public_posture = NetworkPosture {
            profile: NetworkProfile::Public,
            gateway_ip: Some("172.20.10.1".to_owned()),
            gateway_mac: None,
            fingerprint: Some("gw-ip:172.20.10.1".to_owned()),
            is_home_safe: false,
            reason: "Public network detected — LAN onboarding paused".to_owned(),
        };
        let away_posture = NetworkPosture {
            profile: NetworkProfile::Private,
            gateway_ip: Some("10.10.0.1".to_owned()),
            gateway_mac: Some("99:88:77:66:55:44".to_owned()),
            fingerprint: Some("gw-mac:99:88:77:66:55:44".to_owned()),
            is_home_safe: false,
            reason: "Unrecognized away network — LAN onboarding paused".to_owned(),
        };

        assert!(can_advertise_door(&safe_posture));
        assert!(!can_advertise_door(&public_posture));
        assert!(!can_advertise_door(&away_posture));

        // On a safe home network:
        // Relaxed stays open regardless of window_open.
        assert!(can_auto_accept_invite(
            OnboardingMode::Relaxed,
            &safe_posture,
            false
        ));
        assert!(can_auto_accept_invite(
            OnboardingMode::Relaxed,
            &safe_posture,
            true
        ));
        // Timed respects window_open.
        assert!(!can_auto_accept_invite(
            OnboardingMode::Timed,
            &safe_posture,
            false
        ));
        assert!(can_auto_accept_invite(
            OnboardingMode::Timed,
            &safe_posture,
            true
        ));
        // Ask is always false.
        assert!(!can_auto_accept_invite(
            OnboardingMode::Ask,
            &safe_posture,
            false
        ));
        assert!(!can_auto_accept_invite(
            OnboardingMode::Ask,
            &safe_posture,
            true
        ));

        // On Public or away networks, ALL modes are false even if window_open == true.
        for posture in [&public_posture, &away_posture] {
            for mode in [
                OnboardingMode::Relaxed,
                OnboardingMode::Timed,
                OnboardingMode::Ask,
            ] {
                assert!(!can_auto_accept_invite(mode, posture, true));
                assert!(!can_auto_accept_invite(mode, posture, false));
            }
        }
    }

    #[test]
    fn onboarding_mode_defaults_and_strings() {
        assert_eq!(OnboardingMode::Ask.as_str(), "ask");
        assert_eq!(OnboardingMode::Timed.as_str(), "timed");
        assert_eq!(OnboardingMode::Relaxed.as_str(), "relaxed");

        if cfg!(any(target_os = "linux", target_os = "freebsd")) {
            assert_eq!(OnboardingMode::default(), OnboardingMode::Timed);
        } else {
            assert_eq!(OnboardingMode::default(), OnboardingMode::Ask);
        }
    }

    #[test]
    fn freebsd_route_and_arp_parses_default_gateway_and_mac() {
        let route_out = "\
Routing tables\n\
\n\
Internet:\n\
Destination        Gateway            Flags         Netif Expire\n\
default            192.168.1.1        UGS             re0\n\
127.0.0.1          link#2             UH              lo0\n\
192.168.1.0/24     link#1             U               re0\n";
        let arp_out = "\
? (192.168.1.1) at 02:00:00:00:0a:01 on re0 expires in 1190 seconds [ethernet]\n\
? (192.0.2.37) at 02:00:00:00:0b:02 on re0 expires in 1167 seconds [ethernet]\n";

        let posture = parse_freebsd_route_and_arp(route_out, arp_out, &[]);
        assert_eq!(posture.profile, NetworkProfile::Unknown);
        assert_eq!(posture.gateway_ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(posture.gateway_mac.as_deref(), Some("02:00:00:00:0a:01"));
        assert_eq!(
            posture.fingerprint.as_deref(),
            Some("gw-mac:02:00:00:00:0a:01")
        );
        assert!(!posture.is_home_safe);

        let away = parse_freebsd_route_and_arp(
            route_out,
            arp_out,
            &["gw-mac:aa:bb:cc:dd:ee:ff".to_owned()],
        );
        assert!(!away.is_home_safe);
    }
}

#[test]
fn unidentified_networks_and_legacy_ip_pins_never_unlock_admission() {
    let old = "gw-ip:192.168.1.1".to_string();
    for category in [NetworkProfile::Unknown, NetworkProfile::Public] {
        assert!(!evaluate_home_safety(category, Some(&old), std::slice::from_ref(&old)).0);
        assert!(!evaluate_home_safety(category, None, &[]).0);
    }
}

#[test]
fn only_the_selected_link_can_supply_trusted_gateway_evidence() {
    let routes = "Iface Destination Gateway Flags Ref Use Metric Mask\noutside 00000000 0101A8C0 0003 0 0 1 00000000\ninside 00000000 0101A8C0 0003 0 0 10 00000000";
    let arp = "header\n192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * inside";
    let trusted = vec!["gw-mac:aa:bb:cc:dd:ee:ff".to_owned()];
    for routes in [routes.to_owned(), routes.replace("0 0 1 ", "0 0 20 ")] {
        assert!(linux_on(Some("inside"), &routes, arp, &trusted).is_home_safe);
        assert!(!linux_on(Some("outside"), &routes, arp, &trusted).is_home_safe);
        assert!(!linux_on(Some("missing"), &routes, arp, &trusted).is_home_safe);
    }
    let bsd = "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0";
    let route = "gateway: 192.168.1.1\ninterface: en0";
    assert!(macos_on("en0", route, bsd, &trusted).is_home_safe);
    assert!(!macos_on("en1", route, bsd, &trusted).is_home_safe);
    assert!(!macos_on("en0", route, &bsd.replace("en0", "en1"), &trusted).is_home_safe);
    assert!(
        macos_on(
            "en0",
            route,
            "? (192.168.1.1) at 2:0:0:0:a:1 on en0",
            &["gw-mac:02:00:00:00:0a:01".to_owned()]
        )
        .is_home_safe
    );
    assert!(WINDOWS_POSTURE_SCRIPT.contains("Get-NetRoute -InterfaceIndex $selected"));
}

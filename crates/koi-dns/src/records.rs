use std::collections::HashMap;
use std::net::IpAddr;

use crate::state::DnsState;
use koi_common::integration::MdnsDiscoverySnapshot;

use crate::aliases::build_aliases;
use crate::safety::is_private_ip;
use crate::zone::DnsZone;

/// Aggregated local record sources used by the resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordsSnapshot {
    pub static_entries: HashMap<String, Vec<IpAddr>>,
    pub mdns_entries: HashMap<String, Vec<IpAddr>>,
}

pub fn build_snapshot(
    zone: &DnsZone,
    state: &DnsState,
    mdns: Option<&MdnsDiscoverySnapshot>,
) -> RecordsSnapshot {
    let static_entries = static_entries(zone, state);
    let mdns_records = mdns
        .map(|snapshot| snapshot.records.clone())
        .unwrap_or_default();
    let aliases = build_aliases(zone, &mdns_records);

    RecordsSnapshot {
        static_entries,
        mdns_entries: aliases.aliases,
    }
}

fn static_entries(zone: &DnsZone, state: &DnsState) -> HashMap<String, Vec<IpAddr>> {
    let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for entry in &state.entries {
        let Some(name) = zone.normalize_name(&entry.name) else {
            continue;
        };
        let Ok(ip) = entry.ip.parse() else {
            continue;
        };
        if !is_private_ip(&ip) {
            tracing::warn!(name, ip = %entry.ip, "Static entry resolves to non-local IP");
            continue;
        }
        map.entry(name).or_default().push(ip);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_entries_ignore_outside_zone() {
        let zone = DnsZone::new("lan").unwrap();
        let state = DnsState {
            entries: vec![crate::DnsEntry {
                name: "example.com".to_string(),
                ip: "10.0.0.1".to_string(),
                ttl: None,
            }],
        };
        let map = static_entries(&zone, &state);
        assert!(map.is_empty());
    }
}

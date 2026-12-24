//! Shared conventions for published offers and ambient discovery hints.
use super::lan::usable_address;
use koi_wire::{ExposurePolicy, Locality, OfferRow, sanitize_dns_label};
use std::net::IpAddr;

pub const MDNS_OWNER: &str = "mdns";
pub(crate) const KOI_ROUTE_SERVICE_TYPE: &str = "_koi-route._tcp";
pub(crate) const KOI_DOOR_SERVICE_TYPE: &str = "_koi-door._tcp";
pub(crate) const KOI_MCP_SERVICE_TYPE: &str = "_mcp._tcp";

// Mesh HTTPS publishes the front door's separate LAN offer, never its upstream.
pub(crate) fn announce_on_lan(offer: &OfferRow) -> bool {
    offer.owner != MDNS_OWNER
        && offer.exposure == ExposurePolicy::LanDiscoverable.as_str()
        && offer.locality == Locality::Lan.as_str()
        && offer.address.parse().is_ok_and(usable_address)
}

pub(crate) fn observed_address(offer: &OfferRow, kind: &str) -> Option<IpAddr> {
    if offer.owner != MDNS_OWNER || !offer.kind.eq_ignore_ascii_case(kind) || offer.port == 0 {
        return None;
    }
    let ip = offer.address.parse::<IpAddr>().ok()?;
    usable_address(ip).then_some(ip)
}

/// Only accept the actual wire form. Rewriting a conflicting instance
/// (e.g. "host (2)") into a roster label would change the intended peer.
/// This is a routing hint. Certmesh authenticates the endpoint separately.
pub(crate) fn route_hint(offer: &OfferRow) -> Option<(String, String, IpAddr)> {
    let ip = observed_address(offer, KOI_ROUTE_SERVICE_TYPE)?;
    let (prefix, machine) = offer.service_name.split_once("--")?;
    let label = |s: &str| {
        let clean = sanitize_dns_label(s);
        (!clean.is_empty() && clean.eq_ignore_ascii_case(s)).then_some(clean)
    };
    Some((label(prefix)?, label(machine)?, ip))
}

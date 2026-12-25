#![no_main]
use koi::{kernel::Kernel, network::dns::DnsZone};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static ZONE: OnceLock<std::sync::Arc<DnsZone>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let zone = ZONE.get_or_init(|| DnsZone::new("internal", Kernel::new()));
    let _ = zone.answer_wire_for_client(data, true);
    let _ = zone.answer_wire_for_client(data, false);
});

#![no_main]
use koi::network::mdns::MdnsCache;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cache = MdnsCache::new();
    let _ = cache.ingest_packet("lan", data, 1_766_620_800_000);
    let _ = cache.project();
});

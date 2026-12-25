#![no_main]
use koi::certmesh::transport::WireFrame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<WireFrame>(data);
});

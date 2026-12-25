#![no_main]
use koi::kernel::{Kernel, grant::CallerContext};
use koi_wire::QueryRequest;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static KERNEL: OnceLock<std::sync::Arc<Kernel>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let kernel = KERNEL.get_or_init(Kernel::new);
    if let Ok(req) = serde_json::from_slice::<QueryRequest>(data) {
        let _ = kernel.ask(&CallerContext::pond_read_only(), &req);
    }
});

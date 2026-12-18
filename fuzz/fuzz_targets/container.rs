#![no_main]
//! The certificate that carries a machine key in TLS.
use koi_certmesh_fuzz::container;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = container::machine_key(data) {
        assert_eq!(
            container::spki(&key).len(),
            container::SPKI_PREFIX.len() + 1952
        );
    }
});

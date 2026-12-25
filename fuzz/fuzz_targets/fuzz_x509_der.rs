#![no_main]
use koi::web_pki;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(pem) = std::str::from_utf8(data) {
        let _ = web_pki::certificate(pem);
        let _ = web_pki::root_valid(pem);
        let _ = web_pki::suffix_valid(pem, data, "internal");
    }
});

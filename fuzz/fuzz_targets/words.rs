#![no_main]
//! Typed recovery words.
use koi_certmesh_fuzz::words::Secret;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(secret) = Secret::from_words(text) {
            assert_eq!(Secret::from_words(&secret.words()).is_ok(), true);
        }
    }
});

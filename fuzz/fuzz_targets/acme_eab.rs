#![no_main]
//! The ACME server's external account binding reader (plan Phase 8): a
//! newAccount request a stranger sends to the guest issuer, its outer JWS
//! and the binding inside its payload. None panics on any input, and no
//! binding a fuzzer builds checks under the issuer's MAC key.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use koi_acme::jws;
use libfuzzer_sys::fuzz_target;

const URL: &str = "https://acme.home.internal:5644/acme/new-account";
/// A TEST MAC key the fuzzer does not see.
const KEY: [u8; 32] = [0x6b; 32];

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let Ok(outer) = serde_json::from_slice::<jws::FlattenedJws>(data) else {
        return;
    };
    let Ok(parsed) = jws::parse(&outer) else {
        return;
    };
    let fallback = jws::Jwk {
        kty: "EC".into(),
        crv: "P-256".into(),
        x: "x".into(),
        y: "y".into(),
    };
    let account = parsed.embedded_jwk().cloned().unwrap_or(fallback);
    let Ok(payload) = URL_SAFE_NO_PAD.decode(&outer.payload) else {
        return;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&payload) else {
        return;
    };
    let Some(binding) = value
        .get("externalAccountBinding")
        .and_then(|b| serde_json::from_value::<jws::ExternalBinding>(b.clone()).ok())
    else {
        return;
    };
    if let Ok(b) = jws::parse_binding(&binding, &account, URL) {
        assert!(!b.verify(&KEY), "a binding the fuzzer built checked");
    }
});

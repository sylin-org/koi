#![no_main]
//! The guest readers a stranger reaches (plan Phase 8): a binding request
//! on the issuer's link, a binding's key id and MAC from an ACME client,
//! the names an account asks for, a guest's account key, and a guest's
//! signing request on the signing-request route. None panics on any input.
//! Nothing a fuzzer builds is signed by an operator key, matches the
//! released binding's MAC, or obtains a name other than its guest's.
use koi_certmesh_fuzz::{
    messages::MAX_CALL,
    web::{guests, pki},
};
use libfuzzer_sys::fuzz_target;

const NOW: u64 = 1_800_000_000_000;

fuzz_target!(|data: &[u8]| {
    let f = koi_certmesh_fuzz::guest_fixture();
    // A signing request (CSR route), signed with the suffix authority.
    let host = format!("gw.{}", f.roster.authority.suffix);
    let _ = pki::guest_certificate(
        &f.suffix_authority,
        &f.suffix_key,
        std::slice::from_ref(&host),
        Some(data),
        NOW,
        guests::MANUAL_CERTIFICATE,
    );
    if data.len() > MAX_CALL {
        return;
    }
    if let Ok(call) = serde_json::from_slice::<serde_json::Value>(data) {
        assert!(guests::check_binding_request(&f.roster, &f.me, &call, NOW).is_err());
    }
    let text = String::from_utf8_lossy(data);
    let mut parts = text.splitn(3, '.');
    let (a, b, c) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    if let Some(point) = guests::point_of_jwk(a, b) {
        let _ = guests::thumbprint(&point);
        let mut desk = f.desk.lock().unwrap();
        assert!(
            desk.redeem(c, point, &|k: &[u8]| k == data, NOW).is_err(),
            "a guessed binding was redeemed"
        );
    }
    let desk = f.desk.lock().unwrap();
    let names: Vec<String> = text.split(',').map(str::to_owned).collect();
    if let Ok(granted) = guests::authorize(&desk, &f.roster, a, &names) {
        assert_eq!(granted, vec![host]);
    }
});

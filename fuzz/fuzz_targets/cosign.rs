#![no_main]
//! A security-key signature blob as relayed from the SSH agent.
use koi_certmesh_fuzz::{cosign, document::Cosigner};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut point = [0u8; 65];
    point[0] = 4;
    let cosigner = Cosigner {
        point,
        application: "ssh:".into(),
    };
    let _ = cosign::verify(&cosigner, b"koi-certmesh fuzz message", data);
});

#![no_main]
//! Proofs and stamps offered to a member that holds a fixed genesis. The
//! input is a list of frames, each prefixed by a 3-byte length.
use koi_certmesh_fuzz::{chain, fixture, request};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn frames(mut data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while data.len() >= 3 && out.len() < 8 {
        let n = (usize::from(data[0]) << 16 | usize::from(data[1]) << 8 | usize::from(data[2]))
            .min(data.len() - 3);
        out.push(&data[3..3 + n]);
        data = &data[3 + n..];
    }
    out
}

fuzz_target!(|data: &[u8]| {
    static FIXTURE: OnceLock<(chain::Held, Vec<u8>)> = OnceLock::new();
    let (held, genesis) = FIXTURE.get_or_init(|| {
        let (pin, genesis, _) = fixture();
        (chain::Held::found(pin, &genesis).unwrap(), genesis)
    });
    let mut held = held.clone();
    let offered = frames(data);
    let _ = held.offer(&offered);
    let mut with_genesis = vec![genesis.as_slice()];
    with_genesis.extend(offered.iter().copied());
    let _ = held.offer(&with_genesis);
    let _ = chain::verify_stamp(&held, data);
    let _ = chain::verify_genesis(&held.pin, data);
    let _ = request::verify_request(&held.pin, data);
});

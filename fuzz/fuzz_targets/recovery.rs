#![no_main]
//! Plan Phase 6: what recovery reads from a member, or from anyone at an
//! address it asks. The first byte picks the reader:
//! - even: a challenge's evidence. The rest is sealed for a fixed recovery
//!   key and binding, so the reader behind the encryption (the frames, then
//!   the proof the key must have signed before anything is signed) sees any
//!   bytes, in words mode and in standby mode.
//! - odd: what a member shows the holder, read as the recovery part's
//!   messages (proof, kept rosters, refusals), then sorted by `gather`,
//!   which checks each kept roster against the chain.
//!
//! Any input ends in a result, never a panic. Test values from fixed seeds.
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use koi_certmesh_fuzz::{document, fixture, messages, recovery};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const BINDING: document::Hash = [0x5a; 32];

fuzz_target!(|data: &[u8]| {
    static FIXED: OnceLock<(document::Hash, PqdsaKeyPair)> = OnceLock::new();
    let (pin, key) = FIXED.get_or_init(|| {
        // The fixture's recovery key (its seed is a test value).
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x11; 32]).unwrap();
        (fixture().0, key)
    });
    let public = document::PublicKey::from_slice(key.public_key().as_ref()).unwrap();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        let sealed = recovery::seal_bytes(&public, &BINDING, rest.to_vec()).unwrap();
        let tag = recovery::tag(&public, &BINDING);
        for pin in [None, Some(*pin)] {
            let holder = recovery::Holder { key, pin };
            let _ = holder.opens(&BINDING, &tag, &sealed);
        }
        // A wrong tag or a bit flipped in the sealed bytes never opens.
        let holder = recovery::Holder { key, pin: None };
        assert!(!holder.opens(&BINDING, &[0; 32], &sealed));
        let mut flipped = sealed.clone();
        flipped[0] ^= 1;
        assert!(!holder.opens(&BINDING, &tag, &flipped));
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let shown = runtime.block_on(async {
        let mut r = rest;
        let mut shown = recovery::Shown {
            at: "127.0.0.1:1".parse().unwrap(),
            member: [1; 32],
            proof: Vec::new(),
            kept: Vec::new(),
            refuses: Vec::new(),
        };
        while let Ok(Some(m)) = messages::read(&mut r, messages::Part::Recovery, None).await {
            match m {
                messages::Message::Proof(p) => shown.proof = p,
                messages::Message::Kept(k) => shown.kept = k,
                messages::Message::Refuses(k) => shown.refuses = k,
                _ => {}
            }
        }
        shown
    });
    for pin in [None, Some(*pin)] {
        if let Ok(g) = recovery::gather(&[public.id()], pin, std::slice::from_ref(&shown)) {
            let _ = (g.answered(), g.few_answered(), g.shown_removed());
            let _ = g.restorable(g.as_of(u64::MAX));
        }
    }
});

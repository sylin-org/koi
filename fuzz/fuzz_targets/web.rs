#![no_main]
//! The web branch's readers (plan Phase 7): a member's web call on a
//! Joined link, a keeper's answer to it, an authority or revocation list a
//! peer or the roster carries, and the authorities a member saw, which the
//! root step reads. None panics on any input. Nothing a fuzzer builds
//! verifies as signed by the fixed mesh's suffix authority, so no answer is
//! taken and nothing is refused by the root step.
use koi_certmesh_fuzz::{
    messages::MAX_CALL,
    web::{self, pki},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let f = koi_certmesh_fuzz::web_fixture();
    let _ = pki::Info::read(data);
    if f.roster.revocations.as_deref() != Some(data) {
        assert!(pki::revoked_serials(data, &f.suffix_authority).is_err());
    }
    assert!(web::distrusted(&f.roster, &[data.to_vec()]).is_empty());
    if data.len() > MAX_CALL {
        return;
    }
    if let Ok(call) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = f.branch.answer(&f.roster, &f.me, &f.me, &call);
        assert!(f.branch.take_renewed(&f.roster, &f.me, &call).is_err());
        f.branch.take_chain(&f.roster, &call);
    }
});

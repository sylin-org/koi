#![no_main]
//! A member's call on a Joined link (plan Phase 5, grants): any bytes a
//! member sends, up to the call limit, end in one grantable operation or a
//! refusal, never a panic. What a call names is the only thing read; an
//! operation it names is one a machine grants, and the call a member makes
//! for it reads back as that operation.
use koi_certmesh_fuzz::{grants, messages::MAX_CALL};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_CALL {
        return;
    }
    if let Ok(op) = grants::parse_call(data) {
        assert!(grants::OPERATIONS.contains(&op));
        assert_eq!(grants::parse_call(&grants::call(op)), Ok(op));
    }
});

#![no_main]
//! The root-run web-root step's readers (plan row 0.10, Linux): the staged
//! proof, which Koi's own account writes, and the step's record. Neither
//! panics on any input; a staged proof that is not one for the fixed mesh
//! allows nothing, and whatever record parses writes back to the same.
use koi_certmesh_fuzz::web_root::{Record, web_root_of_staged};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (pin, _, _) = koi_certmesh_fuzz::fixture();
    // The fixed mesh carries no web root, so nothing a fuzzer builds is
    // allowed.
    assert!(web_root_of_staged(&pin, data).is_err());
    if let Ok(record) = Record::parse(data) {
        assert_eq!(Record::parse(&record.to_bytes()).ok(), Some(record));
    }
});

#![no_main]
//! The join string (review section 7). Whatever parses formats back to a
//! string that parses to the same value.
use koi_certmesh_fuzz::join_string::JoinString;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(parsed) = JoinString::parse(text) {
        assert_eq!(JoinString::parse(&parsed.format()), Ok(parsed));
    }
});

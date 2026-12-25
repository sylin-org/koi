#![no_main]
use koi_wire::member::Preface;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Some(parsed) = Preface::parse(text) {
            let rendered = parsed.line();
            assert_eq!(Preface::parse(&rendered), Some(parsed));
        }
    }
});

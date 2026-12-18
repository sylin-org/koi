#![no_main]
//! The peer port's message table (ADR-048 section 14): every part of a
//! conversation, with a proof checked frame by frame against a fixed pin and
//! unchecked. Any input ends in a message or an error, within the row's
//! limits, never a panic, and what was read encodes to the same bytes.
use koi_certmesh_fuzz::{fixture, messages};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fuzz_target!(|data: &[u8]| {
    static PIN: OnceLock<koi_certmesh_fuzz::document::Hash> = OnceLock::new();
    let pin = PIN.get_or_init(|| fixture().0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        for part in [
            messages::Part::Opening,
            messages::Part::Knock,
            messages::Part::Recovery,
            messages::Part::Link,
        ] {
            for checked in [Some(pin), None] {
                let mut r = data;
                loop {
                    let before = r.len();
                    match messages::read(&mut r, part, checked).await {
                        Ok(Some(m)) => {
                            let used = &data[data.len() - before..data.len() - r.len()];
                            assert_eq!(messages::encode(&m), used);
                        }
                        _ => break,
                    }
                }
            }
        }
    });
});

//! Deterministic cross-platform fuzz-target regression suite covering all six
//! untrusted parser boundaries mirrored in `fuzz/fuzz_targets/`.

#![allow(clippy::unwrap_used)]

use koi::{
    certmesh::transport::WireFrame,
    kernel::{Kernel, grant::CallerContext},
    network::{dns::DnsZone, mdns::MdnsCache},
    web_pki,
};
use koi_wire::{QueryRequest, member::Preface};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = (self.next_u64() as usize) % (max_len + 1);
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }
}

#[test]
fn dns_packet_parser_never_panics_on_adversarial_or_random_bytes() {
    let zone = DnsZone::new("internal", Kernel::new());
    let seeds: &[&[u8]] = &[
        b"",
        b"\x00",
        &[0xff; 12],
        // Self-referential DNS compression pointer loop
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01",
        // Oversized label length past packet end
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x3f\x61\x62",
    ];
    for seed in seeds {
        let _ = zone.answer_wire_for_client(seed, true);
        let _ = zone.answer_wire_for_client(seed, false);
    }
    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    for _ in 0..1_000 {
        let data = rng.bytes(512);
        let _ = zone.answer_wire_for_client(&data, true);
        let _ = zone.answer_wire_for_client(&data, false);
    }
}

#[test]
fn mdns_packet_parser_never_panics_and_remains_bounded() {
    let mut cache = MdnsCache::new();
    let seeds: &[&[u8]] = &[
        b"",
        &[0x00; 12],
        &[0xff; 64],
        b"\x00\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\xc0\x0c\x00\x0c\x00\x01\x00\x00\x00\x78\x00\x02\xc0\x0c",
    ];
    for (i, seed) in seeds.iter().enumerate() {
        let _ = cache.ingest_packet("lan", seed, 1_000 + i as u64);
    }
    let mut rng = XorShift64(0x243f_6a88_85a3_08d3);
    for i in 0..1_000u64 {
        let data = rng.bytes(512);
        let _ = cache.ingest_packet("lan", &data, 10_000 + i);
    }
    let (rows, offers) = cache.project();
    assert!(rows.len() <= 2048);
    assert!(offers.len() <= 2048);
}

#[test]
fn peer_wire_frame_decoder_rejects_arbitrary_inputs_without_panic() {
    let seeds: &[&[u8]] = &[
        b"",
        b"{}",
        b"null",
        br#"{"type":"Hello","version":255}"#,
        br#"{"type":"Auth","transcript_sig":"not-valid-base64!!!"}"#,
        br#"{"type":"RosterProof","chain":[]}"#,
    ];
    for seed in seeds {
        let _ = serde_json::from_slice::<WireFrame>(seed);
    }
    let mut rng = XorShift64(0xb7e1_5162_8aed_2a6a);
    for _ in 0..1_000 {
        let data = rng.bytes(512);
        let _ = serde_json::from_slice::<WireFrame>(&data);
    }
}

#[test]
fn koi2_preface_parser_round_trips_or_rejects_cleanly() {
    let key = "a".repeat(64);
    let seeds = [
        String::new(),
        "KOI/2 accept demo\n".to_owned(),
        "KOI/2 accept koi\n".to_owned(),
        format!("KOI/2 connect demo.node.internal {key}\n"),
        format!("KOI/2 member demo.node.internal {key} {key}\n"),
        format!("KOI/2 member demo.node.internal {key} {key}\r\n"),
        "KOI/2 ".repeat(100),
        "KOI/2 accept demo\0\n".to_owned(),
    ];
    for s in &seeds {
        if let Some(parsed) = Preface::parse(s) {
            assert_eq!(Preface::parse(&parsed.line()), Some(parsed));
        }
    }
    let mut rng = XorShift64(0x6a09_e667_f3bc_c908);
    for _ in 0..1_000 {
        let data = rng.bytes(512);
        if let Ok(text) = std::str::from_utf8(&data)
            && let Some(parsed) = Preface::parse(text)
        {
            assert_eq!(Preface::parse(&parsed.line()), Some(parsed));
        }
    }
}

#[test]
fn x509_web_pki_parser_fails_closed_on_malformed_pem_and_der() {
    let seeds: &[&str] = &[
        "",
        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\nextra",
        "-----BEGIN CERTIFICATE-----\n\x00\n-----END CERTIFICATE-----",
    ];
    for pem in seeds {
        assert!(!web_pki::root_valid(pem));
        assert!(!web_pki::suffix_valid(pem, pem.as_bytes(), "internal"));
    }
    let mut rng = XorShift64(0xbb67_ae85_84ca_a73b);
    for _ in 0..1_000 {
        let data = rng.bytes(512);
        if let Ok(text) = std::str::from_utf8(&data) {
            let _ = web_pki::certificate(text);
            assert!(!web_pki::root_valid(text));
            assert!(!web_pki::suffix_valid(text, &data, "internal"));
        }
    }
}

#[test]
fn linqr_query_parser_and_eval_fail_closed_on_hostile_json() {
    let kernel = Kernel::new();
    let pond = CallerContext::pond_read_only();
    let seeds: &[&[u8]] = &[
        b"",
        b"{}",
        br#"{"source":"machines","output":"rows","query":{}}"#,
        br#"{"source":"services","output":"rows","query":{"filter":{"field":"unknown","op":"eq","value":1}}}"#,
        br#"{"source":"services","output":"rows","query":{"limit":18446744073709551615}}"#,
        br#"{"source":"services","output":"rows","query":{},"extra":true}"#,
    ];
    for seed in seeds {
        if let Ok(req) = serde_json::from_slice::<QueryRequest>(seed) {
            let _ = kernel.ask(&pond, &req);
        }
    }
    let mut rng = XorShift64(0x3c6e_f372_fe94_f82b);
    for _ in 0..1_000 {
        let data = rng.bytes(512);
        if let Ok(req) = serde_json::from_slice::<QueryRequest>(&data) {
            let _ = kernel.ask(&pond, &req);
        }
    }
}

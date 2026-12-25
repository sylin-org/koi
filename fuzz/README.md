# Koi Fuzz Targets

This directory contains `cargo-fuzz` (LibFuzzer) harnesses for every untrusted network, IPC, certificate, and query boundary in Koi:

| Target | Untrusted Boundary | Entrypoint |
| :--- | :--- | :--- |
| `fuzz_dns_packet` | Local DNS UDP/TCP queries (`:53`) | `koi::network::dns::DnsZone::answer_wire_for_client` |
| `fuzz_mdns_packet` | LAN multicast DNS-SD packets (`224.0.0.251:5353`) | `koi::network::mdns::MdnsCache::ingest_packet` |
| `fuzz_peer_frame` | Certmesh peer wire frames (`:5642`, `koi-peer/2`) | `serde_json::from_slice::<koi::certmesh::transport::WireFrame>` |
| `fuzz_koi2_preface` | Local `KOI/2` member IPC preface lines | `koi_wire::member::Preface::parse` |
| `fuzz_x509_der` | Web Root / Suffix Intermediate X.509 PEM & DER | `koi::web_pki::{certificate, root_valid, suffix_valid}` |
| `fuzz_linqr_query` | `POST /v1/query` & MCP `linqr-wire` query JSON | `serde_json::from_slice::<QueryRequest>` + `Kernel::ask` |

## Running with `cargo-fuzz` (nightly + LLVM sanitizer)

```sh
cargo +nightly fuzz run fuzz_dns_packet -- -max_total_time=60
cargo +nightly fuzz run fuzz_mdns_packet -- -max_total_time=60
cargo +nightly fuzz run fuzz_peer_frame -- -max_total_time=60
cargo +nightly fuzz run fuzz_koi2_preface -- -max_total_time=60
cargo +nightly fuzz run fuzz_x509_der -- -max_total_time=60
cargo +nightly fuzz run fuzz_linqr_query -- -max_total_time=60
```

## Deterministic CI Regression Suite

Every normal `cargo test --workspace` run (Windows, Linux, macOS, stable Rust) also exercises all six parser boundaries against adversarial edge cases and deterministic mutated byte streams in [`crates/koi/tests/fuzz_targets.rs`](../crates/koi/tests/fuzz_targets.rs).

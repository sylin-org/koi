//! Live cryptographic posture diagnostics and CycloneDX 1.6 CBOM export
//! (`GET /v1/crypto/posture` and `GET /v1/crypto/cbom`).
//!
//! Exports only public algorithm metadata, aggregate handshake telemetry, and
//! custody capability summaries — never private keys, tokens, or peer IPs.

use super::*;
use crate::platform::custody::probe_custody_capabilities;
use koi_wire::KeySealing;

pub(super) async fn crypto_posture(State(state): State<HttpState>) -> Response {
    let body = build_crypto_posture(&state);
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

pub(super) async fn crypto_cbom(State(state): State<HttpState>) -> Response {
    let body = build_cyclonedx_cbom(&state);
    (
        [
            (
                header::CONTENT_TYPE,
                "application/vnd.cyclonedx+json; version=1.6",
            ),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"koi-cbom-1.6.json\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(body),
    )
        .into_response()
}

/// Builds the human-readable and machine-parseable live cryptographic posture view.
pub(crate) fn build_crypto_posture(state: &HttpState) -> Value {
    build_posture_from_kernel(&state.kernel, state.providers.https_pond.as_deref())
}

/// Builds live cryptographic posture directly from kernel + optional HTTPS handle
/// (shared across HTTP `/v1/crypto/posture` and MCP `koi_crypto_posture`).
pub(crate) fn build_posture_from_kernel(kernel: &Kernel, pond: Option<&HttpsPondHandle>) -> Value {
    let status = kernel.status();
    let counters = status.counters.clone().unwrap_or_default();
    let sealing_active = status.key_sealing == Some(KeySealing::Sealed);
    let custody = probe_custody_capabilities(sealing_active);
    let https_info = pond.map(|h| h.info()).unwrap_or_default();

    let total_hs = counters
        .tls_handshakes_pq
        .saturating_add(counters.tls_handshakes_classical);
    let pq_ratio_pct = if total_hs == 0 {
        100.0
    } else {
        ((counters.tls_handshakes_pq as f64) * 100.0 / (total_hs as f64) * 10.0).round() / 10.0
    };

    let machines = status.counts.get("machines").copied().unwrap_or(0);
    let links_snap = kernel.store().links.snapshot();
    let joined_links = links_snap
        .rows
        .iter()
        .filter(|l| l.state == "joined" && l.address_proven)
        .count();

    json!({
        "quantum_ready": true,
        "summary": "Post-quantum ML-DSA-65 identity and hybrid ML-KEM TLS 1.3 active (zero downgrade on Koi-to-Koi links)",
        "peer_transport": {
            "protocol": "koi-peer/2",
            "identity_algorithm": "ML-DSA-65",
            "fips_standard": "FIPS-204",
            "key_exchange_policy": "pq_only",
            "allowed_kx_groups": [
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "SecP384r1MLKEM1024"
            ],
            "classical_downgrade_allowed": false
        },
        "web_front_door": {
            "active": https_info.active,
            "tls_version": "TLSv1.3",
            "preferred_kx_group": "X25519MLKEM768",
            "cert_algorithm": "ECDSA-P256",
            "dual_stack_pq_resolver_ready": true,
            "hot_swap_zero_drop_rotation": true,
            "spiffe_uri_san": true,
            "revocation_available": https_info.web_revocation_available,
            "acme_ari_rfc9773": true,
            "handshakes_pq": counters.tls_handshakes_pq,
            "handshakes_classical": counters.tls_handshakes_classical,
            "pq_ratio_pct": pq_ratio_pct
        },
        "ssh_ca": {
            "algorithm": "Ed25519",
            "cert_format": "ssh-ed25519-cert-v01@openssh.com"
        },
        "recovery_root": {
            "primary_algorithm": "ML-DSA-65",
            "agile_backup_derivation_ready": true,
            "card_encryption": "PBKDF2-HMAC-SHA256-210k+AES-256-GCM"
        },
        "custody": custody,
        "fleet": {
            "machines": machines,
            "joined_links": joined_links,
            "version": status.version,
            "git_revision": status.build.as_ref().and_then(|b| b.git_revision.clone())
        }
    })
}

/// Generates a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON document
/// reflecting this daemon's live algorithms, key exchange policy, and telemetry.
pub(crate) fn build_cyclonedx_cbom(state: &HttpState) -> Value {
    build_cbom_from_kernel(&state.kernel)
}

pub(crate) fn build_cbom_from_kernel(kernel: &Kernel) -> Value {
    let status = kernel.status();
    let counters = status.counters.clone().unwrap_or_default();
    let timestamp = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "name": "koi",
                "version": status.version
            }
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "ML-DSA-65",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "parameterSetIdentifier": "65",
                        "nistQuantumSecurityLevel": 3,
                        "classicalSecurityLevel": 192,
                        "cryptoFunctions": ["keygen", "sign", "verify"]
                    },
                    "oid": "2.16.840.1.101.3.4.3.18"
                },
                "properties": [
                    { "name": "koi:usage", "value": "certmesh-roster-and-peer-identity" },
                    { "name": "koi:standard", "value": "NIST FIPS 204" }
                ]
            },
            {
                "type": "cryptographic-asset",
                "name": "X25519MLKEM768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "768",
                        "nistQuantumSecurityLevel": 3,
                        "classicalSecurityLevel": 128,
                        "cryptoFunctions": ["encapsulate", "decapsulate"]
                    }
                },
                "properties": [
                    { "name": "koi:usage", "value": "tls13-hybrid-key-exchange" },
                    { "name": "koi:standard", "value": "NIST FIPS 203 / RFC 10024" },
                    { "name": "koi:peer_downgrade_allowed", "value": "false" },
                    { "name": "koi:handshakes_pq", "value": counters.tls_handshakes_pq.to_string() },
                    { "name": "koi:handshakes_classical", "value": counters.tls_handshakes_classical.to_string() }
                ]
            },
            {
                "type": "cryptographic-asset",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "256",
                        "mode": "gcm",
                        "nistQuantumSecurityLevel": 1,
                        "classicalSecurityLevel": 256,
                        "cryptoFunctions": ["encrypt", "decrypt"]
                    }
                },
                "properties": [
                    { "name": "koi:usage", "value": "tls13-record-layer-and-recovery-card" }
                ]
            },
            {
                "type": "cryptographic-asset",
                "name": "SHA-256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "hash",
                        "parameterSetIdentifier": "256",
                        "nistQuantumSecurityLevel": 1,
                        "classicalSecurityLevel": 128,
                        "cryptoFunctions": ["digest"]
                    },
                    "oid": "2.16.840.1.101.3.4.2.1"
                },
                "properties": [
                    { "name": "koi:usage", "value": "roster-hashing-hkdf-and-mdns-tags" }
                ]
            },
            {
                "type": "cryptographic-asset",
                "name": "ECDSA-P256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "secp256r1",
                        "nistQuantumSecurityLevel": 0,
                        "classicalSecurityLevel": 128,
                        "cryptoFunctions": ["keygen", "sign", "verify"]
                    }
                },
                "properties": [
                    { "name": "koi:usage", "value": "browser-compatible-web-pki-leaf-and-crl" },
                    { "name": "koi:migration_note", "value": "dual-stack RFC 9881 ML-DSA resolver ready" }
                ]
            },
            {
                "type": "cryptographic-asset",
                "name": "Ed25519",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "edwards25519",
                        "nistQuantumSecurityLevel": 0,
                        "classicalSecurityLevel": 128,
                        "cryptoFunctions": ["keygen", "sign", "verify"]
                    }
                },
                "properties": [
                    { "name": "koi:usage", "value": "openssh-ca-host-and-user-certificates" }
                ]
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::Kernel;

    #[test]
    fn posture_and_cyclonedx_cbom_report_live_pq_telemetry() {
        let kernel = Kernel::new();
        kernel.metrics().inc_tls_handshake(true);
        kernel.metrics().inc_tls_handshake(true);
        kernel.metrics().inc_tls_handshake(false);
        let (_tx, rx) = watch::channel(false);
        let state = HttpState {
            kernel,
            providers: HttpProviders::default(),
            default_caller: CallerContext::local_operator(),
            shutdown: rx,
            token_required: false,
            acme: acme::AcmeStore::new(),
            ssh_ca: ssh_ca::SshCaState::new(),
            jwt_svid: identity::JwtSvidState::new(),
        };

        let posture = build_crypto_posture(&state);
        assert_eq!(posture["quantum_ready"], true);
        assert_eq!(posture["peer_transport"]["key_exchange_policy"], "pq_only");
        assert_eq!(posture["web_front_door"]["handshakes_pq"], 2);
        assert_eq!(posture["web_front_door"]["handshakes_classical"], 1);
        assert_eq!(posture["web_front_door"]["pq_ratio_pct"], 66.7);

        let cbom = build_cyclonedx_cbom(&state);
        assert_eq!(cbom["bomFormat"], "CycloneDX");
        assert_eq!(cbom["specVersion"], "1.6");
        let components = cbom["components"].as_array().unwrap();
        assert!(components.iter().any(|c| c["name"] == "ML-DSA-65"));
        assert!(components.iter().any(|c| c["name"] == "X25519MLKEM768"));
    }
}

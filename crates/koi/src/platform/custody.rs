//! Pluggable hardware key custody & operator approval provider abstraction.
//!
//! Keeps key sealing (`platform/seal.rs`) and future hardware attestation
//! (TPM 2.0, FIDO2/WebAuthn hardware keys, Apple Secure Enclave) behind a
//! uniform, `#![forbid(unsafe_code)]`, read-only-probeable contract.

use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

/// Custody mechanism protecting local Certmesh private state or approving ceremonies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyBackendKind {
    FilesystemOnly,
    OsKeySealing,
    Tpm2Device,
    Fido2HardwareKey,
    AppleSecureEnclave,
}

impl CustodyBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FilesystemOnly => "filesystem_only",
            Self::OsKeySealing => "os_key_sealing",
            Self::Tpm2Device => "tpm2_device",
            Self::Fido2HardwareKey => "fido2_hardware_key",
            Self::AppleSecureEnclave => "apple_secure_enclave",
        }
    }

    pub fn is_hardware_backed(self) -> bool {
        matches!(
            self,
            Self::Tpm2Device | Self::Fido2HardwareKey | Self::AppleSecureEnclave
        )
    }
}

/// Read-only capability snapshot surfaced for governance diagnostics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyCapabilityReport {
    pub active_backend: CustodyBackendKind,
    pub available_backends: Vec<CustodyBackendKind>,
    pub hardware_backed: bool,
    pub tpm2_device_present: bool,
    pub detail: String,
}

/// Signed attestation produced by a hardware or OS custody provider over a ceremony challenge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyAttestation {
    pub backend: CustodyBackendKind,
    pub credential_id: String,
    pub signature: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum CustodyError {
    #[error("custody backend `{0}` is not available on this host")]
    Unavailable(String),
    #[error("operator presence or hardware approval rejected: {0}")]
    Rejected(String),
}

/// Pluggable approval / attestation provider for high-assurance operator ceremonies.
pub trait HardwareApprovalProvider: Send + Sync {
    fn backend(&self) -> CustodyBackendKind;
    fn attest_challenge(&self, challenge: &[u8]) -> Result<CustodyAttestation, CustodyError>;
}

/// Probes read-only OS hardware-custody indicators (never mutating device state).
pub fn probe_custody_capabilities(sealing_active: bool) -> CustodyCapabilityReport {
    let mut available = vec![CustodyBackendKind::FilesystemOnly];
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    available.push(CustodyBackendKind::OsKeySealing);

    let tpm2_device_present = detect_tpm2_device();
    if tpm2_device_present {
        available.push(CustodyBackendKind::Tpm2Device);
    }
    #[cfg(target_os = "macos")]
    {
        available.push(CustodyBackendKind::AppleSecureEnclave);
    }

    let active_backend = if sealing_active {
        if tpm2_device_present {
            CustodyBackendKind::Tpm2Device
        } else {
            CustodyBackendKind::OsKeySealing
        }
    } else {
        CustodyBackendKind::FilesystemOnly
    };

    let detail = match active_backend {
        CustodyBackendKind::FilesystemOnly => {
            "Standard 0600 filesystem custody (opt-in --seal-keys enables OS/TPM sealing)"
                .to_owned()
        }
        CustodyBackendKind::OsKeySealing => "OS-managed local key sealing active".to_owned(),
        CustodyBackendKind::Tpm2Device => {
            "Hardware TPM 2.0 device detected alongside sealed custody".to_owned()
        }
        CustodyBackendKind::Fido2HardwareKey => {
            "FIDO2 hardware presence approval active".to_owned()
        }
        CustodyBackendKind::AppleSecureEnclave => "Apple Secure Enclave custody active".to_owned(),
    };

    CustodyCapabilityReport {
        active_backend,
        available_backends: available,
        hardware_backed: active_backend.is_hardware_backed(),
        tpm2_device_present,
        detail,
    }
}

fn detect_tpm2_device() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = Path::new("");
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockFido2Provider;
    impl HardwareApprovalProvider for MockFido2Provider {
        fn backend(&self) -> CustodyBackendKind {
            CustodyBackendKind::Fido2HardwareKey
        }
        fn attest_challenge(&self, challenge: &[u8]) -> Result<CustodyAttestation, CustodyError> {
            if challenge.is_empty() {
                return Err(CustodyError::Rejected("empty challenge".into()));
            }
            Ok(CustodyAttestation {
                backend: self.backend(),
                credential_id: "yubikey-slot-1".into(),
                signature: challenge.to_vec(),
            })
        }
    }

    #[test]
    fn custody_probe_and_pluggable_hardware_provider_work_cleanly() {
        let unsealed = probe_custody_capabilities(false);
        assert_eq!(unsealed.active_backend, CustodyBackendKind::FilesystemOnly);
        assert!(!unsealed.hardware_backed);
        assert!(
            unsealed
                .available_backends
                .contains(&CustodyBackendKind::FilesystemOnly)
        );

        let sealed = probe_custody_capabilities(true);
        assert_ne!(sealed.active_backend, CustodyBackendKind::FilesystemOnly);

        let mock = MockFido2Provider;
        let att = mock.attest_challenge(b"ceremony-nonce").unwrap();
        assert_eq!(att.backend, CustodyBackendKind::Fido2HardwareKey);
        assert!(att.backend.is_hardware_backed());
        assert!(mock.attest_challenge(b"").is_err());
    }
}

//! One root in the machine's trust store, named by its DER bytes.
//!
//! The trust domain alone talks to the operating system's store. A caller
//! that has already decided which root belongs there, such as Certmesh's
//! root-run web-root step, installs, finds and removes it through these
//! calls and never names the store's library itself.

use crate::TrustError;
use os_truststore::Cert;

fn parse(der: &[u8]) -> Result<Cert, TrustError> {
    Cert::from_der(der).map_err(|error| TrustError::InvalidCertificate(error.to_string()))
}

fn platform(error: impl std::fmt::Display) -> TrustError {
    TrustError::Platform(error.to_string())
}

/// The SHA-256 fingerprint of a DER certificate, in lowercase hex.
pub fn fingerprint_hex(der: &[u8]) -> Result<String, TrustError> {
    Ok(parse(der)?.fingerprint_hex())
}

/// Whether the machine's store holds this root now.
pub fn is_installed(der: &[u8]) -> Result<bool, TrustError> {
    os_truststore::is_installed(&parse(der)?).map_err(platform)
}

/// Install this root in the machine's store under `label`.
pub fn install(der: &[u8], label: &str) -> Result<(), TrustError> {
    os_truststore::Install::new(&parse(der)?)
        .label(label)
        .run()
        .map(|_| ())
        .map_err(platform)
}

/// Remove this root from the machine's store.
pub fn uninstall(der: &[u8]) -> Result<(), TrustError> {
    os_truststore::uninstall(&parse(der)?).map_err(platform)
}

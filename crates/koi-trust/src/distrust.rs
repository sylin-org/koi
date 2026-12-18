//! System-wide distrust of the authorities a mesh removed (plan row 0.2).
//!
//! - Windows: the machine's Untrusted Certificates store (`Disallowed`).
//!   Chrome and Edge refuse a chain through an authority there, and
//!   CryptoAPI marks the chain `ExplicitDistrust`; Schannel as `curl.exe`
//!   uses it did not refuse (row 0.2, Windows half).
//! - Linux has no system-wide distrust: the root step writes Chromium's
//!   policy instead (`browser_policy`).
//!
//! [`apply`] makes the store hold exactly `wanted` among the certificates
//! Koi put there, named in `record`. Certificates anyone else put there are
//! never touched.

use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use crate::TrustError;

/// What one [`apply`] changed, and what Koi holds there now.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Applied {
    pub added: usize,
    pub removed: usize,
    pub held: usize,
}

fn platform(error: impl std::fmt::Display) -> TrustError {
    TrustError::Platform(error.to_string())
}

/// Koi's distrusted certificates, as recorded. A missing record is none.
fn read_record(record: &Path) -> Result<Vec<Vec<u8>>, TrustError> {
    let text = match std::fs::read_to_string(record) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(platform(e)),
    };
    let list: Vec<String> = serde_json::from_str(&text).map_err(platform)?;
    list.iter()
        .map(|b| STANDARD.decode(b).map_err(platform))
        .collect()
}

fn write_record(record: &Path, held: &[Vec<u8>]) -> Result<(), TrustError> {
    let list: Vec<String> = held.iter().map(|d| STANDARD.encode(d)).collect();
    let tmp = record.with_extension("koi-tmp");
    std::fs::write(&tmp, serde_json::to_vec(&list).map_err(platform)?).map_err(platform)?;
    std::fs::rename(&tmp, record).map_err(platform)
}

/// Distrust exactly `wanted` (DER certificates) among Koi's entries. The
/// record is written after each change, so a failure part-way leaves it
/// naming what the store holds of Koi's.
pub fn apply(wanted: &[Vec<u8>], record: &Path) -> Result<Applied, TrustError> {
    let mut held = read_record(record)?;
    let mut applied = Applied::default();
    let new: Vec<&Vec<u8>> = wanted.iter().filter(|d| !held.contains(d)).collect();
    for der in new {
        store::add(der)?;
        held.push(der.clone());
        applied.added += 1;
        write_record(record, &held)?;
    }
    let gone: Vec<Vec<u8>> = held
        .iter()
        .filter(|d| !wanted.contains(d))
        .cloned()
        .collect();
    for der in gone {
        store::remove(&der)?;
        held.retain(|d| *d != der);
        applied.removed += 1;
        write_record(record, &held)?;
    }
    applied.held = held.len();
    Ok(applied)
}

#[cfg(windows)]
mod store {
    use schannel::cert_context::CertContext;
    use schannel::cert_store::{CertAdd, CertStore};

    use super::platform;
    use crate::TrustError;

    fn open() -> Result<CertStore, TrustError> {
        CertStore::open_local_machine("Disallowed").map_err(platform)
    }

    pub fn add(der: &[u8]) -> Result<(), TrustError> {
        let cert =
            CertContext::new(der).map_err(|e| TrustError::InvalidCertificate(e.to_string()))?;
        open()?
            .add_cert(&cert, CertAdd::ReplaceExisting)
            .map(|_| ())
            .map_err(platform)
    }

    pub fn remove(der: &[u8]) -> Result<(), TrustError> {
        let store = open()?;
        for cert in store.certs() {
            if cert.to_der() == der {
                cert.delete().map_err(platform)?;
            }
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod store {
    use crate::TrustError;

    fn none() -> TrustError {
        TrustError::Platform("this system has no system-wide distrust".into())
    }

    pub fn add(_der: &[u8]) -> Result<(), TrustError> {
        Err(none())
    }

    pub fn remove(_der: &[u8]) -> Result<(), TrustError> {
        Err(none())
    }
}

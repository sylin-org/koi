//! Export native server trust and one explicitly selected space root.
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{
    io,
    path::{Path, PathBuf},
};

/// Match the actual trust anchor, never just its display name or suffix.
pub(crate) fn installed(pem: &str) -> bool {
    let Some(expected) = crate::web_pki::certificate(pem) else {
        return false;
    };
    rustls_native_certs::load_native_certs()
        .certs
        .contains(&expected)
}

pub fn combined(root: &[u8]) -> io::Result<Vec<u8>> {
    let text = std::str::from_utf8(root).map_err(io::Error::other)?;
    if !crate::web_pki::root_valid(text) {
        return Err(io::Error::other("expected one self-signed Koi root CA"));
    }
    let koi = CertificateDer::from_pem_slice(root).map_err(io::Error::other)?;
    let native = rustls_native_certs::load_native_certs();
    let mut bundle = Vec::new();
    for der in native.certs.iter().filter(|d| **d != koi) {
        encode(&mut bundle, der);
    }
    if bundle.is_empty() {
        return Err(io::Error::other(
            "no system roots available, refusing to replace public trust",
        ));
    }
    encode(&mut bundle, &koi);
    Ok(bundle)
}

fn encode(out: &mut Vec<u8>, der: &[u8]) {
    out.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    for line in STANDARD.encode(der).as_bytes().chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END CERTIFICATE-----\n");
}

pub fn data_dir() -> io::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("KOI_DATA_DIR") {
        return Ok(PathBuf::from(dir));
    }
    let dir = super::current_adapter()
        .plan_install(super::install::InstallScope::User, false)
        .data_dir;
    let path = Path::new(&dir);
    for (marker, var) in [("~", "HOME"), ("%LOCALAPPDATA%", "LOCALAPPDATA")] {
        if let Ok(rest) = path.strip_prefix(marker) {
            return Ok(PathBuf::from(
                std::env::var_os(var).ok_or_else(|| io::Error::other("set KOI_DATA_DIR"))?,
            )
            .join(rest));
        }
    }
    Ok(path.to_owned())
}

//! Linux browsers that do not read the system store (plan row 0.1, Linux
//! half: Chromium and Firefox on Debian 13 accepted the web root only
//! through their enterprise policies). A root-run step writes them; the
//! trust domain owns the files, as it owns the system store.
//!
//! - Chromium and Chrome: a managed policy file of Koi's own, with
//!   `CACertificates` (trusted) and `CADistrustedCertificates` (refused),
//!   written only where the browser is installed.
//! - Firefox: `Certificates.Install` in the one `policies.json`, merged with
//!   what is there, naming a PEM file of Koi's own. Firefox has no
//!   system-wide distrust policy; distrust there is the revocation list's
//!   and the certificate's own short life.

use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

use crate::TrustError;

/// Where the policies go. Fixed paths in production; a test names a
/// throwaway folder.
#[derive(Debug, Clone)]
pub struct PolicyPaths {
    /// Managed-policy folders, each with the paths of which any one says
    /// its browser is installed.
    pub chromium: Vec<(PathBuf, Vec<PathBuf>)>,
    /// Firefox's `policies.json` (Debian's Firefox ESR reads it too).
    pub firefox: PathBuf,
    /// Any one of these says Firefox is installed.
    pub firefox_installed: Vec<PathBuf>,
    /// The PEM file Firefox's policy names.
    pub firefox_pem: PathBuf,
}

impl Default for PolicyPaths {
    fn default() -> Self {
        Self {
            chromium: vec![
                (
                    "/etc/chromium/policies/managed".into(),
                    vec!["/usr/lib/chromium".into(), "/etc/chromium".into()],
                ),
                (
                    "/etc/opt/chrome/policies/managed".into(),
                    vec!["/opt/google/chrome".into(), "/etc/opt/chrome".into()],
                ),
            ],
            firefox: "/etc/firefox/policies/policies.json".into(),
            firefox_installed: vec![
                "/usr/lib/firefox-esr".into(),
                "/usr/lib/firefox".into(),
                "/etc/firefox".into(),
            ],
            firefox_pem: "/etc/koi/certmesh-web-root.pem".into(),
        }
    }
}

const CHROMIUM_FILE: &str = "koi-certmesh.json";
/// Firefox's policy file is shared with the owner's own policies: read
/// no more than this.
const MAX_POLICY_BYTES: u64 = 1 << 20;

fn platform(error: impl std::fmt::Display) -> TrustError {
    TrustError::Platform(error.to_string())
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), TrustError> {
    let tmp = path.with_extension("koi-tmp");
    std::fs::write(&tmp, bytes).map_err(platform)?;
    std::fs::rename(&tmp, path).map_err(platform)
}

fn pem(der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// What the browsers were told. `root` None removes Koi's policies.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Applied {
    pub chromium: Vec<String>,
    pub firefox: bool,
}

/// Trust `root` and refuse `distrusted` (DER certificates) in the
/// installed browsers' policies; with `root` None, remove what Koi wrote.
pub fn apply(
    paths: &PolicyPaths,
    root: Option<&[u8]>,
    distrusted: &[Vec<u8>],
) -> Result<Applied, TrustError> {
    let mut applied = Applied::default();
    for (dir, markers) in &paths.chromium {
        if !markers.iter().any(|m| m.exists()) {
            continue;
        }
        let file = dir.join(CHROMIUM_FILE);
        match root {
            Some(root) => {
                std::fs::create_dir_all(dir).map_err(platform)?;
                let policy = json!({
                    "CACertificates": [STANDARD.encode(root)],
                    "CADistrustedCertificates":
                        distrusted.iter().map(|d| STANDARD.encode(d)).collect::<Vec<_>>(),
                });
                write(
                    &file,
                    &serde_json::to_vec_pretty(&policy).map_err(platform)?,
                )?;
            }
            None => match std::fs::remove_file(&file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(platform(e)),
            },
        }
        applied.chromium.push(file.display().to_string());
    }
    if paths.firefox_installed.iter().any(|m| m.exists()) {
        if root.is_none() && !paths.firefox.exists() {
            let _ = std::fs::remove_file(&paths.firefox_pem);
            applied.firefox = true;
            return Ok(applied);
        }
        let mut policies: Value = match std::fs::File::open(&paths.firefox) {
            Ok(file) => {
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(
                    &mut std::io::Read::take(file, MAX_POLICY_BYTES + 1),
                    &mut bytes,
                )
                .map_err(platform)?;
                if bytes.len() as u64 > MAX_POLICY_BYTES {
                    return Err(platform("Firefox's policies.json is too large to merge"));
                }
                serde_json::from_slice(&bytes)
                    .map_err(|e| platform(format!("Firefox's policies.json: {e}")))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
            Err(e) => return Err(platform(e)),
        };
        let ours = paths.firefox_pem.display().to_string();
        let obj = policies
            .as_object_mut()
            .ok_or_else(|| platform("Firefox's policies.json is not an object"))?;
        let inner = obj
            .entry("policies")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| platform("Firefox's policies are not an object"))?;
        let certificates = inner
            .entry("Certificates")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| platform("Firefox's Certificates policy is not an object"))?;
        let install = certificates
            .entry("Install")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| platform("Firefox's Certificates.Install is not a list"))?;
        install.retain(|v| v.as_str() != Some(ours.as_str()));
        match root {
            Some(root) => {
                if let Some(dir) = paths.firefox_pem.parent() {
                    std::fs::create_dir_all(dir).map_err(platform)?;
                }
                write(&paths.firefox_pem, pem(root).as_bytes())?;
                install.push(Value::String(ours));
            }
            None => {
                let _ = std::fs::remove_file(&paths.firefox_pem);
            }
        }
        if root.is_none() {
            // Take back the containers Koi added when they now hold nothing:
            // Firefox treats any policies file as a managed browser.
            prune_empty(obj);
        }
        if obj.is_empty() {
            match std::fs::remove_file(&paths.firefox) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(platform(e)),
            }
        } else {
            if let Some(dir) = paths.firefox.parent() {
                std::fs::create_dir_all(dir).map_err(platform)?;
            }
            write(
                &paths.firefox,
                &serde_json::to_vec_pretty(&policies).map_err(platform)?,
            )?;
        }
        applied.firefox = true;
    }
    Ok(applied)
}

/// Remove `policies.Certificates.Install`, then `Certificates`, then
/// `policies`, each only when empty; every other key stays as it is.
fn prune_empty(top: &mut serde_json::Map<String, Value>) {
    let empty = |v: &Value| match v {
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    };
    if let Some(Value::Object(inner)) = top.get_mut("policies") {
        if let Some(Value::Object(certificates)) = inner.get_mut("Certificates") {
            if certificates.get("Install").is_some_and(empty) {
                certificates.remove("Install");
            }
        }
        if inner.get("Certificates").is_some_and(empty) {
            inner.remove("Certificates");
        }
    }
    if top.get("policies").is_some_and(empty) {
        top.remove("policies");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Found on a Linux member after `koi certmesh leave`: Koi's removal
    /// left `{"policies":{"Certificates":{"Install":[]}}}`, and created it
    /// where there was none, so Firefox stayed a managed browser.
    #[test]
    fn removal_takes_back_what_koi_added_and_nothing_else() {
        let dir = std::env::temp_dir().join(format!("koi-browser-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = PolicyPaths {
            chromium: Vec::new(),
            firefox: dir.join("policies").join("policies.json"),
            firefox_installed: vec![dir.clone()],
            firefox_pem: dir.join("root.pem"),
        };
        let root = b"test root, not a certificate".as_slice();

        apply(&paths, None, &[]).unwrap();
        assert!(!paths.firefox.exists(), "removal created a policies file");

        apply(&paths, Some(root), &[]).unwrap();
        assert!(paths.firefox.exists() && paths.firefox_pem.exists());
        apply(&paths, None, &[]).unwrap();
        assert!(!paths.firefox.exists() && !paths.firefox_pem.exists());

        let owners = json!({"policies": {
            "DisableTelemetry": true,
            "Certificates": {"Install": ["/owner.pem"]},
        }});
        std::fs::write(&paths.firefox, serde_json::to_vec(&owners).unwrap()).unwrap();
        apply(&paths, Some(root), &[]).unwrap();
        apply(&paths, None, &[]).unwrap();
        let kept: Value = serde_json::from_slice(&std::fs::read(&paths.firefox).unwrap()).unwrap();
        assert_eq!(kept, owners);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

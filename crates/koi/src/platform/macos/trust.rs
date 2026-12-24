//! Per-suffix ownership receipts contain the SHA-256 of DER, as used by security -Z.
use super::*;
use crate::platform::common::run_checked;
use crate::web_pki::{certificate, sha256_hex};

pub(super) struct Keychain {
    scope: TrustScope,
    path: PathBuf,
    receipts: PathBuf,
}
impl Keychain {
    pub(super) fn open(scope: TrustScope) -> Result<Self, SystemTrustError> {
        let library = library(scope == TrustScope::Machine)?;
        verify_directory(&library.join("Application Support/koi"))?;
        verify_directory(&library.join("Application Support/koi/keychain"))?;
        let path = library.join(match scope {
            TrustScope::Machine => "Keychains/System.keychain",
            TrustScope::User => "Keychains/login.keychain-db",
        });
        Ok(Self {
            scope,
            path,
            receipts: library.join("Application Support/koi/keychain"),
        })
    }

    fn receipt(&self, suffix: &DnsSuffix) -> PathBuf {
        self.receipts.join(format!("{suffix}.sha256"))
    }

    fn fingerprint(&self, suffix: &DnsSuffix) -> Result<Option<String>, SystemTrustError> {
        let Some(bytes) = owned_file(&self.receipt(suffix))? else {
            return Ok(None);
        };
        if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(SystemTrustError::Unsupported(
                "Invalid Keychain receipt".into(),
            ));
        }
        Ok(Some(String::from_utf8_lossy(&bytes).to_ascii_uppercase()))
    }

    fn contains(&self, hash: &str) -> Result<bool, SystemTrustError> {
        let out = system_command("security")
            .args(["find-certificate", "-a", "-Z"])
            .arg(&self.path)
            .output()?;
        if !out.status.success() {
            return Err(SystemTrustError::CommandFailed {
                cmd: "security find-certificate".into(),
                detail: out.status.to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).lines().any(|line| {
            line.strip_prefix("SHA-256 hash:")
                .is_some_and(|s| s.trim().eq_ignore_ascii_case(hash))
        }))
    }

    fn add(&self, cert: &Path) -> Command {
        let mut cmd = system_command("security");
        cmd.arg("add-trusted-cert");
        if self.scope == TrustScope::Machine {
            cmd.arg("-d");
        }
        cmd.args(["-r", "trustRoot", "-k"])
            .arg(&self.path)
            .arg(cert);
        cmd
    }

    fn delete(&self, hash: &str) -> Command {
        let mut cmd = system_command("security");
        cmd.args(["delete-certificate", "-Z", hash, "-t"])
            .arg(&self.path);
        cmd
    }

    pub(super) fn install(&self, suffix: &DnsSuffix, cert: &Path) -> Result<(), SystemTrustError> {
        let pem = fs::read_to_string(cert)?;
        let der = certificate(&pem).ok_or(SystemTrustError::InvalidPem)?;
        let hash = sha256_hex(&der).to_ascii_uppercase();
        let owned = self.fingerprint(suffix)?;
        if owned.as_ref().is_some_and(|old| old != &hash) {
            return Err(SystemTrustError::Unsupported(
                "Remove the previous scoped Web Root before replacing it".into(),
            ));
        }
        if self.contains(&hash)? && owned.is_none() {
            return Err(SystemTrustError::Unsupported(
                "Preserved an existing Keychain certificate with no matching Koi receipt".into(),
            ));
        }
        fs::create_dir_all(&self.receipts)?;
        run_checked(&mut self.add(cert), "security add-trusted-cert")?;
        if owned.is_none()
            && let Err(e) = stage(&self.receipt(suffix), hash.as_bytes())
        {
            run_checked(
                &mut self.delete(&hash),
                "security rollback unrecorded import",
            )?;
            return Err(e);
        }
        Ok(())
    }

    pub(super) fn remove(&self, suffix: &DnsSuffix) -> Result<(), SystemTrustError> {
        let Some(hash) = self.fingerprint(suffix)? else {
            return Ok(());
        };
        if self.contains(&hash)? {
            run_checked(&mut self.delete(&hash), "security delete-certificate")?;
        }
        remove_if_present(self.receipt(suffix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_arguments_and_receipts_are_scope_specific() {
        let temp = tempfile::tempdir().unwrap();
        let suffix = DnsSuffix::new("internal").unwrap();
        let other = DnsSuffix::new("other").unwrap();
        for scope in [TrustScope::User, TrustScope::Machine] {
            let path = temp.path().join(scope.as_str());
            let store = Keychain {
                scope,
                path: path.clone(),
                receipts: path.clone(),
            };
            let hash = "9B".repeat(32);
            stage(&store.receipt(&suffix), b"BAD").unwrap();
            assert!(store.remove(&suffix).is_err());
            stage(&store.receipt(&suffix), hash.as_bytes()).unwrap();
            assert_eq!(store.fingerprint(&suffix).unwrap().unwrap(), hash);
            store.remove(&other).unwrap();
            assert!(store.receipt(&suffix).exists());
            let add = store.add(Path::new("public.crt"));
            assert_eq!(
                add.get_args().any(|a| a == "-d"),
                scope == TrustScope::Machine
            );
            assert!(add.get_args().any(|arg| arg == path.as_os_str()));
            let delete = store.delete(&hash);
            let args: Vec<_> = delete.get_args().collect();
            assert_eq!(
                &args[..4],
                ["delete-certificate", "-Z", hash.as_str(), "-t"]
            );
            assert_eq!(args[4], path.as_os_str());
        }
    }
}

//! Secret-file I/O.
//!
//! Writes a file atomically with owner-only access before any secret byte
//! reaches it.

use std::path::Path;

/// Write secret material to a file with restricted permissions.
///
/// On Unix, sets file mode to 0o600 (owner read/write only).
/// On Windows, before any secret bytes are staged, sets the owner to the current
/// account's SID and a protected access list granting full control only to that
/// account and SYSTEM, in this process.
pub fn write_secret_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let options = koi_common::persist::AtomicWriteOptions::new().with_unix_mode(0o600);

    #[cfg(windows)]
    let outcome = koi_common::persist::write_bytes_atomic_with_options_and_prepare_stage(
        path,
        data,
        options,
        restrict_windows_acl,
    )?;
    #[cfg(not(windows))]
    let outcome = koi_common::persist::write_bytes_atomic_with_options(path, data, options)?;

    if let koi_common::persist::AtomicCommit::DurabilityUncertain(error) = outcome {
        // The replacement is already visible. Reporting an ordinary write failure here would
        // leave callers behind the secret they and a restarted process can immediately read.
        tracing::error!(
            path = %path.display(),
            %error,
            "secret file is visible, but its crash durability could not be confirmed"
        );
    }
    Ok(())
}

/// Restrict an empty Windows stage before any secret bytes are written to it:
/// owned by this account's SID, with a protected access list naming only this
/// account and Local System. Done in this process by the private module; no
/// external tool is run.
#[cfg(windows)]
pub(crate) fn restrict_windows_acl(path: &std::path::Path) -> std::io::Result<()> {
    crate::private::restrict_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_secret_file_atomically_replaces_existing_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("secret");

        write_secret_file(&path, b"first").unwrap();
        write_secret_file(&path, b"second").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn write_secret_file_replaces_permissive_target_with_owner_only_stage() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("secret");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();

        write_secret_file(&path, b"new secret").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new secret");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_failure_is_propagated() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("does-not-exist");

        let error = restrict_windows_acl(&missing).unwrap_err();

        assert!(!error.to_string().is_empty());
    }
}

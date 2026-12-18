//! What Koi asks of the operating system to keep a secret private, named by
//! capability. Callers use only the functions here; each system's way of
//! doing it is in `private/windows.rs` or `private/linux.rs`, and code outside
//! this module does not branch on the system for these capabilities.
//!
//! - Sealing a secret at rest: [`seal`], [`unseal`], [`SEAL_STORE`].
//! - Private storage, reached only by Koi's account and the system:
//!   [`private_folder`], [`private_state_folder`], [`write_private`],
//!   [`check_private`].
//!
//! Windows and Linux are implemented; on other systems this module is
//! absent rather than present and wrong.

use std::{io, path::Path};

// The Windows calls are the only `unsafe` code in this crate (see lib.rs).
#[cfg_attr(windows, path = "private/windows.rs", allow(unsafe_code))]
#[cfg_attr(target_os = "linux", path = "private/linux.rs")]
mod os;
#[cfg(any(windows, test))]
mod sddl;

// ------------------------------------------------------------ sealing

/// Where sealed secrets are kept, as status names it.
pub const SEAL_STORE: &str = os::SEAL_STORE;

/// Seals `plain` with the operating system's key store, for this account on
/// this computer; the result is safe to write to disk. On Windows this is
/// DPAPI, called in this process. On Linux the plaintext crosses a pipe to
/// `systemd-creds` of the same account, never an argument or an environment
/// variable. There is no plaintext fallback: if the store refuses, this
/// fails.
pub fn seal(plain: &[u8]) -> io::Result<Vec<u8>> {
    os::seal(plain)
}

/// Opens what [`seal`] produced, on the same computer and account.
pub fn unseal(sealed: &[u8]) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    os::unseal(sealed)
}

// ------------------------------------------------------------ private storage

/// Makes `folder` reachable only by Koi's account and the system, creating
/// it if needed, and reads that back. Refuses a link at its name, and a
/// folder whose owner or any entry names another account.
pub fn private_folder(folder: &Path) -> io::Result<()> {
    os::private_folder(folder)
}

/// The same for Koi's whole state folder. On Linux an existing state folder
/// is checked and never changed (owned by this account, no group or other
/// access), since the service manager makes it; a missing one is made.
pub fn private_state_folder(folder: &Path) -> io::Result<()> {
    os::private_state_folder(folder)
}

/// Writes a file only Koi's account may read, replacing it atomically
/// through [`crate::keys::write_secret_file`], and reads its access back.
/// This is the one private writer: the staging copy is made private before
/// any byte is written to it, and on Windows that is done in this process
/// (`restrict_file`).
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::keys::write_secret_file(path, bytes).map_err(|e| match e {
        crate::keys::CryptoError::Io(e) => e,
        other => io::Error::other(other.to_string()),
    })?;
    check_private(&[path])
}

/// Gives an empty staging file the private access list before secret bytes
/// are written to it. Windows only: elsewhere the stage is created 0600.
#[cfg(windows)]
pub(crate) fn restrict_file(path: &Path) -> io::Result<()> {
    os::restrict_file(path)
}

/// Checks that files admit no account but Koi's and the system's.
pub fn check_private(paths: &[&Path]) -> io::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    os::check_private(paths)
}

#[cfg(test)]
mod tests {
    /// A TEST value standing in for a key.
    const PLAIN: &[u8] = b"TEST-ONLY operator key bytes, not a key 0123456789";

    /// Wraps throwaway test bytes for this account and opens them again. A
    /// store that refuses fails this test rather than passing it untested.
    /// On Linux, `systemd-creds` needs a host key, which only root can make
    /// (`systemd-creds setup`); ordinary runs skip it there, and it runs in a
    /// container with `--ignored`.
    #[test]
    #[cfg_attr(
        target_os = "linux",
        ignore = "needs systemd-creds with a host key; run in a container after `systemd-creds setup`"
    )]
    fn a_sealed_secret_opens_here_and_does_not_show_its_bytes() {
        let sealed = super::seal(PLAIN)
            .unwrap_or_else(|e| panic!("The key store refused, so nothing here was tested: {e}"));
        assert!(!sealed
            .windows(16)
            .any(|w| PLAIN.windows(16).any(|p| p == w)));
        assert_eq!(&super::unseal(&sealed).unwrap()[..], PLAIN);
        let mut broken = sealed.clone();
        let last = broken.len() - 1;
        broken[last] ^= 1;
        assert!(super::unseal(&broken).is_err());
    }

    /// A private file is written, replaced and read back as private.
    #[test]
    fn a_private_file_is_replaced_and_stays_private() {
        let scratch = tempfile::tempdir().unwrap();
        let folder = scratch.path().join("private");
        super::private_folder(&folder).unwrap();
        let file = folder.join("key");
        super::write_private(&file, b"TEST first").unwrap();
        super::write_private(&file, b"TEST second").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"TEST second");
        super::check_private(&[&file]).unwrap();
    }
}

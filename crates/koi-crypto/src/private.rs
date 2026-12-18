//! What Koi asks of the operating system to keep a secret private, named by
//! capability. Callers use only the functions here; each system's way of
//! doing it is in `private/windows.rs` or `private/unix.rs`, and code outside
//! this module does not branch on the system for these capabilities.
//!
//! - Sealing a secret at rest: [`seal`], [`unseal`], [`SEAL_STORE`].
//! - Private storage, reached only by Koi's account and the system:
//!   [`private_folder`], [`private_state_folder`], [`write_private`],
//!   [`check_private`].
//! - A local endpoint that answers only Koi's account and the machine's
//!   administrators: [`authority_folder`], [`LocalListener`],
//!   [`connect_local`].
//! - The account this process runs as, in words: [`account`].
//!
//! Windows and Linux are implemented, and are Certmesh's support matrix. Other
//! Unix systems (macOS) build it: private files and folders work the same
//! way there, while sealing fails as unsupported on this platform and the
//! local endpoint admits no peer. No Koi on them starts Certmesh.

use std::{io, path::Path};

// The Windows calls are the only `unsafe` code in this crate (see lib.rs).
#[cfg_attr(windows, path = "private/windows.rs", allow(unsafe_code))]
#[cfg_attr(unix, path = "private/unix.rs")]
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
    os::seal(OPERATOR_KEY_LABEL, plain)
}

/// Opens what [`seal`] produced, on the same computer and account.
pub fn unseal(sealed: &[u8]) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    os::unseal(OPERATOR_KEY_LABEL, sealed)
}

/// The label [`seal`] binds a sealed secret to: the operator key's. A
/// sealed blob opens only under the label it was sealed with.
pub const OPERATOR_KEY_LABEL: &str = "koi-certmesh-operator-key-v1";

/// As [`seal`], under another label, so one kind of sealed secret cannot be
/// opened as another. The label is DPAPI's entropy on Windows and the
/// credential name on Linux, which allows `a-z`, digits and `-` but no `/`,
/// so labels here are written `koi-certmesh-<what>-v1`. Each new kind of
/// secret takes a new label; a retired label is never reused.
pub fn seal_as(label: &str, plain: &[u8]) -> io::Result<Vec<u8>> {
    check_label(label)?;
    os::seal(label, plain)
}

/// Opens what [`seal_as`] produced under the same label.
pub fn unseal_as(label: &str, sealed: &[u8]) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    check_label(label)?;
    os::unseal(label, sealed)
}

fn check_label(label: &str) -> io::Result<()> {
    let ok = label.starts_with("koi-")
        && label.ends_with("-v1")
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a sealing label is koi-<what>-v1 in a-z, digits and -",
        ))
    }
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
    crate::keys::write_secret_file(path, bytes)?;
    check_private(&[path])
}

/// Gives an empty staging file the private access list before secret bytes
/// are written to it. Windows only: elsewhere the stage is created 0600.
#[cfg(windows)]
pub(crate) fn restrict_file(path: &Path) -> io::Result<()> {
    os::restrict_file(path)
}

// ------------------------------------------------------------ local endpoint

/// Makes `folder` private as [`private_folder`] does, and also reachable by
/// the machine's administrators: on Windows the Administrators group, whose
/// entry applies only to an elevated token; on Linux root, which no mode
/// keeps out. A local endpoint inside it answers only those accounts.
pub fn authority_folder(folder: &Path) -> io::Result<()> {
    os::authority_folder(folder)
}

/// A stream socket at a path inside an [`authority_folder`]. The system
/// refuses a connection from an account the folder does not admit; on Linux
/// the peer's uid is checked as well (root or this account).
pub struct LocalListener(os::LocalListener);

/// One accepted or opened local connection.
pub type LocalStream = socket2::Socket;

impl LocalListener {
    /// Binds `path`, removing a socket a previous run left there. Its
    /// folder must already be an [`authority_folder`].
    pub fn bind(path: &Path) -> io::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_dir() => {
                return Err(io::Error::other(format!(
                    "{} is a folder, not a socket",
                    path.display()
                )))
            }
            Ok(_) => std::fs::remove_file(path)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.bind(&socket2::SockAddr::unix(path)?)?;
        socket.listen(8)?;
        Ok(Self(os::LocalListener::new(socket)))
    }

    /// Waits for the next connection from an admitted account. A peer the
    /// system let through that is not admitted is dropped here, unanswered.
    pub fn accept(&self) -> io::Result<LocalStream> {
        loop {
            let (conn, _) = self.0.socket().accept()?;
            if self.0.admits(&conn) {
                return Ok(conn);
            }
        }
    }
}

/// Opens a connection to the local endpoint at `path`. The system refuses
/// it when this account may not reach the endpoint's folder.
pub fn connect_local(path: &Path) -> io::Result<LocalStream> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.connect(&socket2::SockAddr::unix(path)?)?;
    Ok(socket)
}

// ------------------------------------------------------------ the account

/// The account this process runs as, in words, for status: a name and its
/// SID or uid where the system gives one.
pub fn account() -> String {
    os::account()
}

/// The SID of the virtual service account `NT SERVICE\koi` (ADR-048 D1):
/// SHA-1 of the upper-cased service name under S-1-5-80, the same on every
/// Windows computer (`sc showsid koi`).
pub const WINDOWS_KOI_SERVICE_SID: &str =
    "S-1-5-80-4147420339-2925370546-1730851133-1378922482-1581299532";
/// The Windows system account's SID (Local System).
pub const WINDOWS_SYSTEM_SID: &str = "S-1-5-18";
/// The Linux system account `koi install` creates for the service.
pub const LINUX_KOI_SERVICE_ACCOUNT: &str = "koi";

/// The account a process runs as, as data: its name (`DOMAIN\name` on
/// Windows, the passwd name on Linux; empty when unknown) and its id (the
/// SID, or the effective uid in decimal).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessAccount {
    pub name: String,
    pub id: String,
}

/// The account this process runs as.
pub fn process_account() -> ProcessAccount {
    let (name, id) = os::process_account();
    ProcessAccount { name, id }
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
    #[cfg(any(windows, target_os = "linux"))]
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

    /// Outside Windows and Linux there is no proven way to seal: sealing
    /// says so rather than writing anything readable.
    #[test]
    #[cfg(not(any(windows, target_os = "linux")))]
    fn sealing_is_unsupported_outside_the_support_matrix() {
        let refused = super::seal(PLAIN).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::Unsupported);
        assert!(refused.to_string().contains("unsupported on this platform"));
        assert!(super::unseal(b"anything").is_err());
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

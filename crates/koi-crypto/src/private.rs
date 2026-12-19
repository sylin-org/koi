//! What Koi asks of the operating system to keep a secret private, named by
//! capability. Callers use only the functions here; each system's way of
//! doing it is in `private/windows.rs` or `private/unix.rs`, and code outside
//! this module does not branch on the system for these capabilities.
//!
//! - Sealing a secret at rest: [`seal_as`], [`open_sealed`], [`is_sealed`],
//!   [`SEALED_BY_SERVICE`], [`SEAL_STORE`].
//! - Private storage, reached only by Koi's account and the system:
//!   [`private_folder`], [`private_state_folder`], [`write_private`],
//!   [`check_private`].
//! - A local endpoint whose every connection is named by the system as local
//!   administration or not: [`authority_socket`], [`LocalListener`],
//!   [`Peer`], [`connect_local`].
//! - The account this process runs as, in words: [`account`].
//!
//! Windows and Linux are implemented, and are Certmesh's support matrix. Other
//! Unix systems (macOS) build it: private files and folders work the same
//! way there, while sealing fails as unsupported on this platform and the
//! local endpoint names no peer an administrator. No Koi on them starts
//! Certmesh.

use std::{io, path::Path};

// The Windows calls are the only `unsafe` code in this crate (see lib.rs).
#[cfg_attr(windows, path = "private/windows.rs", allow(unsafe_code))]
#[cfg_attr(unix, path = "private/unix.rs")]
mod os;

// ------------------------------------------------------------ sealing

/// Where sealed secrets are kept, as status names it.
pub const SEAL_STORE: &str = os::SEAL_STORE;

/// Whether the service seals its own secrets. On Windows it does, with
/// DPAPI for its account. On Linux it does not: Koi's account cannot use
/// the host key, and systemd 255 has no per-user credentials. There the
/// operator's command line, run as root, seals with the host key, the
/// service writes what it is given, and systemd opens it for the service at
/// start (`LoadCredentialEncrypted=`).
pub const SEALED_BY_SERVICE: bool = cfg!(windows);

/// The label the operator key is sealed under. A sealed blob opens only
/// under the label it was sealed with.
pub const OPERATOR_KEY_LABEL: &str = "koi-certmesh-operator-key-v1";

/// Seals `plain` with the operating system's key store under `label`; the
/// result is safe to write to disk, as the file `label` in the sealed
/// folder. On Windows this is DPAPI for this account, in this process, with
/// the label as entropy. On Linux it is `systemd-creds encrypt` with the
/// host key, which only root may use; the plaintext crosses a pipe, never
/// an argument or an environment variable, and the credential's name is
/// `koi_<label>`, the name systemd gives the file when it loads the sealed
/// folder. Labels are written `koi-certmesh-<what>-v1` in a-z, digits and
/// `-`. Each new kind of secret takes a new label; a retired label is never
/// reused. There is no plaintext fallback: if the store refuses, this
/// fails.
pub fn seal_as(label: &str, plain: &[u8]) -> io::Result<Vec<u8>> {
    check_label(label)?;
    os::seal(label, plain)
}

/// Opens what [`seal_as`] produced from bytes, under the same label, on
/// the same computer (and, on Windows, the same account).
pub fn unseal_as(label: &str, sealed: &[u8]) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    check_label(label)?;
    os::unseal(label, sealed)
}

/// Opens the secret sealed as `label` in `folder`. On Linux, under the
/// service's unit, systemd has already opened it into the credentials
/// folder (`$CREDENTIALS_DIRECTORY/koi_<label>`), which only the service
/// reads; elsewhere the file is opened with `systemd-creds decrypt`, which
/// needs root. On Windows the file is opened with DPAPI.
pub fn open_sealed(folder: &Path, label: &str) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    check_label(label)?;
    if let Some(open) = os::loaded_credential(label)? {
        return Ok(open);
    }
    let sealed = std::fs::read(folder.join(label))?;
    os::unseal(label, &sealed)
}

/// Whether a secret is sealed as `label` in `folder`, or was loaded for the
/// service from there.
pub fn is_sealed(folder: &Path, label: &str) -> bool {
    folder.join(label).exists() || os::loaded_credential(label).is_ok_and(|c| c.is_some())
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
/// This is the one private writer: the staging copy is private before any
/// byte is written to it. On Windows it is created so, with its access list
/// and no sharing ([`new_private_file`]); elsewhere it is created 0600.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::keys::write_secret_file(path, bytes)?;
    check_private(&[path])
}

/// Creates `path` as a new file private to Koi's account and Local System,
/// with its access list set by the creation and no sharing (review M4). For
/// `koi_common::persist::AtomicWriteOptions::with_stage_creator`. Windows
/// only: elsewhere a stage is created with its mode.
#[cfg(windows)]
pub fn new_private_file(path: &Path) -> io::Result<std::fs::File> {
    os::new_private_file(path)
}

/// As [`new_private_file`], also admitting an elevated administrator: for
/// files local administration reads, such as the daemon's token and the
/// breadcrumb. The account is the process token's, by SID (review M6).
/// Elsewhere: a new file with mode 0600.
pub fn new_local_file(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(windows)]
    return os::new_local_file(path);
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
}

/// What the composition host passes to the foundation crates that write
/// files and folders for local administration (review M6):
/// [`new_local_file`] and [`authority_folder`].
pub const LOCAL: koi_common::persist::LocalPrivacy = koi_common::persist::LocalPrivacy {
    new_file: new_local_file,
    folder: authority_folder,
};

// ------------------------------------------------------------ local endpoint

/// Who is at the other end of a local connection, as the system names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    /// Local administration: root on Linux, by the peer's uid
    /// (`SO_PEERCRED`). On Windows, every account the endpoint's folder lets
    /// connect: Local System, Koi's account, an elevated administrator.
    Administrator,
    /// Any other account. Only Linux lets one connect; it may read.
    Other,
}

/// Where a local endpoint for `state`'s owner lives. Linux: `certmesh.sock`
/// in Koi's runtime folder `runtime` (`/run/koi` for the service), which
/// every account may reach, beside the local-control socket. Windows: in a
/// folder inside `state` whose access list admits only Local System, Koi's
/// account and elevated administrators.
pub fn authority_socket(state: &Path, runtime: &Path) -> std::path::PathBuf {
    os::authority_socket(state, runtime)
}

/// Makes `folder` private as [`private_folder`] does, and also reachable by
/// the machine's administrators: on Windows the Administrators group, whose
/// entry applies only to an elevated token; on Linux root, which no mode
/// keeps out.
pub fn authority_folder(folder: &Path) -> io::Result<()> {
    os::authority_folder(folder)
}

/// A stream socket at an [`authority_socket`] path. On Linux anyone may
/// connect (mode 0666) and each connection's peer is named by its uid; on
/// Windows the folder's access list refuses everyone but administrators and
/// Koi's account.
pub struct LocalListener(os::LocalListener);

/// One accepted or opened local connection.
pub type LocalStream = socket2::Socket;

impl LocalListener {
    /// Prepares the socket's folder, binds `path`, removing a socket a
    /// previous run left there, and opens it to the accounts above.
    pub fn bind(path: &Path) -> io::Result<Self> {
        os::endpoint_folder(path)?;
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
        os::open_endpoint(path)?;
        socket.listen(8)?;
        Ok(Self(os::LocalListener::new(socket)))
    }

    /// Waits for the next connection and names its peer. A connection
    /// whose peer the system cannot name is dropped here, unanswered.
    pub fn accept(&self) -> io::Result<(LocalStream, Peer)> {
        loop {
            let (conn, _) = self.0.socket().accept()?;
            if let Some(peer) = self.0.peer(&conn) {
                return Ok((conn, peer));
            }
        }
    }
}

/// Opens a connection to the local endpoint at `path`. On Windows the
/// system refuses it when this account may not reach the endpoint's folder.
pub fn connect_local(path: &Path) -> io::Result<LocalStream> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.connect(&socket2::SockAddr::unix(path)?)?;
    Ok(socket)
}

/// Opens a connection to the local endpoint at `path` as a client that must
/// know who answers before it sends anything (review H2). Linux: the
/// server's uid must be root, Koi's service account or this account.
/// Windows: the folder holding the socket must admit no other account to
/// write. Anything else is refused with `PermissionDenied`.
pub fn connect_checked(path: &Path) -> io::Result<LocalStream> {
    os::connect_checked(path)
}

/// The uid of Koi's Linux service account, when the account named `koi` is
/// the system account `koi install` makes; `None` for a person's account
/// of that name.
#[cfg(unix)]
pub fn koi_service_uid() -> Option<u32> {
    os::koi_service_uid()
}

/// The uid of the `koi` line in `passwd` when it is a system account (uid 1
/// to `max`) whose shell refuses a login; `None` for any other line, or
/// when the name is listed twice.
#[cfg_attr(not(unix), allow(dead_code))]
fn koi_service_uid_in(passwd: &str, max: u32) -> Option<u32> {
    let mut found = None;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != 7 || fields[0] != LINUX_KOI_SERVICE_ACCOUNT {
            continue;
        }
        if found.is_some() {
            // Two lines for one name: neither is taken.
            return None;
        }
        let uid: u32 = fields[2].parse().ok()?;
        let shell = fields[6];
        let no_login = shell.ends_with("/nologin") || shell.ends_with("/false");
        if uid == 0 || uid > max || !no_login {
            return None;
        }
        found = Some(uid);
    }
    found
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

/// What a flaw in Koi would reach, when `account` is the system's own:
/// Local System on Windows, root on Linux. That is row 0.10's fallback
/// only (ADR-048 D1); Koi's own account reaches less and returns `None`.
pub fn reach(account: &ProcessAccount) -> Option<&'static str> {
    if account.id == WINDOWS_SYSTEM_SID {
        Some("Runs as Local System: a flaw in Koi would reach the whole machine.")
    } else if account.id == "0" {
        Some("Runs as root: a flaw in Koi would reach the whole machine.")
    } else {
        None
    }
}

/// Row 0.10 on Windows, option B: the folder and files of the Local System
/// step `koi-system`, which only Local System and Administrators may change;
/// what Koi's service account may do to the step's service and program; and
/// Koi's data folder handed to that account at install.
#[cfg(windows)]
pub mod system_step {
    pub use super::os::{
        check_system_service, give_to_koi_service, guard_system_service, koi_service_cannot_change,
        open_system_file, system_folder, write_system_file,
    };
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

    /// Review L and H2: a person's account named koi is not Koi's service
    /// account, so it neither runs Certmesh nor passes as the authority's
    /// server, and the installer does not adopt it.
    #[test]
    fn a_persons_account_named_koi_is_not_koi() {
        let made =
            "root:x:0:0::/root:/bin/bash\nkoi:x:991:991:Koi:/var/lib/koi:/usr/sbin/nologin\n";
        assert_eq!(super::koi_service_uid_in(made, 999), Some(991));
        let person = "koi:x:1001:1001:Koi Person:/home/koi:/bin/bash\n";
        assert_eq!(super::koi_service_uid_in(person, 999), None);
        let low_but_logs_in = "koi:x:991:991::/home/koi:/bin/bash\n";
        assert_eq!(super::koi_service_uid_in(low_but_logs_in, 999), None);
        let twice = format!("{made}koi:x:992:992::/:/usr/sbin/nologin\n");
        assert_eq!(super::koi_service_uid_in(&twice, 999), None);
        let root_named_koi = "koi:x:0:0::/:/usr/sbin/nologin\n";
        assert_eq!(super::koi_service_uid_in(root_named_koi, 999), None);
    }

    /// Wraps throwaway test bytes for this account and opens them again. A
    /// store that refuses fails this test rather than passing it untested.
    /// On Linux, sealing is `systemd-creds` with the host key, which only
    /// root may use; ordinary runs skip it there, and it runs as root in a
    /// container with `--ignored`.
    #[test]
    #[cfg(any(windows, target_os = "linux"))]
    #[cfg_attr(
        target_os = "linux",
        ignore = "needs root and systemd-creds; run as root in a container with systemd"
    )]
    fn a_sealed_secret_opens_here_and_does_not_show_its_bytes() {
        let label = super::OPERATOR_KEY_LABEL;
        let sealed = super::seal_as(label, PLAIN)
            .unwrap_or_else(|e| panic!("The key store refused, so nothing here was tested: {e}"));
        assert!(!sealed
            .windows(16)
            .any(|w| PLAIN.windows(16).any(|p| p == w)));
        assert_eq!(&super::unseal_as(label, &sealed).unwrap()[..], PLAIN);
        let mut broken = sealed.clone();
        let last = broken.len() - 1;
        broken[last] ^= 1;
        assert!(super::unseal_as(label, &broken).is_err());
        // Another label does not open it.
        assert!(super::unseal_as("koi-certmesh-other-v1", &sealed).is_err());
    }

    /// Outside Windows and Linux there is no proven way to seal: sealing
    /// says so rather than writing anything readable.
    #[test]
    #[cfg(not(any(windows, target_os = "linux")))]
    fn sealing_is_unsupported_outside_the_support_matrix() {
        let refused = super::seal_as(super::OPERATOR_KEY_LABEL, PLAIN).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::Unsupported);
        assert!(refused.to_string().contains("unsupported on this platform"));
        assert!(super::unseal_as(super::OPERATOR_KEY_LABEL, b"anything").is_err());
    }

    /// Ruling a: the system account is named by what a flaw would reach;
    /// Koi's own account is not.
    #[test]
    fn the_system_account_is_named_by_its_reach() {
        let at = |name: &str, id: &str| super::ProcessAccount {
            name: name.into(),
            id: id.into(),
        };
        let system = super::reach(&at("NT AUTHORITY\\SYSTEM", super::WINDOWS_SYSTEM_SID));
        assert_eq!(
            system,
            Some("Runs as Local System: a flaw in Koi would reach the whole machine.")
        );
        assert!(super::reach(&at("root", "0"))
            .unwrap()
            .contains("whole machine"));
        assert_eq!(
            super::reach(&at("NT SERVICE\\koi", super::WINDOWS_KOI_SERVICE_SID)),
            None
        );
        assert_eq!(super::reach(&at("koi", "996")), None);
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

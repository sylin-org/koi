//! Linux, and the other Unix systems (macOS), which are outside Certmesh's
//! support matrix but build and keep files private the same way.
//!
//! Linux sealing is `systemd-creds` with the host key, as root, under the
//! credential name `koi_<label>`. Koi's own account cannot read the host key,
//! and systemd 255 (Ubuntu 24.04) has no `--user` credentials, so the
//! operator's command line seals as root, and the service's unit loads the
//! sealed folder (`LoadCredentialEncrypted=koi:<folder>`): systemd opens
//! each file at start into a folder only the service reads, under the name
//! `koi_<file>`. Elsewhere there is no proven way to seal, so sealing fails
//! as unsupported on this platform.
//! Private storage is mode 0700 folders and 0600 files owned by the account
//! this process runs as (its effective uid).
//!
//! A folder is opened without following a link (`O_NOFOLLOW`, `O_DIRECTORY`)
//! and then checked and changed through that open descriptor (`fstat`,
//! `fchmod`), so a link planted at its name is refused, and nothing is
//! changed at a path that was swapped after it was checked.

use std::{
    fs::File,
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::Path,
};
#[cfg(target_os = "linux")]
use std::{
    io::Write,
    process::{Command, Stdio},
};

use rustix::fs::{Mode, OFlags};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
pub const SEAL_STORE: &str = "systemd-creds";
#[cfg(not(target_os = "linux"))]
pub const SEAL_STORE: &str = "none (unsupported on this platform)";

/// The name systemd gives a file `label` of the folder the unit loads with
/// `LoadCredentialEncrypted=koi:<folder>`, and so the name it is sealed
/// under.
#[cfg(target_os = "linux")]
fn credential_name(label: &str) -> String {
    format!("koi_{label}")
}

#[cfg(target_os = "linux")]
fn creds(verb: &str, label: &str, input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    if me() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Sealing and opening with the host key need root: run this command as root (sudo)",
        ));
    }
    let mut child = Command::new("systemd-creds")
        .arg(verb)
        .args([&format!("--name={}", credential_name(label)), "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("no stdin"))?
        .write_all(input)?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other("The operating system's key store refused"));
    }
    Ok(Zeroizing::new(out.stdout))
}

#[cfg(target_os = "linux")]
pub fn seal(label: &str, plain: &[u8]) -> io::Result<Vec<u8>> {
    Ok(creds("encrypt", label, plain)?.to_vec())
}

#[cfg(target_os = "linux")]
pub fn unseal(label: &str, sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    creds("decrypt", label, sealed)
}

/// What systemd opened for the service from the sealed folder, when this
/// process runs under the unit: `$CREDENTIALS_DIRECTORY/koi_<label>`.
#[cfg(target_os = "linux")]
pub fn loaded_credential(label: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(folder) = std::env::var_os("CREDENTIALS_DIRECTORY") else {
        return Ok(None);
    };
    match std::fs::read(Path::new(&folder).join(credential_name(label))) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn loaded_credential(_label: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    Ok(None)
}

#[cfg(not(target_os = "linux"))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Sealing a secret is unsupported on this platform: Koi seals only on Windows and Linux",
    )
}

#[cfg(not(target_os = "linux"))]
pub fn seal(_label: &str, _plain: &[u8]) -> io::Result<Vec<u8>> {
    Err(unsupported())
}

#[cfg(not(target_os = "linux"))]
pub fn unseal(_label: &str, _sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    Err(unsupported())
}

/// The account this process acts as.
fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn not_private(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} is not private to Koi's account: {why}", path.display()),
    )
}

/// Opens `folder` itself, never what a link at its name points to. A link
/// fails with `ELOOP` and anything else that is not a folder with `ENOTDIR`.
fn open_folder(folder: &Path) -> io::Result<File> {
    let fd = rustix::fs::open(
        folder,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            not_private(folder, "it is a link or not a folder")
        }
        e => io::Error::from(e),
    })?;
    Ok(File::from(fd))
}

/// Creates `folder` (and missing parents) as 0700 if nothing is at its name.
fn create_if_absent(folder: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(folder) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder),
        Err(e) => Err(e),
    }
}

/// Refuses a folder that another account owns or that admits group or
/// other access.
fn check_folder(folder: &Path, dir: &File) -> io::Result<()> {
    let meta = dir.metadata()?;
    if meta.uid() != me() {
        return Err(not_private(folder, &format!("owned by uid {}", meta.uid())));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(not_private(
            folder,
            &format!("its mode is {:o}", meta.mode() & 0o777),
        ));
    }
    Ok(())
}

pub fn private_folder(folder: &Path) -> io::Result<()> {
    create_if_absent(folder)?;
    let dir = open_folder(folder)?;
    // The owner first: a folder another account made is not taken over.
    let owner = dir.metadata()?.uid();
    if owner != me() {
        return Err(not_private(folder, &format!("owned by uid {owner}")));
    }
    dir.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    check_folder(folder, &dir)
}

/// The state folder is checked, never changed: when the service manager
/// makes it (Phase 3: `StateDirectory=koi`, `StateDirectoryMode=0700`) it is
/// already private to the service's account, and a folder that is not is a
/// fault to report, not to repair. A missing folder is made private.
pub fn private_state_folder(folder: &Path) -> io::Result<()> {
    create_if_absent(folder)?;
    let dir = open_folder(folder)?;
    check_folder(folder, &dir)
}

/// Root reaches any folder, so the private folder is the authority folder.
pub fn authority_folder(folder: &Path) -> io::Result<()> {
    private_folder(folder)
}

/// Beside the local-control socket, in the runtime folder.
pub fn authority_socket(_state: &Path, runtime: &Path) -> std::path::PathBuf {
    runtime.join("certmesh.sock")
}

/// The runtime folder: systemd makes it for the service
/// (`RuntimeDirectory=koi`, 0755); elsewhere it is made 0755 if missing.
pub fn endpoint_folder(path: &Path) -> io::Result<()> {
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent),
        None => Ok(()),
    }
}

/// Every account may connect; each request is decided by the peer's uid.
pub fn open_endpoint(path: &Path) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))
}

pub struct LocalListener(socket2::Socket);

impl LocalListener {
    pub fn new(socket: socket2::Socket) -> Self {
        Self(socket)
    }

    pub fn socket(&self) -> &socket2::Socket {
        &self.0
    }

    /// Root is local administration on Linux; every other account,
    /// Koi's own included, is not.
    #[cfg(target_os = "linux")]
    pub fn peer(&self, conn: &socket2::Socket) -> Option<super::Peer> {
        let cred = rustix::net::sockopt::socket_peercred(conn).ok()?;
        Some(if cred.uid.as_raw() == 0 {
            super::Peer::Administrator
        } else {
            super::Peer::Other
        })
    }

    /// Outside Linux the peer's uid is not read here (no `SO_PEERCRED`
    /// without `unsafe`), so no peer is an administrator. Certmesh, the
    /// endpoint's one user, does not start on these systems.
    #[cfg(not(target_os = "linux"))]
    pub fn peer(&self, _conn: &socket2::Socket) -> Option<super::Peer> {
        Some(super::Peer::Other)
    }
}

/// The uid of Koi's service account: the account named `koi` in
/// `/etc/passwd` only when it is a system account that cannot log in, as
/// `koi install` makes it (`useradd --system`, shell `nologin`). A person's
/// account that happens to be named `koi` is not Koi's (review L, H2).
pub fn koi_service_uid() -> Option<u32> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    super::koi_service_uid_in(&passwd, system_uid_max())
}

/// The highest system uid: `SYS_UID_MAX` in `/etc/login.defs`, else 999.
fn system_uid_max() -> u32 {
    std::fs::read_to_string("/etc/login.defs")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let mut words = line.split_whitespace();
                (words.next()? == "SYS_UID_MAX")
                    .then(|| words.next()?.parse().ok())
                    .flatten()
            })
        })
        .unwrap_or(999)
}

/// Connects to the local endpoint at `path` and, before a byte is sent,
/// names who serves it by the uid the kernel recorded when it listened
/// (`SO_PEERCRED`): root, Koi's service account or this account (review
/// H2). A socket another account served is refused, so a root command
/// never talks to a server an ordinary account planted where it looked.
#[cfg(target_os = "linux")]
pub fn connect_checked(path: &Path) -> io::Result<socket2::Socket> {
    let socket = super::connect_local(path)?;
    let uid = rustix::net::sockopt::socket_peercred(&socket)?.uid.as_raw();
    if uid == 0 || uid == me() || Some(uid) == koi_service_uid() {
        return Ok(socket);
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is served by uid {uid}, which is not root, Koi's service account or this \
             account. Nothing was sent to it",
            path.display()
        ),
    ))
}

/// Outside Linux no server can be named without `unsafe`, and Certmesh,
/// the endpoint's one user, does not start there.
#[cfg(not(target_os = "linux"))]
pub fn connect_checked(path: &Path) -> io::Result<socket2::Socket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "{}: Certmesh runs on Linux and Windows only",
            path.display()
        ),
    ))
}

/// `name (uid N)`, the name read from `/etc/passwd` when it is there.
pub fn account() -> String {
    let (name, uid) = process_account();
    if name.is_empty() {
        format!("uid {uid}")
    } else {
        format!("{name} (uid {uid})")
    }
}

/// `(name, uid)`; the name is empty when `/etc/passwd` does not list it.
pub fn process_account() -> (String, String) {
    let uid = me();
    let name = std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let mut fields = line.split(':');
                let name = fields.next()?;
                let id = fields.nth(1)?;
                (id.parse::<u32>().ok()? == uid).then(|| name.to_owned())
            })
        });
    (name.unwrap_or_default(), uid.to_string())
}

/// Each path must be a file itself (not a link), owned by this account, with
/// no group or other bits.
pub fn check_private(paths: &[&Path]) -> io::Result<()> {
    for p in paths {
        let meta = std::fs::symlink_metadata(p)?;
        if !meta.is_file() {
            return Err(not_private(p, "it is a link or not a file"));
        }
        if meta.uid() != me() {
            return Err(not_private(p, &format!("owned by uid {}", meta.uid())));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(not_private(
                p,
                &format!("its mode is {:o}", meta.mode() & 0o777),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::Path,
    };

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().mode() & 0o777
    }

    /// Review H2: a root command refuses a socket another account serves,
    /// and takes one root serves. The other account's server is a thread of
    /// this process that changed only its own uid, so the kernel records
    /// that uid when it listens. Needs root: run as root in a container with
    /// `--include-ignored`.
    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "needs root to serve as another account; run as root in a container"]
    fn a_root_command_refuses_a_socket_another_account_serves() {
        let scratch = tempfile::tempdir().unwrap();
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = scratch.path().join("certmesh.sock");
        let other = path.clone();
        let listener = std::thread::spawn(move || {
            rustix::thread::set_thread_res_uid(
                rustix::process::Uid::from_raw(65534),
                rustix::process::Uid::from_raw(65534),
                rustix::process::Uid::from_raw(65534),
            )
            .unwrap();
            crate::private::LocalListener::bind(&other).unwrap()
        })
        .join()
        .unwrap();
        let e = crate::private::connect_checked(&path).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
        assert!(e.to_string().contains("uid 65534"), "{e}");
        drop(listener);
        let _mine = crate::private::LocalListener::bind(&path).unwrap();
        crate::private::connect_checked(&path).unwrap();
    }

    /// Review finding 2: a 0600 file another account owns passed on its mode
    /// alone. Only root can give a file away, so this runs as root, in a
    /// container: `cargo test -p koi-crypto -- --include-ignored`.
    #[test]
    #[ignore = "needs root to give a file to another account; run as root in a container"]
    fn another_accounts_private_file_is_refused() {
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("key");
        std::fs::write(&file, b"TEST").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        super::check_private(&[&file]).unwrap();
        std::os::unix::fs::chown(&file, Some(65534), Some(65534)).unwrap();
        let refused = super::check_private(&[&file]).unwrap_err().to_string();
        assert!(refused.contains("owned by uid 65534"), "{refused}");
    }

    /// Review finding 3: `set_permissions` followed a planted link and
    /// chmodded its target before the link was noticed. The link is refused
    /// and its target keeps its mode. Run as an ordinary account and as root.
    #[test]
    fn a_linked_folder_is_refused_and_its_target_is_untouched() {
        let scratch = tempfile::tempdir().unwrap();
        let target = scratch.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = scratch.path().join("private");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let refused = super::private_folder(&link);
        assert_eq!(mode(&target), 0o755, "the link's target was changed");
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("link"), "{refused}");
        assert!(super::private_state_folder(&link).is_err());
        assert_eq!(mode(&target), 0o755);
    }

    /// Review finding 4: the state folder check was a no-op. A folder that
    /// lets its group in is refused, and left as it was.
    #[test]
    fn a_state_folder_with_group_access_is_refused() {
        let scratch = tempfile::tempdir().unwrap();
        let state = scratch.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o750)).unwrap();
        let refused = super::private_state_folder(&state).unwrap_err().to_string();
        assert!(refused.contains("mode is 750"), "{refused}");
        assert_eq!(mode(&state), 0o750);
        let fresh = scratch.path().join("fresh");
        super::private_state_folder(&fresh).unwrap();
        assert_eq!(mode(&fresh), 0o700);
    }
}

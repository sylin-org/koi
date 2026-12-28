//! Registration is a live, service-owned socket in the system runtime
//! directory. Never use an application-supplied path or accept HTTP on IPC.
use super::*;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use tokio::net::{UnixListener, UnixStream};

pub(super) type Client = UnixStream;
pub(super) struct Local {
    directory: PathBuf,
    pub(super) uid: u32,
}

impl Local {
    pub(super) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            uid: rustix::process::geteuid().as_raw(),
        }
    }

    fn check_dir(&self) -> io::Result<()> {
        let meta = self.directory.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != self.uid || meta.mode() & 0o022 != 0 {
            return Err(denied());
        }
        Ok(())
    }

    pub(super) fn bind(&self) -> io::Result<Socket> {
        self.check_dir()?;
        let path = self.directory.join("koi-mesh.sock");
        if path.try_exists()? {
            let old = Lease::check(path.clone(), self.uid, false)?;
            match std::os::unix::net::UnixStream::connect(&path) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && old.valid() => {
                    std::fs::remove_file(&path)?
                }
                _ => return Err(io::ErrorKind::AddrInUse.into()),
            }
        }
        let listener = UnixListener::bind(&path)?;
        let socket = Socket {
            listener,
            lease: Lease::check(path.clone(), self.uid, false)?,
        };
        // Everyone on this machine can make a member call. The remote
        // application sees Mesh, never Local, regardless of this user's UID.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        Ok(socket)
    }

    pub(super) async fn open(&self, prefix: &str) -> io::Result<(UnixStream, Lease)> {
        self.check_dir()?;
        let path = self.directory.join(format!("koi-member-{prefix}.sock"));
        let lease = Lease::check(path.clone(), self.uid, true)?;
        let client = UnixStream::connect(path).await?;
        if client.peer_cred()?.uid() != self.uid || !lease.valid() {
            return Err(denied());
        }
        Ok((client, lease))
    }
}
pub(super) struct Socket {
    listener: UnixListener,
    lease: Lease,
}
impl Socket {
    pub(super) async fn accept(&mut self) -> io::Result<(Client, bool)> {
        Ok((self.listener.accept().await?.0, false))
    }
}
impl Drop for Socket {
    fn drop(&mut self) {
        if self.lease.valid() {
            let _ = std::fs::remove_file(&self.lease.path);
        }
    }
}

pub(super) struct Lease {
    path: PathBuf,
    dev: u64,
    ino: u64,
    uid: u32,
    private: bool,
}
impl Lease {
    fn check(path: PathBuf, uid: u32, private: bool) -> io::Result<Self> {
        let meta = path.symlink_metadata()?;
        if !meta.file_type().is_socket()
            || meta.uid() != uid
            || (private && meta.mode() & 0o077 != 0)
        {
            return Err(denied());
        }
        Ok(Self {
            path,
            dev: meta.dev(),
            ino: meta.ino(),
            uid,
            private,
        })
    }
    pub(super) fn valid(&self) -> bool {
        Self::check(self.path.clone(), self.uid, self.private)
            .is_ok_and(|cur| cur.dev == self.dev && cur.ino == self.ino)
    }
}

use super::{MAX_LINE_BYTES, Preface, service_label};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
const DEADLINE: Duration = Duration::from_secs(7);

/// A dedicated service directory may only be delegated by the owner of
/// the protected system runtime directory. Never infer authority from a socket.
#[cfg(unix)]
pub fn member_runtime() -> io::Result<(std::path::PathBuf, u32)> {
    use std::os::unix::fs::MetadataExt;
    let base = std::path::PathBuf::from(if cfg!(target_os = "linux") {
        "/run"
    } else {
        "/var/run"
    });
    let m = base.symlink_metadata()?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let dedicated = base.join("koi");
    match dedicated.symlink_metadata() {
        Ok(m) if m.is_dir() && m.mode() & 0o022 == 0 && m.uid() != 0 => Ok((dedicated, m.uid())),
        Ok(m) if m.is_dir() && m.uid() == 0 => Ok((base, 0)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((base, 0)),
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}

#[cfg(unix)]
async fn open() -> io::Result<tokio::net::UnixStream> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let (dir, uid) = member_runtime()?;
    let path = dir.join("koi-mesh.sock");
    let meta = path.symlink_metadata()?;
    if meta.uid() != uid || !meta.file_type().is_socket() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let stream = tokio::net::UnixStream::connect(&path).await?;
    let now = path.symlink_metadata()?;
    if stream.peer_cred()?.uid() != uid || (meta.dev(), meta.ino()) != (now.dev(), now.ino()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(stream)
}

#[cfg(any(windows, test))]
#[path = "server_identity.rs"]
mod server_identity;

#[cfg(windows)]
async fn open() -> io::Result<
    interprocess::os::windows::named_pipe::tokio::DuplexPipeStream<
        interprocess::os::windows::named_pipe::pipe_mode::Bytes,
    >,
> {
    open_windows(false).await
}

#[cfg(windows)]
async fn open_windows(
    registration: bool,
) -> io::Result<
    interprocess::os::windows::named_pipe::tokio::DuplexPipeStream<
        interprocess::os::windows::named_pipe::pipe_mode::Bytes,
    >,
> {
    use interprocess::os::windows::named_pipe::{pipe_mode::Bytes, tokio::DuplexPipeStream};
    let before_open = u64::from(winsafe::GetSystemTimeAsFileTime());
    use std::os::windows::{fs::OpenOptionsExt, io::OwnedHandle};
    let path = if registration {
        r"\\.\pipe\koi-member-v1"
    } else {
        r"\\.\pipe\koi-mesh-v1"
    };
    let pipe = loop {
        match std::fs::OpenOptions::new()
            .access_mode(0x12019b)
            .custom_flags(0x40000000)
            .security_qos_flags(0x10000)
            .open(path)
        {
            Ok(file) => {
                break DuplexPipeStream::<Bytes>::try_from(OwnedHandle::from(file))
                    .map_err(|_| io::ErrorKind::PermissionDenied)?;
            }
            Err(e) if e.raw_os_error() == Some(231) => {
                tokio::time::sleep(Duration::from_millis(20)).await
            }
            Err(e) => return Err(e),
        }
    };
    server_identity::verify(before_open, || {
        Ok((pipe.server_process_id()?, pipe.server_session_id()?))
    })?;
    Ok(pipe)
}

/// Complete the outbound handshake on an already authenticated local stream.
pub async fn connect_on<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    name: &str,
    target: &str,
) -> io::Result<()> {
    let preface = Preface::Connect { name, target };
    let line = preface.line();
    if Preface::parse(&line) != Some(preface) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;
    let expected = format!("READY {line}");
    let mut reply = vec![0; expected.len()];
    stream.read_exact(&mut reply).await?;
    if reply != expected.as_bytes() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Dial with a custom authenticated opener. It must verify the daemon
/// before returning a stream. No preface is sent until that succeeds.
pub async fn dial_with<S, F>(name: &str, target: &str, opener: impl FnOnce() -> F) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = io::Result<S>>,
{
    timeout(DEADLINE, async {
        let mut stream = opener().await?;
        connect_on(&mut stream, name, target).await?;
        Ok(stream)
    })
    .await?
}
#[cfg(any(unix, windows))]
pub async fn dial_member(
    name: &str,
    target: &str,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + use<>> {
    dial_with(name, target, open).await
}

/// Validate a member preface on a daemon-authenticated channel, returning
/// the remote machine key ID. Never consume application bytes after LF.
pub async fn accept_on(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    fqdn: &str,
    own: &str,
) -> io::Result<String> {
    timeout(DEADLINE, async {
        let mut bytes = Vec::new();
        for _ in 0..MAX_LINE_BYTES {
            let b = stream.read_u8().await?;
            bytes.push(b);
            if b == b'\n' {
                break;
            }
        }
        let line = std::str::from_utf8(&bytes).map_err(|_| io::ErrorKind::InvalidData)?;
        let Some(Preface::Member {
            name,
            target,
            caller,
        }) = Preface::parse(line)
        else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if name != fqdn || target != own || caller == own {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        stream.write_all(format!("READY {line}").as_bytes()).await?;
        stream.flush().await?;
        Ok(caller.to_owned())
    })
    .await?
}

#[cfg(unix)]
pub struct MemberListener {
    prefix: String,
    listener: tokio::net::UnixListener,
    path: std::path::PathBuf,
    uid: u32,
    inode: (u64, u64),
}

#[cfg(unix)]
impl MemberListener {
    pub fn bind_unix(prefix: &str) -> io::Result<Self> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        if !service_label(prefix) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (dir, uid) = member_runtime()?;
        let path = dir.join(format!("koi-member-{prefix}.sock"));
        let listener = tokio::net::UnixListener::bind(&path)?;
        let meta = path.symlink_metadata()?;
        if meta.uid() != uid || !meta.file_type().is_socket() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let bound = Self {
            prefix: prefix.into(),
            listener,
            path,
            uid,
            inode: (meta.dev(), meta.ino()),
        };
        std::fs::set_permissions(&bound.path, std::fs::Permissions::from_mode(0o600))?;
        Ok(bound)
    }
    pub async fn accept(
        &mut self,
        fqdn: &str,
        own: &str,
    ) -> io::Result<(tokio::net::UnixStream, String)> {
        if fqdn.split('.').next() != Some(&self.prefix) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (mut stream, _) = self.listener.accept().await?;
        if stream.peer_cred()?.uid() != self.uid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let caller = accept_on(&mut stream, fqdn, own).await?;
        Ok((stream, caller))
    }
}
#[cfg(unix)]
impl Drop for MemberListener {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if self
            .path
            .symlink_metadata()
            .is_ok_and(|m| (m.dev(), m.ino()) == self.inode)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(windows)]
mod pool {
    use super::*;
    use std::sync::Arc;
    use tokio::{
        io::{AsyncBufReadExt, BufStream},
        task::JoinSet,
    };
    pub trait Pipe: AsyncRead + AsyncWrite + Unpin + Send {}
    impl<T: AsyncRead + AsyncWrite + Unpin + Send> Pipe for T {}
    pub type MemberPipe = BufStream<Box<dyn Pipe>>;
    type Opener = Arc<
        dyn Fn() -> futures_util::future::BoxFuture<'static, io::Result<Box<dyn Pipe>>>
            + Send
            + Sync,
    >;

    /// Keeps four authenticated accept registrations warm. Dropping the
    /// listener cancels outstanding registrations and closes their pipes.
    pub struct MemberListener {
        prefix: String,
        open: Opener,
        waiting: JoinSet<MemberPipe>,
    }
    impl MemberListener {
        pub fn bind_windows(prefix: &str) -> io::Result<Self> {
            Self::bind_with(prefix, || open_windows(true))
        }
        /// Custom openers must verify the pipe server before returning.
        pub fn bind_with<S: Pipe + 'static, F: Future<Output = io::Result<S>> + Send + 'static>(
            prefix: &str,
            opener: impl Fn() -> F + Send + Sync + 'static,
        ) -> io::Result<Self> {
            if !service_label(prefix) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let open: Opener = Arc::new(move || {
                let f = opener();
                Box::pin(async move { Ok(Box::new(f.await?) as Box<dyn Pipe>) })
            });
            let mut result = Self {
                prefix: prefix.into(),
                open,
                waiting: JoinSet::new(),
            };
            for _ in 0..4 {
                result.replenish();
            }
            Ok(result)
        }
        fn replenish(&mut self) {
            let line = Preface::Accept {
                service: &self.prefix,
            }
            .line();
            let opener = self.open.clone();
            self.waiting.spawn(async move {
                loop {
                    if let Ok(Ok(mut pipe)) = timeout(DEADLINE, opener()).await
                        && pipe.write_all(line.as_bytes()).await.is_ok()
                        && pipe.flush().await.is_ok()
                    {
                        let mut pipe = BufStream::new(pipe);
                        if pipe.fill_buf().await.is_ok_and(|b| !b.is_empty()) {
                            return pipe;
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
        }
        pub async fn accept(&mut self, fqdn: &str, own: &str) -> io::Result<(MemberPipe, String)> {
            if fqdn.split('.').next() != Some(&self.prefix) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let result = self
                .waiting
                .join_next()
                .await
                .ok_or(io::ErrorKind::BrokenPipe)?;
            self.replenish();
            let mut pipe = result?;
            let caller = accept_on(&mut pipe, fqdn, own).await?;
            Ok((pipe, caller))
        }
    }
}
#[cfg(windows)]
pub use pool::*;

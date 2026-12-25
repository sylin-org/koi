//! Cross-platform `KOI/2` member consumer using only `koi-wire`, Tokio, Hyper,
//! and the standard library:
//! - Unix: authenticates the daemon via `/var/run/koi-mesh.sock` and peer UID `0`.
//! - Windows: connects to SYSTEM-owned named pipe `\\.\pipe\koi-mesh-v1` using
//!   `KOI/2 connect` (caller) or `KOI/2 accept demo` (service waiter pool).
//!
//! See `docs/API.md` for the CLI and the separate trust boundary of each channel.
#[path = "member_service/protocol.rs"]
pub mod protocol;
#[path = "member_service/publisher.rs"]
pub mod publisher;

#[cfg(unix)]
#[tokio::main]
async fn main() -> std::io::Result<()> {
    use koi_wire::{
        KoiClient,
        member::{valid_key_id, valid_name},
    };
    use protocol::Caller;
    use std::{
        fs, io,
        os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
        path::Path,
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UnixListener, UnixStream},
        task::JoinSet,
    };

    let args: Vec<_> = std::env::args().skip(1).collect();
    let [action, name, id] = args.as_slice() else {
        return Err(io::Error::other(
            "serve|call demo.<host>.<suffix> <machine-key-id>",
        ));
    };
    if !valid_name(name) || !name.starts_with("demo.") || !valid_key_id(id) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let dir = Path::new("/var/run");
    let meta = dir.metadata()?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if action == "call" {
        let path = dir.join("koi-mesh.sock");
        let file = path.symlink_metadata()?;
        if !file.file_type().is_socket() || file.uid() != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut ipc = UnixStream::connect(path).await?;
        if ipc.peer_cred()?.uid() != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        protocol::connect(&mut ipc, name, id).await?;
        ipc.write_all(
            format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
        let mut response = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(6),
            ipc.take(8193).read_to_end(&mut response),
        )
        .await??;
        if response.len() > 8192 || !response.starts_with(b"HTTP/1.1 200 OK\r\n") {
            return Err(io::ErrorKind::InvalidData.into());
        }
        println!("{:?}", String::from_utf8_lossy(&response));
        return Ok(());
    }
    if action != "serve" {
        return Err(io::ErrorKind::InvalidInput.into());
    }

    // Only the ordinary LAN-class listener is offered to Koi. Keep Local separate.
    let local = TcpListener::bind("127.0.0.1:18081").await?;
    let lan = TcpListener::bind("127.0.0.1:0").await?;
    let path = dir.join("koi-member-demo.sock");
    let member = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let bound = path.symlink_metadata()?;
    if bound.uid() != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut publisher = publisher::Publisher::new(lan.local_addr()?.port());
    let mut jobs = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let registration = async {
        loop {
            tick.tick().await;
            let mut client = KoiClient::new("http://127.0.0.1:5641");
            if let Ok(file) = std::env::var("KOI_TOKEN_FILE") {
                let Ok(token) = fs::read_to_string(file) else {
                    continue;
                };
                client = client.with_token(token.trim().to_owned());
            }
            if publisher.refresh(&client).await.is_err() {
                eprintln!("Koi unavailable, retrying registration")
            }
        }
    };
    tokio::pin!(registration);
    loop {
        tokio::select! {
            _=tokio::signal::ctrl_c()=>break,
            _=&mut registration=>break,
            Some(_)=jobs.join_next()=>{},
            Ok((socket,_))=local.accept(), if jobs.len()<64=>{
                jobs.spawn(protocol::serve_one(socket,"127.0.0.1:18081",Caller::Local));
            }
            Ok((socket,_))=lan.accept(), if jobs.len()<64=>{
                let name=name.clone();
                jobs.spawn(async move{protocol::serve_one(socket,&name,Caller::Lan).await});
            }
            Ok((mut socket,_))=member.accept(), if jobs.len()<64=>{
                let (name,id)=(name.clone(),id.clone());
                jobs.spawn(async move{
                    if socket.peer_cred()?.uid()!=0{return Err(io::ErrorKind::PermissionDenied.into())}
                    let caller=protocol::accept(&mut socket,&name,&id).await?;
                    protocol::serve_one(socket,&name,caller).await
                });
            }
        }
    }
    if let Ok(cur) = path.symlink_metadata()
        && (cur.dev(), cur.ino()) == (bound.dev(), bound.ino())
    {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(windows)]
#[tokio::main]
async fn main() -> std::io::Result<()> {
    use koi_wire::{
        KoiClient,
        member::{Preface, valid_key_id, valid_name},
    };
    use protocol::Caller;
    use std::{fs, io, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, windows::named_pipe::ClientOptions},
        task::JoinSet,
    };

    const PIPE_PATH: &str = r"\\.\pipe\koi-mesh-v1";
    const WAITER_POOL: usize = 4;

    let args: Vec<_> = std::env::args().skip(1).collect();
    let [action, name, id] = args.as_slice() else {
        return Err(io::Error::other(
            "serve|call demo.<host>.<suffix> <machine-key-id>",
        ));
    };
    if !valid_name(name) || !name.starts_with("demo.") || !valid_key_id(id) {
        return Err(io::ErrorKind::InvalidInput.into());
    }

    if action == "call" {
        let mut pipe = ClientOptions::new().open(PIPE_PATH)?;
        protocol::connect(&mut pipe, name, id).await?;
        pipe.write_all(
            format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
        let mut response = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(6),
            pipe.take(8193).read_to_end(&mut response),
        )
        .await??;
        if response.len() > 8192 || !response.starts_with(b"HTTP/1.1 200 OK\r\n") {
            return Err(io::ErrorKind::InvalidData.into());
        }
        println!("{:?}", String::from_utf8_lossy(&response));
        return Ok(());
    }
    if action != "serve" {
        return Err(io::ErrorKind::InvalidInput.into());
    }

    // Only the ordinary LAN-class listener is offered to Koi. Keep Local separate.
    let local = TcpListener::bind("127.0.0.1:18081").await?;
    let lan = TcpListener::bind("127.0.0.1:0").await?;
    let mut publisher = publisher::Publisher::new(lan.local_addr()?.port());
    let mut jobs = JoinSet::new();

    // Maintain a bounded waiter pool connected to SYSTEM's `\\.\pipe\koi-mesh-v1`.
    // Each waiter announces `KOI/2 accept demo\n` and blocks until Koi pairs an
    // authenticated remote member connection onto that pipe instance.
    for _ in 0..WAITER_POOL {
        let (name, id) = (name.clone(), id.clone());
        jobs.spawn(async move {
            let accept_line = Preface::Accept { service: "demo" }.line();
            loop {
                match ClientOptions::new().open(PIPE_PATH) {
                    Ok(mut pipe) => {
                        if pipe.write_all(accept_line.as_bytes()).await.is_ok()
                            && let Ok(caller) = protocol::accept(&mut pipe, &name, &id).await
                        {
                            let _ = protocol::serve_one(pipe, &name, caller).await;
                        }
                    }
                    Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
                }
            }
        });
    }

    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let registration = async {
        loop {
            tick.tick().await;
            let mut client = KoiClient::new("http://127.0.0.1:5641");
            if let Ok(file) = std::env::var("KOI_TOKEN_FILE") {
                let Ok(token) = fs::read_to_string(file) else {
                    continue;
                };
                client = client.with_token(token.trim().to_owned());
            }
            if publisher.refresh(&client).await.is_err() {
                eprintln!("Koi unavailable, retrying registration");
            }
        }
    };
    tokio::pin!(registration);
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = &mut registration => break,
            Some(_) = jobs.join_next() => {},
            Ok((socket, _)) = local.accept(), if jobs.len() < 64 => {
                jobs.spawn(protocol::serve_one(socket, "127.0.0.1:18081", Caller::Local));
            }
            Ok((socket, _)) = lan.accept(), if jobs.len() < 64 => {
                let name = name.clone();
                jobs.spawn(async move { protocol::serve_one(socket, &name, Caller::Lan).await });
            }
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn main() {
    eprintln!("KOI/2 IPC example supports Unix domain sockets and Windows named pipes.");
}

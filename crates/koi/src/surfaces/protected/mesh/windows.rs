//! SYSTEM owns the pipe continuously. With the default SYSTEM security
//! descriptor only privileged clients can write; every role must write first.
//! Consumers connect to us as well, avoiding a client-selected pipe name.
use super::*;
use std::collections::VecDeque;
use std::sync::Mutex;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::oneshot;

const PIPE: &str = r"\\.\pipe\koi-mesh-v1";
pub(super) type Client = NamedPipeServer;
type Request = oneshot::Sender<Client>;
type Waiter = (String, oneshot::Sender<Request>);
pub(super) struct Local {
    waiting: Mutex<VecDeque<Waiter>>,
}
pub(super) struct Socket(Client);
pub(super) struct Lease;
impl Lease {
    // Each registration is one connected pipe; its lifetime is the relay's.
    pub(super) fn valid(&self) -> bool {
        true
    }
}
fn create(first: bool) -> io::Result<Client> {
    ServerOptions::new()
        .reject_remote_clients(true)
        .first_pipe_instance(first)
        .create(PIPE)
}

impl Local {
    pub(super) fn new(_: PathBuf) -> Self {
        Self {
            waiting: Mutex::default(),
        }
    }
    pub(super) fn bind(&self) -> io::Result<Socket> {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new(r"C:\Windows\System32\whoami.exe")
            .args(["/user", "/fo", "csv", "/nh"])
            .creation_flags(0x08000000)
            .output()?;
        if !out.status.success()
            || !String::from_utf8_lossy(&out.stdout)
                .trim()
                .ends_with(",\"S-1-5-18\"")
        {
            return Err(denied());
        }
        create(true).map(Socket)
    }
    pub(super) async fn register(&self, prefix: &str, mut pipe: Client) -> io::Result<()> {
        let (tx, rx) = oneshot::channel::<Request>();
        {
            let mut waiting = self.waiting.lock().expect("waiting member pipes");
            waiting.retain(|(_, tx)| !tx.is_closed());
            if waiting.len() >= PENDING / 2 {
                return Err(denied());
            }
            waiting.push_back((prefix.to_owned(), tx));
        }
        tokio::select! {
            biased;
            _=pipe.read_u8()=>Err(denied()),
            request=rx=>request.map_err(|_|denied())?.send(pipe).map_err(|_|denied()),
        }
    }
    pub(super) async fn open(&self, prefix: &str) -> io::Result<(Client, Lease)> {
        let waiter = {
            let mut waiting = self.waiting.lock().expect("waiting member pipes");
            let pos = waiting
                .iter()
                .position(|(s, tx)| s == prefix && !tx.is_closed())
                .ok_or_else(denied)?;
            waiting.remove(pos).ok_or_else(denied)?.1
        };
        let (tx, rx) = oneshot::channel();
        waiter.send(tx).map_err(|_| denied())?;
        Ok((rx.await.map_err(|_| denied())?, Lease))
    }
}

impl Socket {
    pub(super) async fn accept(&mut self) -> io::Result<Client> {
        loop {
            if self.0.connect().await.is_ok() {
                break;
            }
            // A client can disappear before ConnectNamedPipe completes.
            // Retire that instance instead of retrying it forever.
            self.0 = create(false)?;
            tokio::task::yield_now().await;
        }
        // Don't release the last handle until a new server instance exists.
        Ok(std::mem::replace(&mut self.0, create(false)?))
    }
}

//! Separate registration from dialing at the kernel ACL and protocol layers.
use super::*;
use crate::kernel::sync::MutexRecoverExt;
use interprocess::os::windows::{
    named_pipe::{
        PipeListenerOptions,
        pipe_mode::Bytes,
        tokio::{DuplexPipeStream, PipeListener},
    },
    security_descriptor::SecurityDescriptor,
};
use std::collections::VecDeque;
use std::sync::Mutex;
type ListenerPipe = PipeListener<Bytes, Bytes>;
use tokio::sync::oneshot;

const PIPE: &str = r"\\.\pipe\koi-mesh-v1";
pub(super) type Client = DuplexPipeStream<Bytes>;
const MEMBER: &str = r"\\.\pipe\koi-member-v1";
// Generic write includes FILE_CREATE_PIPE_INSTANCE (4). Never grant it to dialers.
const DIAL: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)";
const REGISTER: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)";
type Request = oneshot::Sender<Client>;
type Waiter = (String, oneshot::Sender<Request>);
pub(super) struct Local {
    waiting: Mutex<VecDeque<Waiter>>,
}
pub(super) struct Socket(ListenerPipe, Option<ListenerPipe>);
pub(super) const PER_PREFIX: usize = 8;
fn system_user(success: bool, csv: &[u8]) -> bool {
    success
        && std::str::from_utf8(csv)
            .is_ok_and(|s| s.trim().lines().count() == 1 && s.trim().ends_with(",\"S-1-5-18\""))
}
impl Socket {
    #[cfg(test)]
    pub(super) fn bind(path: &str) -> io::Result<Self> {
        PipeListenerOptions::new()
            .path(path)
            .accept_remote(false)
            .create_tokio_duplex::<Bytes>()
            .map(|server| Self(server, None))
    }
}
pub(super) struct Lease;
impl Lease {
    // Each registration is one connected pipe; its lifetime is the relay's.
    pub(super) fn valid(&self) -> bool {
        true
    }
}
fn create(path: &str, policy: &str) -> io::Result<ListenerPipe> {
    let sddl = widestring::U16CString::from_str(policy).map_err(|_| denied())?;
    let security = SecurityDescriptor::deserialize(&sddl)?;
    PipeListenerOptions::new()
        .path(path)
        .accept_remote(false)
        .security_descriptor(Some(security))
        .create_tokio_duplex::<Bytes>()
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
        if !system_user(out.status.success(), &out.stdout) {
            return Err(denied());
        }
        Ok(Socket(create(PIPE, DIAL)?, Some(create(MEMBER, REGISTER)?)))
    }
    pub(super) async fn register(&self, prefix: &str, mut pipe: Client) -> io::Result<()> {
        let (tx, rx) = oneshot::channel::<Request>();
        {
            let mut waiting = self.waiting.lock_or_recover();
            waiting.retain(|(_, tx)| !tx.is_closed());
            if waiting.len() >= PENDING
                || waiting.iter().filter(|(name, _)| name == prefix).count() >= PER_PREFIX
            {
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
            let mut waiting = self.waiting.lock_or_recover();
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
    pub(super) async fn accept(&mut self) -> io::Result<(Client, bool)> {
        if let Some(member) = &self.1 {
            tokio::select! {
                pipe=self.0.accept()=>pipe.map(|p|(p,false)),
                pipe=member.accept()=>pipe.map(|p|(p,true)),
            }
        } else {
            self.0.accept().await.map(|p| (p, false))
        }
    }
}

#[test]
fn registration_never_inherits_dial_access() {
    assert!(!REGISTER.contains(";;;AU"));
    assert_ne!(PIPE, MEMBER);
    for policy in [DIAL, REGISTER] {
        assert!(policy.starts_with("D:P(D;;GA;;;NU)"));
        assert!(
            SecurityDescriptor::deserialize(
                &widestring::U16CString::from_str(policy).expect("static")
            )
            .is_ok()
        );
    }
}

#[test]
fn only_successful_system_identity_is_accepted() {
    let system = b"\"NT AUTHORITY\\SYSTEM\",\"S-1-5-18\"\r\n";
    assert!(system_user(true, system));
    assert!(!system_user(false, system));
    assert!(!system_user(true, b"\"admin\",\"S-1-5-32-544\""));
    assert!(!system_user(true, b"junk\n\"name\",\"S-1-5-18\""));
}

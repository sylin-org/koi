//! Local authority without a bearer token (ADR-048 section 9, plan Phase 3):
//! a local stream socket in a folder that only Koi's account and the
//! machine's administrators can reach (`koi_crypto::private`). One JSON
//! request line, one JSON answer line, per connection.
//!
//! This is the only place founding and approval are reached. The HTTP
//! surface, which a token opens, and MCP, which reaches Koi through it, can
//! read and prepare and have no call that approves. If the folder cannot
//! be made private, the authority does not start.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use koi_crypto::private::{LocalListener, connect_local};
use serde_json::Value;

pub const FOLDER: &str = "authority";
pub const SOCKET: &str = "authority.sock";
/// A request is small: a prepared change is named by its hash.
const MAX_LINE: u64 = 64 * 1024;
/// An answer can be a whole proof in base64 (the sheet check reads the
/// first roster), or status with every member.
const MAX_ANSWER: u64 = (crate::chain::MAX_PROOF_BYTES as u64 / 3 * 4) + 4 * 1024 * 1024;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the authority waits for a request line, and for its answer to
/// be read, before it drops the connection.
const SERVER_TIMEOUT: Duration = Duration::from_secs(5);

/// Answers one request.
pub type Handler = Arc<dyn Fn(Value) -> Value + Send + Sync>;

/// The socket's path for a Certmesh state folder.
pub fn socket_path(state: &Path) -> PathBuf {
    state.join(FOLDER).join(SOCKET)
}

/// The served socket. Dropping it stops serving and removes the socket.
pub struct Authority {
    path: PathBuf,
    stopping: Arc<AtomicBool>,
}

impl Authority {
    /// Makes the folder private to Koi's account and administrators, binds
    /// the socket in it, and answers each connection on a thread of its own
    /// with `handler`, one connection at a time.
    pub fn open(state: &Path, handler: Handler) -> io::Result<Self> {
        let folder = state.join(FOLDER);
        koi_crypto::private::authority_folder(&folder)?;
        let path = folder.join(SOCKET);
        let listener = LocalListener::bind(&path)?;
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        // A thread of its own, not the runtime's blocking pool: a runtime
        // waits for its blocking tasks when it shuts down, and this loop
        // waits on accept.
        std::thread::Builder::new()
            .name("certmesh-authority".into())
            .spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let Ok(conn) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    };
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = conn.set_read_timeout(Some(SERVER_TIMEOUT));
                    let _ = conn.set_write_timeout(Some(SERVER_TIMEOUT));
                    let mut line = String::new();
                    if BufReader::new((&conn).take(MAX_LINE))
                        .read_line(&mut line)
                        .is_ok()
                    {
                        let answer = match serde_json::from_str::<Value>(&line) {
                            Ok(request) => handler(request),
                            Err(e) => serde_json::json!({"error": format!("Not a request: {e}")}),
                        };
                        let mut out = serde_json::to_vec(&answer).unwrap_or_default();
                        out.push(b'\n');
                        let _ = (&conn).write_all(&out);
                    }
                }
            })?;
        Ok(Self { path, stopping })
    }
}

impl Drop for Authority {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        // Wakes the accept so the thread sees the flag.
        let _ = connect_local(&self.path);
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The client side, for the command line: one request, one answer. A
/// `PermissionDenied` means this account may not reach the authority.
pub fn ask(state: &Path, request: &Value) -> io::Result<Value> {
    let socket = connect_local(&socket_path(state))?;
    socket.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    let mut out = serde_json::to_vec(request)?;
    out.push(b'\n');
    (&socket).write_all(&out)?;
    let mut line = String::new();
    BufReader::new((&socket).take(MAX_ANSWER)).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(io::Error::other(
            "The answer was cut off; nothing in it was read",
        ));
    }
    serde_json::from_str(&line).map_err(io::Error::other)
}

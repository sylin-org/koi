//! Local authority without a bearer token (ADR-048 section 9, plan Phase 3):
//! a local stream socket whose every connection the system names as local
//! administration or not (`koi_crypto::private::Peer`). On Linux it is
//! `/run/koi/certmesh.sock` at mode 0666: any account may connect, and the
//! peer's uid (`SO_PEERCRED`) decides each request, reads for any account
//! and changes for root alone. On Windows its folder admits only Local
//! System, Koi's account and elevated administrators. One JSON request
//! line, one JSON answer line, per connection.
//!
//! Every account on Linux may connect, so no connection may hold the
//! socket for the others: each is answered on a thread of its own, with a
//! short read deadline, and changes wait for one another behind the
//! runtime's change lock while reads do not (`crate::runtime`). Accounts
//! that are not local administration hold at most `MAX_OTHER` connections
//! at once; local administration is never turned away.
//!
//! This is the only place founding and approval are reached. The HTTP
//! surface, which a token opens, and MCP, which reaches Koi through it, can
//! read and prepare and have no call that approves. If the socket cannot be
//! opened, the authority does not start.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use koi_crypto::private::{LocalListener, Peer, connect_checked, connect_local};
use serde_json::Value;
/// A request is small: a prepared change is named by its hash.
const MAX_LINE: u64 = 64 * 1024;
/// Except from local administration, which gives the service a recovery
/// roster as a proof in base64 (plan Phase 6): a roster that carries a
/// thief's removals is far past `MAX_LINE`.
const MAX_ADMIN_LINE: u64 = MAX_ANSWER;
/// An answer can be a whole proof in base64 (the sheet check reads the
/// first roster), or status with every member.
const MAX_ANSWER: u64 = (crate::chain::MAX_PROOF_BYTES as u64 / 3 * 4) + 4 * 1024 * 1024;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the authority waits for a request line before it drops the
/// connection. The command line writes its line at once; a connection that
/// says nothing holds a thread no longer than this.
const READ_DEADLINE: Duration = Duration::from_secs(2);
/// How long an answer may take to be read.
const WRITE_DEADLINE: Duration = Duration::from_secs(5);
/// Connections open at once from accounts that are not local
/// administration. Past it a new one is closed unanswered.
pub const MAX_OTHER: usize = 16;

/// Answers one request from a peer the system named.
pub type Handler = Arc<dyn Fn(Value, Peer) -> Value + Send + Sync>;

/// The served socket. Dropping it stops serving and removes the socket.
pub struct Authority {
    path: PathBuf,
    stopping: Arc<AtomicBool>,
}

impl Authority {
    /// Binds the socket at `path` (`koi_crypto::private::authority_socket`)
    /// and answers each connection with `handler` on a thread of its own.
    pub fn open(path: &Path, handler: Handler) -> io::Result<Self> {
        let path = path.to_path_buf();
        let listener = LocalListener::bind(&path)?;
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        // A thread of its own, not the runtime's blocking pool: a runtime
        // waits for its blocking tasks when it shuts down, and this loop
        // waits on accept.
        std::thread::Builder::new()
            .name("certmesh-authority".into())
            .spawn(move || {
                let others = Arc::new(AtomicUsize::new(0));
                while !stop.load(Ordering::SeqCst) {
                    let Ok((conn, peer)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    };
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let counted = peer != Peer::Administrator;
                    if counted && others.fetch_add(1, Ordering::SeqCst) >= MAX_OTHER {
                        others.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    let handler = handler.clone();
                    let count = others.clone();
                    let spawned = std::thread::Builder::new()
                        .name("certmesh-authority-conn".into())
                        .spawn(move || {
                            answer(&conn, peer, &handler);
                            if counted {
                                count.fetch_sub(1, Ordering::SeqCst);
                            }
                        });
                    if spawned.is_err() && counted {
                        others.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            })?;
        Ok(Self { path, stopping })
    }
}

/// Reads from a connection until one deadline for the whole request: each
/// read waits only for what is left of it, so a client that sends a byte at
/// a time cannot hold a connection, and its thread, past it.
struct Until<'a> {
    conn: &'a koi_crypto::private::LocalStream,
    deadline: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "the request took too long"))?;
        self.conn.set_read_timeout(Some(left))?;
        self.conn.read(buf)
    }
}

/// Reads one request line within the deadline and writes the answer.
fn answer(conn: &koi_crypto::private::LocalStream, peer: Peer, handler: &Handler) {
    let _ = conn.set_write_timeout(Some(WRITE_DEADLINE));
    let mut line = String::new();
    let limit = if peer == Peer::Administrator {
        MAX_ADMIN_LINE
    } else {
        MAX_LINE
    };
    let request = Until {
        conn,
        deadline: Instant::now() + READ_DEADLINE,
    };
    if BufReader::new(request.take(limit))
        .read_line(&mut line)
        .is_err()
        || !line.ends_with('\n')
    {
        return;
    }
    let answer = match serde_json::from_str::<Value>(&line) {
        Ok(request) => handler(request, peer),
        Err(e) => serde_json::json!({"error": format!("Not a request: {e}")}),
    };
    let mut out = serde_json::to_vec(&answer).unwrap_or_default();
    out.push(b'\n');
    let _ = (&*conn).write_all(&out);
}

impl Drop for Authority {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        // Wakes the accept so the thread sees the flag.
        let _ = connect_local(&self.path);
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The client side, for the command line: one request, one answer, on the
/// socket at `path`, once the system has named who serves it
/// (`koi_crypto::private::connect_checked`). A `PermissionDenied` means this
/// account may not reach the authority (Windows) or that another account
/// serves the socket.
pub fn ask(path: &Path, request: &Value) -> io::Result<Value> {
    let socket = connect_checked(path)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Hostile case (brief H): every local account may connect, so one that
    /// opens connections and says nothing must not keep the authority from
    /// answering another account's read. An account other than local
    /// administration holds at most `MAX_OTHER` places: past them its read
    /// is closed unanswered until the deadline cuts the silent ones, so it
    /// is answered within twice the deadline. Local administration is not
    /// counted (found at the wrap-up: the test assumed it, and failed for
    /// any account but root on Linux). Certmesh does not run on macOS, where
    /// no server can be named.
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn connections_that_say_nothing_do_not_hold_the_authority() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("certmesh.sock");
        let handler: Handler =
            Arc::new(|request: Value, _peer: Peer| serde_json::json!({"op": request["op"]}));
        let _authority = Authority::open(&path, handler).unwrap();
        // More silent connections than an account other than local
        // administration may hold, and than the listen backlog.
        let silent: Vec<_> = (0..MAX_OTHER + 8)
            .filter_map(|_| connect_local(&path).ok())
            .collect();
        assert!(silent.len() > 8, "only {} silent connections", silent.len());
        let started = std::time::Instant::now();
        let answer = loop {
            match ask(&path, &serde_json::json!({"op": "status"})) {
                Ok(answer) => break answer,
                Err(e) => {
                    assert!(started.elapsed() < READ_DEADLINE * 2, "no answer: {e}");
                    std::thread::sleep(READ_DEADLINE / 20);
                }
            }
        };
        let took = started.elapsed();
        assert_eq!(answer["op"], "status");
        assert!(
            took < READ_DEADLINE * 2,
            "a read waited {took:?} behind silent connections"
        );
        drop(silent);
    }

    /// Hostile case: a client that sends its request a byte at a time,
    /// each inside the read deadline, is cut off when the deadline for the
    /// whole request passes.
    #[test]
    fn a_request_sent_a_byte_at_a_time_ends_at_the_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("certmesh.sock");
        let handler: Handler = Arc::new(|_: Value, _: Peer| serde_json::json!({}));
        let _authority = Authority::open(&path, handler).unwrap();
        let slow = connect_local(&path).unwrap();
        let started = Instant::now();
        let cut = loop {
            if (&slow).write_all(b" ").is_err() {
                break started.elapsed();
            }
            assert!(
                started.elapsed() < READ_DEADLINE * 4,
                "a byte at a time held the connection"
            );
            std::thread::sleep(READ_DEADLINE / 8);
        };
        assert!(cut < READ_DEADLINE * 2, "cut off only after {cut:?}");
    }
}

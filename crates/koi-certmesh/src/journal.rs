//! The journal (ADR-048 section 14, plan Phase 2 item 2): what a machine
//! holds, and the last proven address of each listed key, in one file.
//!
//! One writer holds the folder's lock while the machine runs, and gives it
//! up when the machine stops, whatever still holds the machine. A save
//! replaces the file atomically through `koi_crypto::private::write_private`,
//! the one private writer, which makes the staging copy private before any
//! byte is written and reads the access back, all in this process. A crash
//! leaves either the old file or the new one, never a mix, and a staging file
//! left behind is never read. The caller saves a change before anything acts
//! on it (format 3.8, step 5).

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde::{Deserialize, Serialize};

use crate::{
    Result, chain,
    document::{MAX_MEMBERS, STAMP_FRAME},
};

/// The saved state, read and written whole.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Saved {
    /// The pin, 64 hex digits, once this machine was given its mesh.
    pub pin: Option<String>,
    /// The frames that prove the held roster, the pinned first roster
    /// first, in base64.
    pub proof: Vec<String>,
    /// The checkpoint and remembered removals exactly as held (format 3.7).
    pub checkpoint: Option<String>,
    pub removed: Vec<String>,
    /// The kept stamps for the held roster, in base64.
    pub stamps: Vec<String>,
    /// The last address each listed key was Joined at, by key id. After a
    /// restart each is a guess for its link.
    pub peers: BTreeMap<String, String>,
    /// Phase 3: approvals here need an authenticator code. Kept in the
    /// journal, so deleting the code's secret file does not drop the need:
    /// approvals are refused until the file is back.
    #[serde(default)]
    pub code_required: bool,
    /// Phase 4. This machine's signed join request, in base64, while no
    /// roster it holds lists it. It is public; the invite that tagged it
    /// is not kept.
    #[serde(default)]
    pub request: Option<String>,
    /// The addresses the join string named, called while asking.
    #[serde(default)]
    pub join_hints: Vec<String>,
    /// The checkpoint the join string carried, until a roster is held.
    #[serde(default)]
    pub join_checkpoint: Option<String>,
    /// Phase 5. What this machine lets members do here, each against a
    /// member's key (`crate::grants`). At most `grants::MAX_GRANTS`.
    #[serde(default)]
    pub grants: Vec<crate::grants::Grant>,
    /// Phase 6. The rosters this machine keeps, oldest adoption first; the
    /// frames are files of their own (`crate::kept`). At most
    /// `kept::MAX_KEPT`.
    #[serde(default)]
    pub kept: Vec<crate::kept::Entry>,
}

pub(crate) const FILE: &str = "roster-journal-v1.json";
pub(crate) const LOCK: &str = "roster-journal.lock";
/// Why a stopped machine's journal refuses a write.
pub(crate) const STOPPED: &str = "The machine has stopped; nothing was saved";

/// One address, written as `[v6]:port`, quoted.
const ADDRESS_JSON: usize = 48 + 3;
const fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// The saved state at every limit at once: the largest proof in base64
/// frame by frame, every remembered removal in hex, two stamps for every
/// member that could be a keeper, an address for every member, a grant for
/// every member, and 1 MiB for the rest (the join request and its hints are
/// within it). About 39 MB.
pub const JOURNAL_BYTES: usize = base64_len(chain::MAX_PROOF_BYTES)
    + chain::MAX_PROOF_FRAMES * (4 + 3)
    + chain::MAX_REMEMBERED * (64 + 3)
    + 2 * MAX_MEMBERS * (base64_len(STAMP_FRAME) + 3)
    + MAX_MEMBERS * (64 + 4 + ADDRESS_JSON)
    + crate::grants::MAX_GRANTS * GRANT_JSON
    + crate::kept::MAX_KEPT * KEPT_JSON
    + 1024 * 1024;

/// One kept roster's entry: a hash in hex, a time, and the JSON around them.
const KEPT_JSON: usize = 64 + 20 + 32;

/// One grant record: two key ids, a name at its limit, and every operation
/// with room for the JSON around them.
const GRANT_JSON: usize = 2 * 64 + crate::document::MAX_NAME + 128;

pub(crate) struct Journal {
    path: PathBuf,
    /// Held while the journal is open: a second machine on the same folder
    /// is refused. Each write holds it; `close` takes it once no write is
    /// in progress, and a closed journal writes nothing.
    lock: Arc<Mutex<Option<File>>>,
}

impl Journal {
    /// Opens the journal in `dir`, which must be absolute and dedicated, and
    /// reads what it holds. A missing file is an empty state.
    pub fn open(dir: &Path) -> Result<(Self, Saved)> {
        if !dir.is_absolute() {
            return Err("The state folder must be an absolute, dedicated folder".into());
        }
        std::fs::create_dir_all(dir)?;
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(LOCK))?;
        lock.try_lock()
            .map_err(|_| "The state folder is already in use or cannot be locked")?;
        let path = dir.join(FILE);
        let saved = match File::open(&path) {
            Ok(file) => {
                let mut data = Vec::new();
                file.take(JOURNAL_BYTES as u64 + 1).read_to_end(&mut data)?;
                if data.len() > JOURNAL_BYTES {
                    return Err("The saved state is larger than its limit".into());
                }
                serde_json::from_slice(&data)?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Saved::default(),
            Err(e) => return Err(e.into()),
        };
        Ok((
            Self {
                path,
                lock: Arc::new(Mutex::new(Some(lock))),
            },
            saved,
        ))
    }

    /// Whether the journal in `dir` holds a pin, read without taking the
    /// lock: the daemon opens a machine at start only when it was given its
    /// mesh, and stays idle otherwise.
    pub fn holds_pin(dir: &Path) -> Result<bool> {
        let mut data = Vec::new();
        match File::open(dir.join(FILE)) {
            Ok(file) => {
                file.take(JOURNAL_BYTES as u64 + 1).read_to_end(&mut data)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        if data.len() > JOURNAL_BYTES {
            return Err("The saved state is larger than its limit".into());
        }
        Ok(serde_json::from_slice::<Saved>(&data)?.pin.is_some())
    }

    /// Replaces the saved state. Returns once it is on disk, or fails and
    /// leaves the previous state in place.
    pub async fn commit(&self, saved: &Saved) -> Result<()> {
        let bytes = serde_json::to_vec(saved)?;
        if bytes.len() > JOURNAL_BYTES {
            return Err("The state is larger than its limit".into());
        }
        let path = self.path.clone();
        // A blocking write can outlive its caller during shutdown; it holds
        // the lock until it ends, so `close` waits for it.
        let lock = self.lock.clone();
        tokio::task::spawn_blocking(move || {
            let held = lock.lock().unwrap_or_else(|e| e.into_inner());
            if held.is_none() {
                return Err(io::Error::other(STOPPED));
            }
            koi_crypto::private::write_private(&path, &bytes)
        })
        .await
        .map_err(|e| io::Error::other(e.to_string()))??;
        Ok(())
    }

    /// Gives up the folder's lock once no write is in progress; the journal
    /// writes nothing after. A machine closes it when it stops, so a task
    /// that still holds the machine keeps neither the folder nor a write
    /// (found by CI at the wrap-up: leaving and joining again in one daemon
    /// could find the folder in use).
    pub async fn close(&self) {
        let lock = self.lock.clone();
        let _ = tokio::task::spawn_blocking(move || {
            lock.lock().unwrap_or_else(|e| e.into_inner()).take();
        })
        .await;
    }
}

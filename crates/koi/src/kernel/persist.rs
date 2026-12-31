#![forbid(unsafe_code)]
//! Crash-safe atomic persistence for durable Koi state (`StateDir`).
//!
//! Implements ADR-043 persistence invariants:
//! - Explicit injected [`StateDir`] (no ambient global discovery).
//! - Atomic write via unpredictable sibling temp file + `sync_all()` + atomic replace.
//! - Versioned, SHA-256 checksummed JSON envelope `{ schema_version, sha256, payload }`.
//! - Fail-closed reads on corrupt, truncated, checksum-mismatched, or unsupported future
//!   schema versions (never silently wipes or default-initializes a corrupt file).

mod private;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use koi_wire::{DnsRecordSpec, SavedViewRow};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

pub(crate) const DNS_RECORDS_FILENAME: &str = "dns_records.json";
pub(crate) const DNS_RECORDS_SCHEMA_VERSION: u32 = 1;

pub(crate) const VIEWS_FILENAME: &str = "views.json";
pub(crate) const VIEWS_SCHEMA_VERSION: u32 = 1;

const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;

/// Errors returned by [`StateDir`] persistence operations.
#[derive(Debug, Error)]
pub enum PersistError {
    /// Underlying filesystem I/O failure.
    #[error("persistence I/O error: {0}")]
    Io(#[from] io::Error),

    /// Persisted file is malformed, truncated, or fails structural decoding.
    #[error("corrupt persisted state: {0}")]
    Corrupt(String),

    /// Payload SHA-256 checksum does not match the envelope digest.
    #[error("checksum mismatch: expected {expected}, found {found}")]
    ChecksumMismatch { expected: String, found: String },

    /// File was written by a newer schema version than this binary supports.
    #[error("unsupported schema version {found} (max supported {max_supported})")]
    UnsupportedSchema { found: u32, max_supported: u32 },

    /// Failed to serialize payload or envelope before writing.
    #[error("serialization error: {0}")]
    Serialize(String),
}

#[derive(Serialize)]
struct EnvelopeOut<'a> {
    schema_version: u32,
    sha256: &'a str,
    payload: &'a Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeIn {
    schema_version: u32,
    sha256: String,
    payload: Value,
}

/// Explicit handle to a durable state directory for crash-safe reads and writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateDir {
    root: PathBuf,
    journal_key: Option<std::sync::Arc<private::JournalKey>>,
}

impl StateDir {
    /// Opens `root` as a durable state directory, creating it if it does not exist.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, PersistError> {
        let root = root.into();
        create_state_directory(&root)?;
        Ok(Self {
            root,
            journal_key: None,
        })
    }

    /// A local identity reset must never race a live journal writer.
    pub(crate) fn lock_membership(&self) -> std::io::Result<std::fs::File> {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.path("certmesh.lock"))?;
        lock.try_lock().map_err(|e| {
            std::io::Error::other(format!(
                "Stop the Koi service before changing membership ({e})"
            ))
        })?;
        Ok(lock)
    }

    /// Returns the root path of this state directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves a relative path within this state directory.
    pub fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// Serialize independent stores using this directory, including other processes.
    /// The caller still holds its local writer lock until the commit is published.
    pub(crate) fn replace_rows<T: Serialize + DeserializeOwned + PartialEq>(
        &self,
        filename: &str,
        schema: u32,
        expected: &[T],
        next: &[T],
    ) -> Result<(), PersistError> {
        let _lock = self.lock_state()?;
        let current = self
            .read_versioned::<Vec<T>>(filename, schema)?
            .map(|(_, rows)| rows)
            .unwrap_or_default();
        if current != expected {
            return Err(io::Error::other(format!(
                "{filename} changed since load, reopen state before editing"
            ))
            .into());
        }
        self.write_versioned(filename, schema, &next)
    }

    pub(crate) fn lock_state(&self) -> Result<File, PersistError> {
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.path("state.lock"))?;
        lock.lock()?;
        Ok(lock)
    }

    pub(crate) fn file_version(&self, filename: &str) -> Result<Option<[u8; 32]>, PersistError> {
        let file = match File::open(self.path(filename)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
        check_size(bytes.len() as u64)?;
        Ok(Some(Sha256::digest(&*bytes).into()))
    }

    /// Atomically writes `payload` wrapped in a versioned, SHA-256 checksummed envelope.
    pub fn write_versioned<T: Serialize>(
        &self,
        filename: &str,
        schema_version: u32,
        payload: &T,
    ) -> Result<(), PersistError> {
        self.write_with_version(filename, schema_version, payload)
            .map(|_| ())
    }

    fn write_with_version<T: Serialize>(
        &self,
        filename: &str,
        schema_version: u32,
        payload: &T,
    ) -> Result<[u8; 32], PersistError> {
        if schema_version == 0 {
            return Err(PersistError::Corrupt(
                "schema version must be positive".into(),
            ));
        }
        let mut value = Scratch(
            serde_json::to_value(payload).map_err(|e| PersistError::Serialize(e.to_string()))?,
        );
        value.0.sort_all_objects();
        let canonical_value = &value.0;
        let canonical_bytes = serde_json::to_vec(canonical_value)
            .map(zeroize::Zeroizing::new)
            .map_err(|e| PersistError::Serialize(e.to_string()))?;
        let sha256 = sha256_hex(&canonical_bytes);

        let envelope = EnvelopeOut {
            schema_version,
            sha256: &sha256,
            payload: canonical_value,
        };
        let encoded = serde_json::to_vec_pretty(&envelope)
            .map(zeroize::Zeroizing::new)
            .map_err(|e| PersistError::Serialize(e.to_string()))?;

        check_size(encoded.len() as u64)?;
        let target = self.path(filename);
        let digest = Sha256::digest(&*encoded).into();
        atomic_write_bytes(&target, &encoded)?;
        Ok(digest)
    }

    /// Reads and verifies a versioned, SHA-256 checksummed envelope from `filename`.
    ///
    /// Returns `Ok(None)` ONLY when the target file does not exist (`NotFound`).
    /// Fails closed on corrupt JSON, truncated files, checksum mismatches, or future
    /// schema versions (`schema_version > max_supported_version`).
    pub fn read_versioned<T: DeserializeOwned>(
        &self,
        filename: &str,
        max_supported_version: u32,
    ) -> Result<Option<(u32, T)>, PersistError> {
        let target = self.path(filename);
        let file = match File::open(&target) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Older Windows writers could stop after moving the only copy aside.
                let prefix = format!(".{filename}.");
                for entry in fs::read_dir(self.root())? {
                    let name = entry?.file_name();
                    if let Some(nonce) = name
                        .to_str()
                        .and_then(|n| n.strip_prefix(&prefix))
                        .and_then(|n| n.strip_suffix(".bak"))
                        && nonce.len() == 32
                        && nonce.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err(PersistError::Corrupt(format!(
                            "missing {filename} with a legacy backup present, restore it before starting"
                        )));
                    }
                }
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        check_size(file.metadata()?.len())?;
        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(
            file.metadata()?.len().min(MAX_STATE_BYTES) as usize,
        ));
        file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
        check_size(bytes.len() as u64)?;

        let envelope: EnvelopeIn = serde_json::from_slice(&bytes)
            .map_err(|e| PersistError::Corrupt(format!("invalid envelope JSON: {e}")))?;

        let mut value = Scratch(envelope.payload);
        if envelope.schema_version == 0 || envelope.schema_version > max_supported_version {
            return Err(PersistError::UnsupportedSchema {
                found: envelope.schema_version,
                max_supported: max_supported_version,
            });
        }

        value.0.sort_all_objects();
        let canonical_value = &value.0;
        let canonical_bytes = serde_json::to_vec(canonical_value)
            .map(zeroize::Zeroizing::new)
            .map_err(|e| PersistError::Corrupt(format!("failed to canonicalize payload: {e}")))?;
        let computed_sha256 = sha256_hex(&canonical_bytes);

        if computed_sha256 != envelope.sha256 {
            return Err(PersistError::ChecksumMismatch {
                expected: envelope.sha256,
                found: computed_sha256,
            });
        }

        let payload = serde_json::from_slice::<T>(&canonical_bytes)
            .map_err(|e| PersistError::Corrupt(format!("invalid payload schema: {e}")))?;

        Ok(Some((envelope.schema_version, payload)))
    }

    /// Atomically persists durable DNS records (`dns_records.json`, schema v1).
    pub fn save_dns_records(&self, records: &[DnsRecordSpec]) -> Result<(), PersistError> {
        self.write_versioned(DNS_RECORDS_FILENAME, DNS_RECORDS_SCHEMA_VERSION, &records)
    }

    /// Loads durable DNS records (`dns_records.json`, schema v1).
    ///
    /// Returns an empty `Vec` only when `dns_records.json` does not yet exist.
    pub fn load_dns_records(&self) -> Result<Vec<DnsRecordSpec>, PersistError> {
        match self.read_versioned(DNS_RECORDS_FILENAME, DNS_RECORDS_SCHEMA_VERSION)? {
            Some((_version, records)) => Ok(records),
            None => Ok(Vec::new()),
        }
    }

    /// Atomically persists saved LinqR views (`views.json`, schema v1).
    pub fn save_views(&self, views: &[SavedViewRow]) -> Result<(), PersistError> {
        self.write_versioned(VIEWS_FILENAME, VIEWS_SCHEMA_VERSION, &views)
    }

    /// Loads saved LinqR views (`views.json`, schema v1).
    ///
    /// Returns an empty `Vec` only when `views.json` does not yet exist.
    pub fn load_views(&self) -> Result<Vec<SavedViewRow>, PersistError> {
        match self.read_versioned(VIEWS_FILENAME, VIEWS_SCHEMA_VERSION)? {
            Some((_version, views)) => Ok(views),
            None => Ok(Vec::new()),
        }
    }
}

// The journal may contain private key strings. Erase the transient JSON
// tree even when schema, checksum, serialization or disk operations fail.
struct Scratch(Value);
impl Drop for Scratch {
    fn drop(&mut self) {
        fn wipe(value: &mut Value) {
            use zeroize::Zeroize;
            match value {
                Value::String(s) => s.zeroize(),
                // Byte arrays such as authenticator secrets serialize as numbers.
                Value::Number(_) => *value = Value::Null,
                Value::Array(a) => a.iter_mut().for_each(wipe),
                Value::Object(o) => o.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn check_size(length: u64) -> Result<(), PersistError> {
    if length > MAX_STATE_BYTES {
        return Err(PersistError::Corrupt(
            "state envelope exceeds 16 MiB".into(),
        ));
    }
    Ok(())
}

fn create_state_directory(path: &Path) -> io::Result<()> {
    let mut dir = fs::DirBuilder::new();
    dir.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.create(path)
}

pub(crate) fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), PersistError> {
    let parent = target.parent().ok_or_else(|| {
        PersistError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path has no parent directory",
        ))
    })?;
    create_state_directory(parent)?;

    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    // Protect the temporary inode before any signing key bytes reach disk.
    // Machine installs already restrict the parent. A custom directory may not.
    #[cfg(windows)]
    if target
        .file_name()
        .is_some_and(|name| name == "jwt_svid.json")
        || target.extension().is_some_and(|ext| ext == "key")
    {
        use std::os::windows::process::CommandExt;
        let root = std::env::var_os("SystemRoot")
            .ok_or_else(|| io::Error::other("missing system root"))?;
        let acl = std::process::Command::new(Path::new(&root).join(r"System32\icacls.exe"))
            .creation_flags(0x08000000)
            .arg(tmp.path())
            .args([
                "/inheritance:r",
                "/grant:r",
                "*S-1-3-4:F",
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
            ])
            .output()?;
        if !acl.status.success() {
            return Err(io::Error::other("could not restrict signing key permissions").into());
        }
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target).map_err(|e| e.error)?;

    // The rename is already committed. Reporting a failed write here would
    // leave callers using a stale in-memory snapshot after a successful replace.
    #[cfg(unix)]
    if let Err(error) = File::open(parent).and_then(|dir| dir.sync_all()) {
        tracing::warn!(%error, "state replaced but parent sync failed, crash durability uncertain");
    }
    Ok(())
}

#![forbid(unsafe_code)]
//! Crash-safe atomic persistence for durable Koi state (`StateDir`).
//!
//! Implements ADR-043 persistence invariants:
//! - Explicit injected [`StateDir`] (no ambient global discovery).
//! - Atomic write via unpredictable sibling temp file + `sync_all()` + atomic replace.
//! - Versioned, SHA-256 checksummed JSON envelope `{ schema_version, sha256, payload }`.
//! - Fail-closed reads on corrupt, truncated, checksum-mismatched, or unsupported future
//!   schema versions (never silently wipes or default-initializes a corrupt file).

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use koi_wire::{DnsRecordSpec, SavedViewRow};
use rand::Rng as _;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

const DNS_RECORDS_FILENAME: &str = "dns_records.json";
const DNS_RECORDS_SCHEMA_VERSION: u32 = 1;

const VIEWS_FILENAME: &str = "views.json";
const VIEWS_SCHEMA_VERSION: u32 = 1;

const TEMP_NONCE_BYTES: usize = 16;
const MAX_TEMP_CREATE_ATTEMPTS: usize = 8;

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
}

impl StateDir {
    /// Opens `root` as a durable state directory, creating it if it does not exist.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, PersistError> {
        let root = root.into();
        create_state_directory(&root)?;
        Ok(Self { root })
    }

    /// Returns the root path of this state directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves a relative path within this state directory.
    pub fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// Atomically writes `payload` wrapped in a versioned, SHA-256 checksummed envelope.
    pub fn write_versioned<T: Serialize>(
        &self,
        filename: &str,
        schema_version: u32,
        payload: &T,
    ) -> Result<(), PersistError> {
        let raw_value =
            serde_json::to_value(payload).map_err(|e| PersistError::Serialize(e.to_string()))?;
        let canonical_value = canonicalize_value(&raw_value);
        let canonical_bytes = serde_json::to_vec(&canonical_value)
            .map_err(|e| PersistError::Serialize(e.to_string()))?;
        let sha256 = sha256_hex(&canonical_bytes);

        let envelope = EnvelopeOut {
            schema_version,
            sha256: &sha256,
            payload: &canonical_value,
        };
        let encoded = serde_json::to_vec_pretty(&envelope)
            .map_err(|e| PersistError::Serialize(e.to_string()))?;

        let target = self.path(filename);
        atomic_write_bytes(&target, &encoded)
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
        let bytes = match fs::read(&target) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(PersistError::Io(err)),
        };

        let envelope: EnvelopeIn = serde_json::from_slice(&bytes)
            .map_err(|e| PersistError::Corrupt(format!("invalid envelope JSON: {e}")))?;

        if envelope.schema_version > max_supported_version {
            return Err(PersistError::UnsupportedSchema {
                found: envelope.schema_version,
                max_supported: max_supported_version,
            });
        }

        let canonical_value = canonicalize_value(&envelope.payload);
        let canonical_bytes = serde_json::to_vec(&canonical_value)
            .map_err(|e| PersistError::Corrupt(format!("failed to canonicalize payload: {e}")))?;
        let expected_sha256 = sha256_hex(&canonical_bytes);

        if expected_sha256 != envelope.sha256 {
            return Err(PersistError::ChecksumMismatch {
                expected: expected_sha256,
                found: envelope.sha256,
            });
        }

        let payload = serde_json::from_value::<T>(envelope.payload)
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

fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        Value::Object(map) => {
            let mut entries: Vec<(&String, Value)> = map
                .iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            entries.sort_by_key(|(a, _)| *a);
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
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

fn random_sibling_path(parent: &Path, base_name: &str, suffix: &str) -> PathBuf {
    let mut nonce = [0u8; TEMP_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    let token = hex_encode(&nonce);
    parent.join(format!(".{base_name}.{token}.{suffix}"))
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

fn create_unique_temp_file(parent: &Path, base_name: &str) -> io::Result<(PathBuf, File)> {
    // The journal can contain private keys. Restrict the new inode before
    // writing any bytes, including when replacing an existing private file.
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    for attempt in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let tmp_path = random_sibling_path(parent, base_name, "tmp");
        match options.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists
                    && attempt + 1 < MAX_TEMP_CREATE_ATTEMPTS => {}
            Err(err) => return Err(err),
        }
    }
    unreachable!("loop returns on final attempt")
}

pub(crate) fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), PersistError> {
    let parent = target.parent().ok_or_else(|| {
        PersistError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path has no parent directory",
        ))
    })?;
    create_state_directory(parent)?;

    let base_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");

    let (tmp_path, mut file) = create_unique_temp_file(parent, base_name)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(PersistError::Io(err));
    }

    if let Err(err) = replace_file(&tmp_path, target, parent, base_name) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PersistError::Io(err));
    }

    #[cfg(not(windows))]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn replace_file(tmp_path: &Path, target: &Path, parent: &Path, base_name: &str) -> io::Result<()> {
    match fs::rename(tmp_path, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err)
            if target.is_file()
                && matches!(
                    err.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                ) =>
        {
            // Staged fallback on Windows: move existing target to a sibling backup first,
            // rename tmp -> target, and restore backup if the second rename fails.
            let backup_path = random_sibling_path(parent, base_name, "bak");
            fs::rename(target, &backup_path)?;
            match fs::rename(tmp_path, target) {
                Ok(()) => {
                    let _ = fs::remove_file(&backup_path);
                    Ok(())
                }
                Err(rename_err) => {
                    let _ = fs::rename(&backup_path, target);
                    Err(rename_err)
                }
            }
        }
        Err(err) => {
            let _ = (parent, base_name);
            Err(err)
        }
    }
}

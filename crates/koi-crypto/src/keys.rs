//! Passphrase encryption at rest and secret-file I/O.
//!
//! Secret bytes are encrypted with Argon2id (KDF) + AES-256-GCM before
//! writing to disk. The operator's passphrase is required to decrypt them.

use std::fmt;
use std::path::Path;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Argon2, Params};
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::secret::SecretBytes;

/// Salt length for Argon2id key derivation.
const SALT_LEN: usize = 16;

/// Nonce length for AES-256-GCM.
const NONCE_LEN: usize = 12;

// ── KDF Parameters ──────────────────────────────────────────────────

/// Explicit KDF parameters stored alongside encrypted material.
///
/// Defaults to Argon2id with OWASP-recommended parameters for
/// credential storage (65 MiB memory, 3 iterations, 4 lanes).
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct KdfParams {
    /// Algorithm identifier (always "argon2id" for now).
    pub algorithm: String,
    /// Memory cost in KiB (default: 65536 = 64 MiB).
    pub m_cost: u32,
    /// Time cost / iterations (default: 3).
    pub t_cost: u32,
    /// Parallelism / lanes (default: 4).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            m_cost: 65536,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

impl fmt::Debug for KdfParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KdfParams")
            .field("algorithm", &self.algorithm)
            .field("m_cost", &self.m_cost)
            .field("t_cost", &self.t_cost)
            .field("p_cost", &self.p_cost)
            .finish()
    }
}

// ── Encrypted Key ───────────────────────────────────────────────────

/// Encrypted key material stored on disk.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
pub struct EncryptedKey {
    pub ciphertext: Vec<u8>,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    /// KDF parameters used to derive the encryption key.
    /// Defaults to standard Argon2id params for backward compatibility
    /// with files that don't include this field.
    #[serde(default)]
    pub kdf_params: KdfParams,
}

impl fmt::Debug for EncryptedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedKey")
            .field("ciphertext", &"[REDACTED]")
            .field("salt_len", &self.salt.len())
            .field("nonce_len", &self.nonce.len())
            .field("kdf_params", &self.kdf_params)
            .finish()
    }
}

// ── File I/O ────────────────────────────────────────────────────────

/// Write secret material to a file with restricted permissions.
///
/// On Unix, sets file mode to 0o600 (owner read/write only).
/// On Windows, strips inherited access and grants full control only to SYSTEM,
/// Administrators, and the current process user before any secret bytes are staged.
pub fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), CryptoError> {
    let options = koi_common::persist::AtomicWriteOptions::new().with_unix_mode(0o600);

    #[cfg(windows)]
    let outcome = koi_common::persist::write_bytes_atomic_with_options_and_prepare_stage(
        path,
        data,
        options,
        restrict_windows_acl,
    )?;
    #[cfg(not(windows))]
    let outcome = koi_common::persist::write_bytes_atomic_with_options(path, data, options)?;

    if let koi_common::persist::AtomicCommit::DurabilityUncertain(error) = outcome {
        // The replacement is already visible. Reporting an ordinary write failure here would
        // leave callers behind the secret they and a restarted process can immediately read.
        tracing::error!(
            path = %path.display(),
            %error,
            "secret file is visible, but its crash durability could not be confirmed"
        );
    }
    Ok(())
}

/// Save an encrypted key to a JSON file.
pub fn save_encrypted_key(path: &Path, encrypted: &EncryptedKey) -> Result<(), CryptoError> {
    let json = serde_json::to_string_pretty(encrypted)
        .map_err(|e| CryptoError::Serialization(e.to_string()))?;

    write_secret_file(path, json.as_bytes())?;

    tracing::debug!(path = %path.display(), "Encrypted key saved");
    Ok(())
}

/// Load an encrypted key from a JSON file.
pub fn load_encrypted_key(path: &Path) -> Result<EncryptedKey, CryptoError> {
    let json = std::fs::read_to_string(path)?;
    let encrypted: EncryptedKey =
        serde_json::from_str(&json).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    Ok(encrypted)
}

// ── Encryption / Decryption ─────────────────────────────────────────

/// Encrypt arbitrary bytes with passphrase-derived AES-256-GCM.
pub fn encrypt_bytes(plaintext: &[u8], passphrase: &str) -> Result<EncryptedKey, CryptoError> {
    let mut salt = vec![0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);

    let mut nonce_bytes = vec![0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let kdf_params = KdfParams::default();
    let aes_key = derive_aes_key(passphrase, &salt, &kdf_params)?;
    let cipher =
        Aes256Gcm::new_from_slice(&aes_key).map_err(|e| CryptoError::Encryption(e.to_string()))?;

    let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Encryption("nonce length mismatch".into()))?;
    let nonce = Nonce::from(nonce_arr);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;

    Ok(EncryptedKey {
        ciphertext,
        salt,
        nonce: nonce_bytes,
        kdf_params,
    })
}

/// Decrypt bytes encrypted with `encrypt_bytes`.
pub fn decrypt_bytes(encrypted: &EncryptedKey, passphrase: &str) -> Result<Vec<u8>, CryptoError> {
    let aes_key = derive_aes_key(passphrase, &encrypted.salt, &encrypted.kdf_params)?;
    let cipher =
        Aes256Gcm::new_from_slice(&aes_key).map_err(|e| CryptoError::Decryption(e.to_string()))?;

    let nonce_arr: [u8; NONCE_LEN] = encrypted
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Decryption("invalid nonce length".into()))?;
    let nonce = Nonce::from(nonce_arr);
    let plaintext = cipher
        .decrypt(&nonce, encrypted.ciphertext.as_ref())
        .map_err(|_| CryptoError::Decryption("decryption failed (wrong passphrase?)".into()))?;

    Ok(plaintext)
}

/// Derive a 256-bit AES key from a passphrase using Argon2id with explicit params.
/// Minimum Argon2id parameters to prevent downgrade from tampered key files.
const MIN_M_COST: u32 = 8192; // 8 MiB
const MIN_T_COST: u32 = 1;
const MIN_P_COST: u32 = 1;

fn derive_aes_key(
    passphrase: &str,
    salt: &[u8],
    kdf_params: &KdfParams,
) -> Result<SecretBytes, CryptoError> {
    if kdf_params.m_cost < MIN_M_COST
        || kdf_params.t_cost < MIN_T_COST
        || kdf_params.p_cost < MIN_P_COST
    {
        return Err(CryptoError::KeyDerivation(format!(
            "KDF params below minimum: m_cost={} (min {}), t_cost={} (min {}), p_cost={} (min {})",
            kdf_params.m_cost,
            MIN_M_COST,
            kdf_params.t_cost,
            MIN_T_COST,
            kdf_params.p_cost,
            MIN_P_COST,
        )));
    }
    let mut key = vec![0u8; 32];
    let params = Params::new(
        kdf_params.m_cost,
        kdf_params.t_cost,
        kdf_params.p_cost,
        Some(32),
    )
    .map_err(|e| CryptoError::KeyDerivation(format!("invalid KDF params: {e}")))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;
    Ok(SecretBytes::new(key))
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("encryption: {0}")]
    Encryption(String),
    #[error("decryption: {0}")]
    Decryption(String),
    #[error("key derivation: {0}")]
    KeyDerivation(String),
    #[error("serialization: {0}")]
    Serialization(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// Restrict a Windows stage using the platform's real `icacls` capability.
///
/// Strips inherited permissions and grants full control to SYSTEM,
/// the built-in Administrators group, and the current process user.
#[cfg(windows)]
pub(crate) fn restrict_windows_acl(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    // Command::arg() handles CreateProcess quoting; passing Path directly also preserves
    // non-Unicode Windows paths.
    let mut command = std::process::Command::new("icacls");
    command.arg(path).args([
        "/inheritance:r",
        "/grant:r",
        "SYSTEM:F",
        "/grant:r",
        "BUILTIN\\Administrators:F",
    ]);
    if let Ok(user) = std::env::var("USERNAME") {
        if !user.eq_ignore_ascii_case("SYSTEM") {
            command.arg("/grant:r").arg(format!("{user}:F"));
        }
    }
    let output = command.creation_flags(CREATE_NO_WINDOW).output()?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    Err(std::io::Error::other(format!(
        "icacls failed with {}{}",
        output.status,
        if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        }
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_key_serialization_round_trip() {
        let encrypted = encrypt_bytes(b"serialization test secret", "test").unwrap();

        let json = serde_json::to_string(&encrypted).unwrap();
        let deserialized: EncryptedKey = serde_json::from_str(&json).unwrap();

        let decrypted = decrypt_bytes(&deserialized, "test").unwrap();
        assert_eq!(decrypted, b"serialization test secret");
    }

    #[test]
    fn save_and_load_encrypted_key() {
        let dir = std::env::temp_dir().join("koi-crypto-test-keys");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test-key.enc");

        let encrypted = encrypt_bytes(b"save load test secret", "save-test").unwrap();

        save_encrypted_key(&path, &encrypted).unwrap();
        let loaded = load_encrypted_key(&path).unwrap();
        let decrypted = decrypt_bytes(&loaded, "save-test").unwrap();

        assert_eq!(decrypted, b"save load test secret");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_secret_file_atomically_replaces_existing_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("secret");

        write_secret_file(&path, b"first").unwrap();
        write_secret_file(&path, b"second").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn write_secret_file_replaces_permissive_target_with_owner_only_stage() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("secret");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();

        write_secret_file(&path, b"new secret").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new secret");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_failure_is_propagated() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("does-not-exist");

        let error = restrict_windows_acl(&missing).unwrap_err();

        assert!(!error.to_string().is_empty());
    }

    // ── CryptoError variant coverage ─────────────────────────────────

    #[test]
    fn crypto_error_display_messages() {
        let cases: Vec<(CryptoError, &str)> = vec![
            (CryptoError::Encryption("cipher fail".into()), "cipher fail"),
            (CryptoError::Decryption("wrong pass".into()), "wrong pass"),
            (
                CryptoError::KeyDerivation("argon fail".into()),
                "argon fail",
            ),
            (
                CryptoError::Serialization("json broken".into()),
                "json broken",
            ),
            (
                CryptoError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "no file")),
                "no file",
            ),
        ];
        for (error, expected_substring) in cases {
            let msg = error.to_string();
            assert!(
                msg.contains(expected_substring),
                "{error:?} message should contain \"{expected_substring}\", got: \"{msg}\""
            );
        }
    }

    #[test]
    fn decrypt_bytes_with_wrong_passphrase_returns_decryption_error() {
        let plaintext = b"test data for encryption";
        let encrypted = encrypt_bytes(plaintext, "correct").unwrap();
        let result = decrypt_bytes(&encrypted, "wrong");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, CryptoError::Decryption(_)));
    }

    #[test]
    fn decrypt_bytes_with_tampered_nonce_fails() {
        let plaintext = b"tamper test data";
        let mut encrypted = encrypt_bytes(plaintext, "pass").unwrap();
        encrypted.nonce = vec![0u8; 12]; // replace nonce with zeros
        let result = decrypt_bytes(&encrypted, "pass");
        assert!(result.is_err());
    }

    #[test]
    fn encrypt_decrypt_bytes_round_trip() {
        let plaintext = b"round trip bytes test";
        let encrypted = encrypt_bytes(plaintext, "secret").unwrap();
        let decrypted = decrypt_bytes(&encrypted, "secret").unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn load_encrypted_key_from_nonexistent_file() {
        let path = std::env::temp_dir().join("koi-crypto-nonexistent-12345.enc");
        let result = load_encrypted_key(&path);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), CryptoError::Io(_)));
    }

    #[test]
    fn kdf_params_default_values() {
        let params = KdfParams::default();
        assert_eq!(params.algorithm, "argon2id");
        assert_eq!(params.m_cost, 65536);
        assert_eq!(params.t_cost, 3);
        assert_eq!(params.p_cost, 4);
    }

    #[test]
    fn encrypted_key_debug_redacts_ciphertext() {
        let encrypted = encrypt_bytes(b"secret data", "pass").unwrap();
        let debug = format!("{encrypted:?}");
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn encrypted_key_backward_compat_without_kdf_params() {
        // Simulate a legacy JSON without kdf_params field
        let json = r#"{"ciphertext":[1,2,3],"salt":[4,5,6],"nonce":[7,8,9]}"#;
        let ek: EncryptedKey = serde_json::from_str(json).unwrap();
        assert_eq!(ek.kdf_params.algorithm, "argon2id");
        assert_eq!(ek.kdf_params.m_cost, 65536);
    }
}

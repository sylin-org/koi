//! Passphrase-encrypted, screenshot-safe Recovery QR token codec (`koi-recovery:v1-enc:...`
//! and plain vault token `koi-recovery:v1:...`).
//!
//! Designed so operators can screenshot or save a Night-Garden Recovery QR Card to their
//! phone without exposing the raw 256-bit recovery seed if their photo library is ever
//! compromised: the seed is wrapped with PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM.

use std::num::NonZeroU32;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng as _;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::words::{RecoverySheet, WordsError};

/// Prefix for passphrase-encrypted screenshot-safe Recovery QR tokens.
pub const RECOVERY_ENC_PREFIX: &str = "koi-recovery:v1-enc:";
/// Prefix for unencrypted compact Recovery QR tokens (for password managers).
pub const RECOVERY_PLAIN_PREFIX: &str = "koi-recovery:v1:";

const FORMAT_VERSION: u8 = 2;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const PBKDF2_ITERATIONS: u32 = 600_000;
const MIN_PASSPHRASE_LEN: usize = 8;
const AAD_LABEL: &[u8] = b"koi-recovery/v1-enc";

/// Errors returned while encoding or decoding a Recovery QR token.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RecoveryCardError {
    #[error("passphrase must be at least {MIN_PASSPHRASE_LEN} characters")]
    PassphraseTooShort,
    #[error("passphrase is required to unlock this encrypted recovery card")]
    PassphraseRequired,
    #[error("wrong passphrase or corrupted recovery card")]
    DecryptionFailed,
    #[error("invalid recovery token format: {0}")]
    InvalidFormat(String),
    #[error("recovery word list error: {0}")]
    Words(#[from] WordsError),
}

/// Wraps a `RecoverySheet` with PBKDF2-HMAC-SHA256 + AES-256-GCM into a compact
/// `koi-recovery:v1-enc:...` string safe to render as a screenshot-friendly QR card.
pub fn encode_encrypted_recovery_token(
    sheet: &RecoverySheet,
    passphrase: &str,
) -> Result<String, RecoveryCardError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(RecoveryCardError::PassphraseTooShort);
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERATIONS).expect("non-zero iterations"),
        &salt,
        passphrase.as_bytes(),
        &mut *key_bytes,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &*key_bytes)
        .map_err(|_| RecoveryCardError::DecryptionFailed)?;
    drop(key_bytes);
    let key = LessSafeKey::new(unbound);

    let mut in_out = Zeroizing::new(Vec::with_capacity(48));
    in_out.extend_from_slice(sheet.entropy());
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    key.seal_in_place_append_tag(nonce, Aad::from(AAD_LABEL), &mut *in_out)
        .map_err(|_| RecoveryCardError::DecryptionFailed)?;

    let mut blob = Vec::with_capacity(1 + SALT_LEN + NONCE_LEN + in_out.len());
    blob.push(FORMAT_VERSION);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&in_out);

    Ok(format!(
        "{RECOVERY_ENC_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(blob)
    ))
}

/// Encodes a `RecoverySheet` as a compact unencrypted `koi-recovery:v1:...` vault token.
pub fn encode_plain_recovery_token(sheet: &RecoverySheet) -> Zeroizing<String> {
    let mut token = Zeroizing::new(String::with_capacity(RECOVERY_PLAIN_PREFIX.len() + 44));
    token.push_str(RECOVERY_PLAIN_PREFIX);
    URL_SAFE_NO_PAD.encode_string(sheet.entropy(), &mut token);
    token
}

/// Unified recovery input parser supporting:
/// 1. Passphrase-encrypted QR tokens (`koi-recovery:v1-enc:...`)
/// 2. Compact vault tokens (`koi-recovery:v1:...`)
/// 3. Standard 24-word recovery sheets
pub fn decode_recovery_input(
    raw_input: &str,
    passphrase: Option<&str>,
) -> Result<RecoverySheet, RecoveryCardError> {
    let trimmed = raw_input.trim();
    if let Some(payload) = trimmed.strip_prefix(RECOVERY_ENC_PREFIX) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(RecoveryCardError::PassphraseRequired)?;
        let blob = URL_SAFE_NO_PAD
            .decode(payload.trim())
            .map_err(|e| RecoveryCardError::InvalidFormat(format!("bad base64: {e}")))?;
        let min_len = 1 + SALT_LEN + NONCE_LEN + 32 + 16;
        if blob.len() != min_len {
            return Err(RecoveryCardError::InvalidFormat(
                "encrypted payload length mismatch".into(),
            ));
        }
        // The outer URI is unchanged. Never accept a caller-specified work factor.
        let iterations = match blob[0] {
            1 => 210_000,
            FORMAT_VERSION => PBKDF2_ITERATIONS,
            other => {
                return Err(RecoveryCardError::InvalidFormat(format!(
                    "unsupported recovery card version {other}"
                )));
            }
        };
        let salt = &blob[1..1 + SALT_LEN];
        let nonce_slice = &blob[1 + SALT_LEN..1 + SALT_LEN + NONCE_LEN];
        let mut ciphertext = Zeroizing::new(blob[1 + SALT_LEN + NONCE_LEN..].to_vec());

        let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
        pbkdf2::derive(
            PBKDF2_HMAC_SHA256,
            NonZeroU32::new(iterations).expect("non-zero iterations"),
            salt,
            pass.as_bytes(),
            &mut *key_bytes,
        );
        let unbound = UnboundKey::new(&AES_256_GCM, &*key_bytes)
            .map_err(|_| RecoveryCardError::DecryptionFailed)?;
        drop(key_bytes);
        let key = LessSafeKey::new(unbound);

        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(nonce_slice);
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let plaintext = key
            .open_in_place(nonce, Aad::from(AAD_LABEL), &mut ciphertext)
            .map_err(|_| RecoveryCardError::DecryptionFailed)?;
        if plaintext.len() != 32 {
            return Err(RecoveryCardError::DecryptionFailed);
        }
        let mut entropy = Zeroizing::new([0u8; 32]);
        entropy.copy_from_slice(plaintext);
        return Ok(RecoverySheet::from_entropy(*entropy));
    }

    if let Some(payload) = trimmed.strip_prefix(RECOVERY_PLAIN_PREFIX) {
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(payload.trim())
                .map_err(|e| RecoveryCardError::InvalidFormat(format!("bad base64: {e}")))?,
        );
        if bytes.len() != 32 {
            return Err(RecoveryCardError::InvalidFormat(
                "expected 32-byte recovery seed".into(),
            ));
        }
        let mut entropy = Zeroizing::new([0u8; 32]);
        entropy.copy_from_slice(&bytes);
        return Ok(RecoverySheet::from_entropy(*entropy));
    }

    Ok(RecoverySheet::parse(trimmed)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_recovery_card_round_trip_and_wrong_passphrase_rejection() {
        let sheet = RecoverySheet::generate();
        let token =
            encode_encrypted_recovery_token(&sheet, "night-garden-42").expect("encrypt card");
        assert!(token.starts_with(RECOVERY_ENC_PREFIX));
        assert!(token.len() < 140, "QR token should remain compact");

        let recovered =
            decode_recovery_input(&token, Some("night-garden-42")).expect("decrypt card");
        assert_eq!(recovered.entropy(), sheet.entropy());
        assert_eq!(recovered.words(), sheet.words());

        assert_eq!(
            decode_recovery_input(&token, None),
            Err(RecoveryCardError::PassphraseRequired)
        );
        assert_eq!(
            decode_recovery_input(&token, Some("wrong-passphrase")),
            Err(RecoveryCardError::DecryptionFailed)
        );
        assert_eq!(
            encode_encrypted_recovery_token(&sheet, "short"),
            Err(RecoveryCardError::PassphraseTooShort)
        );
    }

    #[test]
    fn plain_token_and_24_words_both_decode_identically() {
        let sheet = RecoverySheet::generate();
        let plain = encode_plain_recovery_token(&sheet);
        let from_plain = decode_recovery_input(&plain, None).expect("decode plain");
        let from_words = decode_recovery_input(&sheet.format_phrase(), None).expect("decode words");
        assert_eq!(from_plain.entropy(), sheet.entropy());
        assert_eq!(from_words.entropy(), sheet.entropy());
    }
}

#[test]
fn recovery_card_v2_rejects_short_passphrases_and_reads_v1() {
    let sheet = RecoverySheet::from_entropy([42; 32]);
    // Version 1 fixture, generated with deterministic public test entropy.
    let legacy = "koi-recovery:v1-enc:AQJqYo5wdpUZYYgNz9P3EAwv5ZXvkYpyK3-EBwikQKFEKldZV0dvCvRYJ-xzHc3HNE4tOiwxisEpo1MndRsxi85BPeJ7fGedRtsY5z0";
    assert_eq!(
        decode_recovery_input(legacy, Some("abcdef")).unwrap(),
        sheet
    );
    assert_eq!(PBKDF2_ITERATIONS, 600_000);
    assert_eq!(
        encode_encrypted_recovery_token(&sheet, "1234567"),
        Err(RecoveryCardError::PassphraseTooShort)
    );
    let token = encode_encrypted_recovery_token(&sheet, "12345678").unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(token.strip_prefix(RECOVERY_ENC_PREFIX).unwrap())
            .unwrap()[0],
        2
    );
    assert_eq!(
        decode_recovery_input(&token, Some("12345678")).unwrap(),
        sheet
    );
}

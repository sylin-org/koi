//! Post-quantum ML-DSA-65 (FIPS 204) keys, signatures, HKDF derivation, and
//! ADR-048 domain-separated SHA-256 / HMAC-SHA-256 primitives.

use std::fmt;

use aws_lc_rs::hkdf::{self, HKDF_SHA256, Salt};
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::link::{MachineKeyId, SpacePin};

/// Fixed byte length of an ML-DSA-65 public key (FIPS 204).
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;

/// Fixed byte length of an ML-DSA-65 signature (FIPS 204).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// Fixed byte length of an ML-DSA-65 seed (FIPS 204).
pub const ML_DSA_65_SEED_LEN: usize = 32;

/// Fixed byte length of SHA-256 digests and identifiers.
pub const HASH_LEN: usize = 32;

/// Fixed byte length of an mDNS daily tag (first 16 bytes of HMAC-SHA-256).
pub const MDNS_TAG_BYTES: usize = 16;

/// Domain separation label for deriving a `MachineKeyId` from an ML-DSA-65 public key.
pub const LABEL_KEY_ID: &[u8] = b"koi-certmesh/key-id/v1\0";

/// Domain separation label for computing a roster hash over canonical `body_bytes`.
pub const LABEL_ROSTER_HASH: &[u8] = b"koi-certmesh/roster-hash/v1\0";

/// Domain separation label for computing a join request hash.
pub const LABEL_REQUEST_HASH: &[u8] = b"koi-certmesh/request-hash/v1\0";

/// Domain separation label for HMAC-SHA-256 daily mDNS tags keyed by the space pin.
pub const LABEL_MDNS_TAG: &[u8] = b"koi-certmesh/mdns-tag/v1\0";

/// Domain separation label for ML-DSA-65 roster signatures.
pub const LABEL_ROSTER_SIGNING: &[u8] = b"koi-certmesh/roster/v1\0";

/// Domain separation label for a new recovery key's co-signature on an epoch start.
pub const LABEL_ROSTER_NEW_RECOVERY_SIGNING: &[u8] = b"koi-certmesh/roster-new-recovery/v1\0";

/// Domain separation label for keeper stamp signatures.
pub const LABEL_STAMP_SIGNING: &[u8] = b"koi-certmesh/stamp/v1\0";

/// Domain separation label for join request self-signatures.
pub const LABEL_REQUEST_SIGNING: &[u8] = b"koi-certmesh/request/v1\0";

/// HKDF salt for deriving keys from 24-word recovery entropy.
pub const LABEL_WORDS_SALT: &[u8] = b"koi-certmesh/words/v1";

/// HKDF info for deriving the 32-byte ML-DSA-65 recovery key seed.
pub const LABEL_RECOVERY_KEY_INFO: &[u8] = b"koi-certmesh/recovery-key/v1";

/// HKDF info for deriving a distinct 32-byte non-lattice backup recovery seed
/// (reserved for hash-based SLH-DSA / FIPS 205 agility) from the same 24-word mnemonic.
pub const LABEL_RECOVERY_BACKUP_INFO: &[u8] = b"koi-certmesh/recovery-backup-key/v1";

/// Fixed byte length of the domain-separated backup recovery seed.
pub const RECOVERY_BACKUP_SEED_LEN: usize = 32;

/// Errors raised by cryptographic operations in `koi-roster`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("ML-DSA-65 key generation failed")]
    KeyGeneration,
    #[error("invalid seed length: expected {expected} bytes, got {actual}")]
    InvalidSeedLength { expected: usize, actual: usize },
    #[error("invalid ML-DSA-65 public key length: expected {expected} bytes, got {actual}")]
    InvalidPublicKeyLength { expected: usize, actual: usize },
    #[error("invalid ML-DSA-65 signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },
    #[error("invalid private key encoding")]
    InvalidKeyFormat,
    #[error("ML-DSA-65 signing failed")]
    SigningFailed,
    #[error("ML-DSA-65 signature verification failed")]
    VerificationFailed,
    #[error("HKDF key derivation failed")]
    KeyDerivationFailed,
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(String),
}

/// An ML-DSA-65 public key (1,952 bytes, FIPS 204).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Wraps raw ML-DSA-65 public key bytes after enforcing the 1,952-byte length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidPublicKeyLength {
                expected: ML_DSA_65_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Returns the raw 1,952-byte ML-DSA-65 public key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Computes the domain-separated `MachineKeyId` for this public key.
    pub fn key_id(&self) -> MachineKeyId {
        key_id(self)
    }

    /// Verifies an ML-DSA-65 signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), CryptoError> {
        UnparsedPublicKey::new(&ML_DSA_65, &self.0)
            .verify(message, signature.as_bytes())
            .map_err(|_| CryptoError::VerificationFailed)
    }

    /// Verifies an ML-DSA-65 signature over `label || body`.
    pub fn verify_with_label(
        &self,
        label: &[u8],
        body: &[u8],
        signature: &Signature,
    ) -> Result<(), CryptoError> {
        let mut signed = Vec::with_capacity(label.len() + body.len());
        signed.extend_from_slice(label);
        signed.extend_from_slice(body);
        self.verify(&signed, signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = self.key_id();
        let prefix: String = id.0.chars().take(12).collect();
        write!(f, "PublicKey({prefix}..)")
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(&encoded)
            .map_err(|e| de::Error::custom(format!("invalid base64 public key: {e}")))?;
        Self::from_bytes(&bytes).map_err(de::Error::custom)
    }
}

/// An ML-DSA-65 signature (3,309 bytes, FIPS 204).
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// Wraps raw ML-DSA-65 signature bytes after enforcing the 3,309-byte length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != ML_DSA_65_SIGNATURE_LEN {
            return Err(CryptoError::InvalidSignatureLength {
                expected: ML_DSA_65_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Returns the raw 3,309-byte ML-DSA-65 signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({} bytes)", self.0.len())
    }
}

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(&encoded)
            .map_err(|e| de::Error::custom(format!("invalid base64 signature: {e}")))?;
        Self::from_bytes(&bytes).map_err(de::Error::custom)
    }
}

/// An ML-DSA-65 signing key pair whose private seed is zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyPair {
    seed: Option<[u8; ML_DSA_65_SEED_LEN]>,
    #[zeroize(skip)]
    inner: PqdsaKeyPair,
    #[zeroize(skip)]
    public_key: PublicKey,
}

impl KeyPair {
    /// Generates a fresh random ML-DSA-65 key pair (for operator or machine keys).
    pub fn generate() -> Result<Self, CryptoError> {
        let inner =
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| CryptoError::KeyGeneration)?;
        Self::from_inner(inner)
    }

    /// Deterministically constructs an ML-DSA-65 key pair from a 32-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        if seed.len() != ML_DSA_65_SEED_LEN {
            return Err(CryptoError::InvalidSeedLength {
                expected: ML_DSA_65_SEED_LEN,
                actual: seed.len(),
            });
        }
        let inner = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let mut seed_arr = [0u8; ML_DSA_65_SEED_LEN];
        seed_arr.copy_from_slice(seed);
        let public_key = PublicKey::from_bytes(inner.public_key().as_ref())?;
        Ok(Self {
            seed: Some(seed_arr),
            inner,
            public_key,
        })
    }

    /// Deterministically derives the recovery ML-DSA-65 key pair from 256-bit
    /// recovery-sheet entropy using HKDF-SHA256 (`koi-certmesh/words/v1`).
    pub fn derive_recovery(entropy: &[u8; 32]) -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_65_SEED_LEN]);
        hkdf_sha256_expand(
            LABEL_WORDS_SALT,
            entropy,
            LABEL_RECOVERY_KEY_INFO,
            &mut *seed,
        )?;
        Self::from_seed(&*seed)
    }

    /// Parses an ML-DSA-65 key pair from PKCS#8 v1 DER bytes.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, CryptoError> {
        let inner = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, pkcs8)
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        Self::from_inner(inner)
    }

    fn from_inner(inner: PqdsaKeyPair) -> Result<Self, CryptoError> {
        let public_key = PublicKey::from_bytes(inner.public_key().as_ref())?;
        let seed = inner.seed().ok().and_then(|s| {
            let bytes = s.as_ref();
            if bytes.len() == ML_DSA_65_SEED_LEN {
                let mut arr = [0u8; ML_DSA_65_SEED_LEN];
                arr.copy_from_slice(bytes);
                Some(arr)
            } else {
                None
            }
        });
        Ok(Self {
            seed,
            inner,
            public_key,
        })
    }

    /// Serializes this key pair to PKCS#8 v1 DER bytes inside a zeroizing buffer.
    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let doc = self
            .inner
            .to_pkcs8v1()
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        Ok(Zeroizing::new(doc.as_ref().to_vec()))
    }

    /// Returns the 32-byte seed if available.
    pub fn seed(&self) -> Option<&[u8; ML_DSA_65_SEED_LEN]> {
        self.seed.as_ref()
    }

    /// Returns the public key half.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Returns the domain-separated `MachineKeyId` for this key pair.
    pub fn key_id(&self) -> MachineKeyId {
        self.public_key.key_id()
    }

    /// Signs `message` with ML-DSA-65 (FIPS 204, empty context).
    pub fn sign(&self, message: &[u8]) -> Result<Signature, CryptoError> {
        let mut sig_buf = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
        let written = self
            .inner
            .sign(message, &mut sig_buf)
            .map_err(|_| CryptoError::SigningFailed)?;
        if written != ML_DSA_65_SIGNATURE_LEN {
            return Err(CryptoError::SigningFailed);
        }
        Signature::from_bytes(&sig_buf)
    }

    /// Signs `label || body` with ML-DSA-65.
    pub fn sign_with_label(&self, label: &[u8], body: &[u8]) -> Result<Signature, CryptoError> {
        let mut payload = Vec::with_capacity(label.len() + body.len());
        payload.extend_from_slice(label);
        payload.extend_from_slice(body);
        self.sign(&payload)
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

struct HkdfOutputLen(usize);

impl hkdf::KeyType for HkdfOutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Algorithm-agile recovery derivation bundle produced from a single 24-word
/// recovery sheet (256-bit entropy) with zero extra operator UX steps.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKeyBundle {
    primary: KeyPair,
    backup_seed: [u8; RECOVERY_BACKUP_SEED_LEN],
}

impl RecoveryKeyBundle {
    /// Derives both the primary ML-DSA-65 recovery keypair and an independent,
    /// domain-separated 32-byte backup seed (reserved for hash-based SLH-DSA / FIPS 205)
    /// from the same 256-bit recovery entropy.
    pub fn derive(entropy: &[u8; 32]) -> Result<Self, CryptoError> {
        let primary = KeyPair::derive_recovery(entropy)?;
        let backup = derive_recovery_backup_seed(entropy)?;
        Ok(Self {
            primary,
            backup_seed: *backup,
        })
    }

    /// Primary post-quantum recovery signing keypair (`ML-DSA-65`, FIPS 204).
    pub fn primary(&self) -> &KeyPair {
        &self.primary
    }

    /// Consumes the bundle and returns the primary ML-DSA-65 recovery keypair.
    pub fn into_primary(mut self) -> KeyPair {
        let primary = KeyPair::from_seed(
            self.primary
                .seed()
                .expect("derived recovery keypair always retains seed"),
        )
        .expect("valid derived ML-DSA-65 seed");
        self.backup_seed.zeroize();
        primary
    }

    /// Domain-separated 32-byte backup seed reserved for non-lattice recovery agility.
    pub fn backup_seed(&self) -> &[u8; RECOVERY_BACKUP_SEED_LEN] {
        &self.backup_seed
    }

    /// Canonical identifier of the active primary recovery algorithm.
    pub fn primary_algorithm(&self) -> &'static str {
        "ML-DSA-65"
    }

    /// Canonical identifier of the algorithm-agile backup derivation slot.
    pub fn backup_algorithm(&self) -> &'static str {
        "SLH-DSA-SHA2-128s-seed-ready"
    }
}

/// Deterministically derives an independent 32-byte backup recovery seed
/// (domain-separated via [`LABEL_RECOVERY_BACKUP_INFO`]) from 256-bit recovery
/// entropy without changing the primary ML-DSA-65 keypair.
pub fn derive_recovery_backup_seed(
    entropy: &[u8; 32],
) -> Result<Zeroizing<[u8; RECOVERY_BACKUP_SEED_LEN]>, CryptoError> {
    let mut seed = Zeroizing::new([0u8; RECOVERY_BACKUP_SEED_LEN]);
    hkdf_sha256_expand(
        LABEL_WORDS_SALT,
        entropy,
        LABEL_RECOVERY_BACKUP_INFO,
        &mut *seed,
    )?;
    Ok(seed)
}

/// Expands keying material using HKDF-SHA256 (`RFC 5869`).
pub fn hkdf_sha256_expand(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let salt = Salt::new(HKDF_SHA256, salt);
    let prk = salt.extract(ikm);
    let info_slice = [info];
    let okm = prk
        .expand(&info_slice, HkdfOutputLen(out.len()))
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    okm.fill(out).map_err(|_| CryptoError::KeyDerivationFailed)
}

/// Computes `SHA-256(label || data)`.
pub fn sha256_domain(label: &[u8], data: &[u8]) -> [u8; HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(label);
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the raw 32-byte key ID of an ML-DSA-65 public key.
pub fn key_id_bytes(public_key: &PublicKey) -> [u8; HASH_LEN] {
    sha256_domain(LABEL_KEY_ID, public_key.as_bytes())
}

/// Computes the canonical `MachineKeyId` (lowercase hex) of an ML-DSA-65 public key.
pub fn key_id(public_key: &PublicKey) -> MachineKeyId {
    MachineKeyId(hex_encode(&key_id_bytes(public_key)))
}

/// Computes the raw 32-byte roster hash over canonical `body_bytes`.
pub fn roster_hash_bytes(body_bytes: &[u8]) -> [u8; HASH_LEN] {
    sha256_domain(LABEL_ROSTER_HASH, body_bytes)
}

/// Computes the canonical lowercase hex roster hash over `body_bytes`.
pub fn roster_hash(body_bytes: &[u8]) -> String {
    hex_encode(&roster_hash_bytes(body_bytes))
}

/// Computes the raw 32-byte request hash over canonical request bytes.
pub fn request_hash_bytes(body_bytes: &[u8]) -> [u8; HASH_LEN] {
    sha256_domain(LABEL_REQUEST_HASH, body_bytes)
}

/// Computes the canonical lowercase hex request hash over request bytes.
pub fn request_hash(body_bytes: &[u8]) -> String {
    hex_encode(&request_hash_bytes(body_bytes))
}

/// Computes the 16-byte daily mDNS discovery tag from raw 32-byte pin, key ID, and UTC day.
pub fn mdns_tag_bytes(
    pin_bytes: &[u8; HASH_LEN],
    key_id: &[u8; HASH_LEN],
    utc_day: u32,
) -> Result<[u8; MDNS_TAG_BYTES], CryptoError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(pin_bytes)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(LABEL_MDNS_TAG);
    mac.update(key_id);
    mac.update(&utc_day.to_be_bytes());
    let full: [u8; HASH_LEN] = mac.finalize().into_bytes().into();
    let mut out = [0u8; MDNS_TAG_BYTES];
    out.copy_from_slice(&full[..MDNS_TAG_BYTES]);
    Ok(out)
}

/// Computes the 32-character lowercase hex mDNS tag for `(pin, key_id, utc_day)`.
pub fn mdns_tag(
    pin: &SpacePin,
    key_id: &MachineKeyId,
    utc_day: u32,
) -> Result<String, CryptoError> {
    let pin_bytes = hex_decode_32(&pin.0)?;
    let key_bytes = hex_decode_32(&key_id.0)?;
    let tag = mdns_tag_bytes(&pin_bytes, &key_bytes, utc_day)?;
    Ok(hex_encode(&tag))
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a 64-character hex string into 32 bytes.
pub fn hex_decode_32(hex: &str) -> Result<[u8; HASH_LEN], CryptoError> {
    let bytes = hex.as_bytes();
    if bytes.len() != HASH_LEN * 2 {
        return Err(CryptoError::InvalidHex(format!(
            "expected {} hex chars, got {}",
            HASH_LEN * 2,
            bytes.len()
        )));
    }
    let mut out = [0u8; HASH_LEN];
    let (chunks, _) = bytes.as_chunks::<2>();
    for (i, chunk) in chunks.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::InvalidHex(format!(
            "invalid hex byte 0x{b:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_65_generate_sign_verify_and_key_id() {
        let kp = KeyPair::generate().expect("keygen");
        assert_eq!(kp.public_key().as_bytes().len(), ML_DSA_65_PUBLIC_KEY_LEN);

        let msg = b"hello certmesh";
        let sig = kp.sign(msg).expect("sign");
        assert_eq!(sig.as_bytes().len(), ML_DSA_65_SIGNATURE_LEN);
        kp.public_key().verify(msg, &sig).expect("verify");

        // Tampered message must fail.
        assert_eq!(
            kp.public_key().verify(b"hello certmesH", &sig),
            Err(CryptoError::VerificationFailed)
        );

        // Key ID is deterministic and 64 lowercase hex chars.
        let id = kp.key_id();
        assert_eq!(id.0.len(), 64);
        assert_eq!(id, key_id(kp.public_key()));
    }

    #[test]
    fn deterministic_recovery_derivation_and_pkcs8_round_trip() {
        let entropy = [0x42u8; 32];
        let k1 = KeyPair::derive_recovery(&entropy).expect("derive 1");
        let k2 = KeyPair::derive_recovery(&entropy).expect("derive 2");
        assert_eq!(k1.public_key(), k2.public_key());
        assert_eq!(k1.key_id(), k2.key_id());

        let pkcs8 = k1.to_pkcs8().expect("pkcs8");
        let k3 = KeyPair::from_pkcs8(&pkcs8).expect("from_pkcs8");
        assert_eq!(k1.public_key(), k3.public_key());

        let sig = k3
            .sign_with_label(LABEL_ROSTER_SIGNING, b"body")
            .expect("sign");
        k1.public_key()
            .verify_with_label(LABEL_ROSTER_SIGNING, b"body", &sig)
            .expect("verify");
    }

    #[test]
    fn domain_separation_prevents_cross_label_reuse() {
        let kp = KeyPair::generate().expect("keygen");
        let sig = kp
            .sign_with_label(LABEL_ROSTER_SIGNING, b"payload")
            .expect("sign");
        assert_eq!(
            kp.public_key()
                .verify_with_label(LABEL_REQUEST_SIGNING, b"payload", &sig),
            Err(CryptoError::VerificationFailed)
        );

        let r_hash = roster_hash_bytes(b"same");
        let req_hash = request_hash_bytes(b"same");
        assert_ne!(r_hash, req_hash);
    }

    #[test]
    fn mdns_tag_is_deterministic_and_daily() {
        let pin = SpacePin(hex_encode(&[0x11u8; 32]));
        let kid = MachineKeyId(hex_encode(&[0x22u8; 32]));
        let t1 = mdns_tag(&pin, &kid, 20_000).expect("tag 1");
        let t2 = mdns_tag(&pin, &kid, 20_000).expect("tag 2");
        let t3 = mdns_tag(&pin, &kid, 20_001).expect("tag 3");
        assert_eq!(t1.len(), 32);
        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
    }

    #[test]
    fn algorithm_agile_recovery_derives_distinct_backup_seed_from_same_words() {
        let entropy = [0xA5u8; 32];
        let b1 = RecoveryKeyBundle::derive(&entropy).expect("bundle 1");
        let b2 = RecoveryKeyBundle::derive(&entropy).expect("bundle 2");
        let direct_primary = KeyPair::derive_recovery(&entropy).expect("direct primary");

        assert_eq!(b1.primary().public_key(), direct_primary.public_key());
        assert_eq!(b1.primary().public_key(), b2.primary().public_key());
        assert_eq!(b1.backup_seed(), b2.backup_seed());
        assert_ne!(
            b1.primary().seed().expect("primary seed"),
            b1.backup_seed(),
            "primary ML-DSA-65 seed and backup seed must be domain-separated"
        );
        assert_eq!(b1.primary_algorithm(), "ML-DSA-65");
        assert_eq!(b1.backup_algorithm(), "SLH-DSA-SHA2-128s-seed-ready");

        let other = derive_recovery_backup_seed(&[0x5Au8; 32]).expect("other backup");
        assert_ne!(b1.backup_seed(), &*other);
    }
}

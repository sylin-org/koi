//! Join string (`koi-join:v1:...`) encoding/decoding and constant-time
//! HMAC-SHA-256 invite MAC creation and verification.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{self, CryptoError, HASH_LEN};
use crate::link::{PeerAddress, SpacePin};

/// Versioned URI prefix for ADR-048 join strings.
pub const JOIN_PREFIX: &str = "koi-join:v1:";

/// HKDF salt for deriving invite ID and MAC key from an invite secret.
pub const LABEL_INVITE_SALT: &[u8] = b"koi-certmesh/invite/v1";

/// Domain separation label for HMAC-SHA-256 invite tags.
pub const LABEL_INVITE_TAG: &[u8] = b"koi-certmesh/invite-tag/v1\0";

/// Errors raised when encoding, decoding, or verifying join tokens and invites.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JoinError {
    #[error("join string must start with {JOIN_PREFIX:?}")]
    InvalidPrefix,
    #[error("invalid join string base64 payload: {0}")]
    InvalidBase64(String),
    #[error("invalid join string payload: {0}")]
    InvalidPayload(String),
    #[error("invalid pin or checkpoint hash: {0}")]
    InvalidHash(String),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
}

/// A 256-bit single-use invite secret distributed out-of-band inside a join string.
///
/// The secret itself never crosses the wire; the joiner sends an HMAC-SHA-256
/// tag computed over its request body instead.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct InviteSecret([u8; HASH_LEN]);

impl InviteSecret {
    /// Generates a fresh 256-bit invite secret from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; HASH_LEN];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Wraps raw 32-byte invite secret material.
    pub fn from_bytes(bytes: [u8; HASH_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte secret.
    pub fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }

    /// Derives the non-secret 32-byte invite identifier (`HKDF-SHA256`, info `"id"`).
    pub fn invite_id(&self) -> Result<[u8; HASH_LEN], CryptoError> {
        let mut id = [0u8; HASH_LEN];
        crypto::hkdf_sha256_expand(LABEL_INVITE_SALT, &self.0, b"id", &mut id)?;
        Ok(id)
    }

    /// Derives the 32-byte HMAC-SHA-256 key (`HKDF-SHA256`, info `"mac"`).
    pub fn mac_key(&self) -> Result<Zeroizing<[u8; HASH_LEN]>, CryptoError> {
        let mut key = Zeroizing::new([0u8; HASH_LEN]);
        crypto::hkdf_sha256_expand(LABEL_INVITE_SALT, &self.0, b"mac", &mut *key)?;
        Ok(key)
    }
}

impl fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteSecret([REDACTED])")
    }
}

impl Serialize for InviteSecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Zeroizing::new(URL_SAFE_NO_PAD.encode(self.0)))
    }
}

impl<'de> Deserialize<'de> for InviteSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = Zeroizing::new(String::deserialize(deserializer)?);
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded.as_bytes())
                .map_err(|_| de::Error::custom("invalid base64 invite secret"))?,
        );
        let arr = bytes
            .as_slice()
            .try_into()
            .map_err(|_| de::Error::custom("invalid invite secret length"))?;
        Ok(Self(arr))
    }
}

/// 32-byte HMAC-SHA-256 invite authentication tag carried inside a `JoinRequest`.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteMac {
    pub invite_id: [u8; HASH_LEN],
    pub tag: [u8; HASH_LEN],
}

impl InviteMac {
    /// Serializes `invite_id` and `tag` cleanly in debug output.
    pub fn new(invite_id: [u8; HASH_LEN], tag: [u8; HASH_LEN]) -> Self {
        Self { invite_id, tag }
    }
}

impl fmt::Debug for InviteMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteMac")
            .field("invite_id", &crypto::hex_encode(&self.invite_id))
            .field("tag", &crypto::hex_encode(&self.tag))
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct InviteMacWire {
    invite_id: String,
    tag: String,
}

impl Serialize for InviteMac {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        InviteMacWire {
            invite_id: crypto::hex_encode(&self.invite_id),
            tag: crypto::hex_encode(&self.tag),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for InviteMac {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = InviteMacWire::deserialize(deserializer)?;
        let invite_id = crypto::hex_decode_32(&wire.invite_id).map_err(de::Error::custom)?;
        let tag = crypto::hex_decode_32(&wire.tag).map_err(de::Error::custom)?;
        Ok(Self { invite_id, tag })
    }
}

/// Creates a domain-separated HMAC-SHA-256 invite MAC over `request_body`.
pub fn create_invite_mac(
    secret: &InviteSecret,
    request_body: &[u8],
) -> Result<InviteMac, JoinError> {
    let invite_id = secret.invite_id()?;
    let mac_key = secret.mac_key()?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*mac_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(LABEL_INVITE_TAG);
    mac.update(request_body);
    let tag: [u8; HASH_LEN] = mac.finalize().into_bytes().into();
    Ok(InviteMac { invite_id, tag })
}

/// Verifies an `InviteMac` against `secret` and `request_body` in constant time.
pub fn verify_invite_mac(
    secret: &InviteSecret,
    request_body: &[u8],
    mac_value: &InviteMac,
) -> Result<bool, JoinError> {
    let expected_id = secret.invite_id()?;
    if expected_id != mac_value.invite_id {
        return Ok(false);
    }
    let mac_key = secret.mac_key()?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*mac_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(LABEL_INVITE_TAG);
    mac.update(request_body);
    Ok(mac.verify_slice(&mac_value.tag).is_ok())
}

/// Decoded contents of a `koi-join:v1:...` onboarding token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinString {
    pub pin: SpacePin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keeper_hints: Vec<PeerAddress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<InviteSecret>,
}

impl JoinString {
    /// Creates a new join token carrying a space pin, optional checkpoint hash,
    /// keeper address hints, and optional invite secret.
    pub fn new(
        pin: SpacePin,
        checkpoint: Option<String>,
        keeper_hints: Vec<PeerAddress>,
        invite: Option<InviteSecret>,
    ) -> Result<Self, JoinError> {
        crypto::hex_decode_32(&pin.0).map_err(|e| JoinError::InvalidHash(e.to_string()))?;
        if let Some(ref cp) = checkpoint {
            crypto::hex_decode_32(cp).map_err(|e| JoinError::InvalidHash(e.to_string()))?;
        }
        Ok(Self {
            pin,
            checkpoint,
            keeper_hints,
            invite,
        })
    }

    /// Encodes this token as `koi-join:v1:<base64url>`.
    pub fn encode(&self) -> Result<Zeroizing<String>, JoinError> {
        let json = Zeroizing::new(
            serde_json::to_vec(self).map_err(|e| JoinError::InvalidPayload(e.to_string()))?,
        );
        let mut out = String::with_capacity(JOIN_PREFIX.len() + json.len().div_ceil(3) * 4);
        out.push_str(JOIN_PREFIX);
        URL_SAFE_NO_PAD.encode_string(json.as_slice(), &mut out);
        Ok(Zeroizing::new(out))
    }

    /// Decodes a `koi-join:v1:...` join string and validates its hashes.
    pub fn decode(input: &str) -> Result<Self, JoinError> {
        let trimmed = input.trim();
        let rest = trimmed
            .strip_prefix(JOIN_PREFIX)
            .ok_or(JoinError::InvalidPrefix)?;
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(rest)
                .map_err(|e| JoinError::InvalidBase64(e.to_string()))?,
        );
        let parsed: Self =
            serde_json::from_slice(&raw).map_err(|e| JoinError::InvalidPayload(e.to_string()))?;
        crypto::hex_decode_32(&parsed.pin.0).map_err(|e| JoinError::InvalidHash(e.to_string()))?;
        if let Some(ref cp) = parsed.checkpoint {
            crypto::hex_decode_32(cp).map_err(|e| JoinError::InvalidHash(e.to_string()))?;
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_string_encode_decode_round_trip() {
        let pin = SpacePin(crypto::hex_encode(&[0xaa; 32]));
        let checkpoint = Some(crypto::hex_encode(&[0xbb; 32]));
        let secret = InviteSecret::generate();
        let token = JoinString::new(
            pin.clone(),
            checkpoint.clone(),
            vec![PeerAddress("192.168.1.10:5642".into())],
            Some(secret.clone()),
        )
        .expect("construct");

        let encoded = token.encode().expect("encode");
        assert!(encoded.starts_with(JOIN_PREFIX));

        let decoded = JoinString::decode(&format!("  {}\n", encoded.as_str())).expect("decode");
        assert_eq!(decoded.pin, pin);
        assert_eq!(decoded.checkpoint, checkpoint);
        assert_eq!(
            decoded.keeper_hints,
            vec![PeerAddress("192.168.1.10:5642".into())]
        );
        assert_eq!(
            decoded.invite.as_ref().map(|i| i.as_bytes()),
            Some(secret.as_bytes())
        );
    }

    #[test]
    fn invite_mac_verifies_in_constant_time_and_rejects_tampering() {
        let secret = InviteSecret::generate();
        let body = b"request-body-bytes";
        let mac = create_invite_mac(&secret, body).expect("create mac");

        assert!(verify_invite_mac(&secret, body, &mac).expect("verify"));
        assert!(!verify_invite_mac(&secret, b"tampered-body", &mac).expect("tampered"));

        let wrong_secret = InviteSecret::generate();
        assert!(!verify_invite_mac(&wrong_secret, body, &mac).expect("wrong secret"));
    }

    #[test]
    fn join_string_rejects_invalid_prefix_and_bad_pin() {
        assert_eq!(
            JoinString::decode("http://example"),
            Err(JoinError::InvalidPrefix)
        );
        let bad = JoinString::new(SpacePin("not-hex".into()), None, vec![], None);
        assert!(matches!(bad, Err(JoinError::InvalidHash(_))));
    }
}

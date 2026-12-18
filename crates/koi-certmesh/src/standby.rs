//! The standby holder (ADR-048 choice 10, plan Phase 6): a second
//! recovery-level key on a chosen always-on member, encrypted under a
//! passphrase. Off by default, and refused in manual mode.
//!
//! The command line makes the key, encrypts it under the passphrase typed
//! there and gives the service only the encrypted bytes, which it keeps in
//! its state folder. Recovering with the standby, the command line reads
//! them back and opens them with the passphrase; the service never sees the
//! passphrase or the key. The standby starts epochs like the words do, and
//! cannot add, replace or retire a recovery-level key (`chain`), so it can
//! never lock the words out. Retiring it is an epoch start without it,
//! which every member keeps as its checkpoint.

use std::num::NonZeroU32;

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    pbkdf2,
    signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Result, document as doc};

/// PBKDF2-HMAC-SHA256 rounds (OWASP's 2023 figure).
pub const ROUNDS: u32 = 600_000;
/// The shortest passphrase taken.
pub const MIN_PASSPHRASE: usize = 12;
/// The file, in the state folder, that holds the encrypted key.
pub const FILE: &str = "roster-standby.json";

/// The standby key, encrypted under a passphrase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    /// The public key, in hex: what rosters name.
    pub key: String,
    pub salt: String,
    pub nonce: String,
    pub sealed: String,
}

fn cipher(passphrase: &str, salt: &[u8]) -> Result<LessSafeKey> {
    let mut k = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(ROUNDS).expect("rounds"),
        salt,
        passphrase.as_bytes(),
        &mut k[..],
    );
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &k[..]).map_err(|_| "Could not make the cipher")?,
    ))
}

/// Makes a standby key and encrypts it under `passphrase`. Returns its
/// public key and the encrypted form.
pub fn make(passphrase: &str) -> Result<(doc::PublicKey, Sealed)> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        return Err(format!("The passphrase must be at least {MIN_PASSPHRASE} characters").into());
    }
    let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| "Could not make a key")?;
    let public = doc::PublicKey::from_slice(pair.public_key().as_ref())?;
    let mut plain = Zeroizing::new(
        pair.to_pkcs8v1()
            .map_err(|_| "Could not encode the key")?
            .as_ref()
            .to_vec(),
    );
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut salt).map_err(|_| "No randomness")?;
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| "No randomness")?;
    let mut sealed = plain.to_vec();
    plain.iter_mut().for_each(|b| *b = 0);
    cipher(passphrase, &salt)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&public.0[..]),
            &mut sealed,
        )
        .map_err(|_| "Could not encrypt the key")?;
    Ok((
        public.clone(),
        Sealed {
            key: doc::hex(&public.0[..]),
            salt: STANDARD.encode(salt),
            nonce: STANDARD.encode(nonce),
            sealed: STANDARD.encode(sealed),
        },
    ))
}

/// Opens the standby key with `passphrase`. A wrong passphrase, or bytes
/// changed on disk, open nothing.
pub fn open(passphrase: &str, s: &Sealed) -> Result<PqdsaKeyPair> {
    let public = (0..s.key.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.key.get(i..i + 2).unwrap_or("zz"), 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|_| "Not a standby key")?;
    let salt = STANDARD.decode(&s.salt)?;
    let nonce: [u8; NONCE_LEN] = STANDARD
        .decode(&s.nonce)?
        .try_into()
        .map_err(|_| "Not a standby key")?;
    let mut bytes = Zeroizing::new(STANDARD.decode(&s.sealed)?);
    let plain = cipher(passphrase, &salt)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&public[..]),
            &mut bytes,
        )
        .map_err(|_| "The passphrase does not open the standby key")?;
    let pair =
        PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, plain).map_err(|_| "Not a standby key")?;
    if pair.public_key().as_ref() != &public[..] {
        return Err("Not a standby key".into());
    }
    Ok(pair)
}

#[cfg(test)]
mod tests {
    /// A wrong passphrase opens nothing, and nothing of the key shows in
    /// what is kept. TEST passphrases only.
    #[test]
    fn only_the_passphrase_opens_the_standby_key() {
        let (public, sealed) = super::make("TEST standby passphrase").unwrap();
        let pair = super::open("TEST standby passphrase", &sealed).unwrap();
        assert_eq!(
            aws_lc_rs::signature::KeyPair::public_key(&pair).as_ref(),
            &public.0[..]
        );
        assert!(super::open("TEST wrong passphrase", &sealed).is_err());
        assert!(super::make("short").is_err());
    }
}

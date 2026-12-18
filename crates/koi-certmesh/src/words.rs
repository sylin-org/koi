//! The 24 recovery words, the keys derived from them, and the phrase.
//!
//! The words encode 256 bits with BIP-39's checksum and its English list,
//! taken from `bitcoin/bips` at a pinned commit (see `data/README.md`).
//! Each key is derived under its own label, and no key serves two
//! purposes. Derived secrets live in buffers that are wiped on drop.
use super::document::{self as doc, Fault, Result};
use aws_lc_rs::{
    digest, hkdf, pbkdf2,
    signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair,
    },
};
use std::{num::NonZeroU32, sync::OnceLock};
use zeroize::Zeroizing;

const LIST: &str = include_str!("../data/bip39-english.txt");
/// SHA-256 of `english.txt` at `bitcoin/bips` commit ce1862ac.
pub const LIST_SHA256: &str = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
const LIST_LEN: usize = 2048;
const BITS_PER_WORD: usize = 11;
/// 24 words carry 256 bits and an 8-bit checksum.
pub const WORDS: usize = 24;
pub const ENTROPY: usize = 32;
/// Four words, 44 bits, made costly to search by `PHRASE_ITERATIONS`.
pub const PHRASE_WORDS: usize = 4;
/// PBKDF2-HMAC-SHA-256 rounds for the phrase. Chosen so one derivation
/// costs about a quarter of a second on a desktop core; hostile case J2
/// measures it and the search cost it implies.
pub const PHRASE_ITERATIONS: u32 = 600_000;

pub mod label {
    pub const SALT: &[u8] = b"koi-certmesh/words/v1";
    pub const RECOVERY_KEY: &[u8] = b"koi-certmesh/recovery-key/v1";
    pub const WEB_AUTHORITY_KEY: &[u8] = b"koi-certmesh/web-authority-key/v1";
    pub const PHRASE: &[u8] = b"koi-certmesh/phrase/v1";
}

fn list() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let words: Vec<&str> = LIST.lines().collect();
        assert_eq!(words.len(), LIST_LEN, "BIP-39 list");
        words
    })
}

fn index(word: &str) -> Option<u16> {
    list().binary_search(&word).ok().map(|i| i as u16)
}

/// The secret the words encode. Wiped on drop.
pub struct Secret(Zeroizing<[u8; ENTROPY]>);

impl Secret {
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; ENTROPY]);
        aws_lc_rs::rand::fill(&mut bytes[..]).map_err(|_| Fault("random"))?;
        Ok(Self(bytes))
    }

    /// Test vectors use fixed seeds labelled as test values.
    pub fn from_entropy(bytes: [u8; ENTROPY]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The 24 words, in BIP-39 order, separated by spaces.
    pub fn words(&self) -> Zeroizing<String> {
        let check = digest::digest(&digest::SHA256, &self.0[..]).as_ref()[0];
        let mut bits = Zeroizing::new(Vec::with_capacity(ENTROPY + 1));
        bits.extend_from_slice(&self.0[..]);
        bits.push(check);
        let mut out = Zeroizing::new(String::with_capacity(WORDS * 9));
        for i in 0..WORDS {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(list()[read_bits(&bits, i * BITS_PER_WORD, BITS_PER_WORD)]);
        }
        out
    }

    /// Reads typed words. Case and spacing are forgiven; spelling and the
    /// checksum are not.
    pub fn from_words(typed: &str) -> Result<Self> {
        let lower = Zeroizing::new(typed.to_ascii_lowercase());
        let words: Vec<&str> = lower.split_ascii_whitespace().collect();
        if words.len() != WORDS {
            return Err(Fault("word-count"));
        }
        let mut bits = Zeroizing::new([0u8; ENTROPY + 1]);
        for (i, word) in words.iter().enumerate() {
            let value = index(word).ok_or(Fault("unknown-word"))?;
            write_bits(&mut bits[..], i * BITS_PER_WORD, value);
        }
        let mut entropy = Zeroizing::new([0u8; ENTROPY]);
        entropy.copy_from_slice(&bits[..ENTROPY]);
        let check = digest::digest(&digest::SHA256, &entropy[..]).as_ref()[0];
        if check != bits[ENTROPY] {
            return Err(Fault("words-checksum"));
        }
        Ok(Self(entropy))
    }

    fn expand(&self, info: &[u8], out: &mut [u8]) {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, label::SALT).extract(&self.0[..]);
        let info = [info];
        prk.expand(&info, Len(out.len()))
            .and_then(|okm| okm.fill(out))
            .expect("HKDF output within limits");
    }

    /// The recovery key: FIPS 204 ML-DSA-65 key generation from a 32-byte
    /// seed derived under its own label.
    pub fn recovery_key(&self) -> Result<PqdsaKeyPair> {
        PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &self.recovery_seed()[..])
            .map_err(|_| Fault("derive"))
    }

    pub(crate) fn recovery_seed(&self) -> Zeroizing<[u8; 32]> {
        let mut seed = Zeroizing::new([0u8; 32]);
        self.expand(label::RECOVERY_KEY, &mut seed[..]);
        seed
    }

    pub fn recovery_public(&self) -> Result<doc::PublicKey> {
        doc::PublicKey::from_slice(self.recovery_key()?.public_key().as_ref())
    }

    /// The suffix-limited web authority's P-256 key. A candidate scalar is
    /// drawn per counter value until one lies in [1, n).
    pub fn web_authority_key(&self) -> Result<EcdsaKeyPair> {
        let scalar = self.web_authority_scalar();
        EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, &sec1(&scalar)[..])
            .map_err(|_| Fault("derive"))
    }

    pub(crate) fn web_authority_scalar(&self) -> Zeroizing<[u8; 32]> {
        self.web_authority_scalar_at(0)
    }

    /// The suffix-limited web authority's key of web-root generation
    /// `generation`. Generation 0 is the one founding uses. A replacement of
    /// the web root (plan Phase 7) moves to the next generation, so a key
    /// that was on a stolen disk is not the new authority's; the words
    /// still derive every generation. Format section 9.
    pub fn web_authority_key_at(&self, generation: u8) -> Result<EcdsaKeyPair> {
        let scalar = self.web_authority_scalar_at(generation);
        EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, &sec1(&scalar)[..])
            .map_err(|_| Fault("derive"))
    }

    fn web_authority_scalar_at(&self, generation: u8) -> Zeroizing<[u8; 32]> {
        let mut scalar = Zeroizing::new([0u8; 32]);
        for counter in 0u8..=u8::MAX {
            let mut info = label::WEB_AUTHORITY_KEY.to_vec();
            if generation > 0 {
                info.extend_from_slice(b"/generation");
                info.push(generation);
            }
            info.push(counter);
            self.expand(&info, &mut scalar[..]);
            if scalar.iter().any(|b| *b != 0) && scalar[..] < P256_ORDER[..] {
                return scalar;
            }
        }
        unreachable!("2^-256 per draw")
    }
}

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// The order n of the P-256 group (SEC 2).
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// RFC 5915 ECPrivateKey for P-256 with the scalar and curve only. The
/// library computes the public point.
fn sec1(scalar: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut der = Zeroizing::new(Vec::with_capacity(51));
    der.extend_from_slice(&[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20]);
    der.extend_from_slice(scalar);
    der.extend_from_slice(&[
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    der
}

fn read_bits(bytes: &[u8], start: usize, len: usize) -> usize {
    (0..len).fold(0, |acc, i| {
        let bit = start + i;
        (acc << 1) | ((bytes[bit / 8] >> (7 - bit % 8)) & 1) as usize
    })
}

fn write_bits(bytes: &mut [u8], start: usize, value: u16) {
    for i in 0..BITS_PER_WORD {
        if (value >> (BITS_PER_WORD - 1 - i)) & 1 == 1 {
            let bit = start + i;
            bytes[bit / 8] |= 1 << (7 - bit % 8);
        }
    }
}

/// The four words a newcomer shows, derived from its request by a slow
/// function. The operator types them; the tool finds the request.
pub fn phrase(request_body: &[u8]) -> [&'static str; PHRASE_WORDS] {
    phrase_with(request_body, PHRASE_ITERATIONS)
}

fn phrase_with(request_body: &[u8], iterations: u32) -> [&'static str; PHRASE_WORDS] {
    let hash = doc::request_hash(request_body);
    let mut out = [0u8; 8];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iterations).expect("non-zero"),
        label::PHRASE,
        &hash,
        &mut out,
    );
    std::array::from_fn(|i| list()[read_bits(&out, i * BITS_PER_WORD, BITS_PER_WORD)])
}

/// The request fingerprint a provisioning tool returns and the operator
/// pastes: the request hash in lower-case hex.
pub fn fingerprint(request_body: &[u8]) -> String {
    doc::hex(&doc::request_hash(request_body))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test value: a fixed seed, never a real mesh.
    const TEST_ENTROPY: [u8; 32] = [0x5a; 32];

    #[test]
    fn list_matches_published_digest() {
        let digest = digest::digest(&digest::SHA256, LIST.as_bytes());
        assert_eq!(doc::hex(digest.as_ref()), LIST_SHA256);
        assert!(list().windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn words_round_trip_and_reject_one_wrong_word() {
        let secret = Secret::from_entropy(TEST_ENTROPY);
        let words = secret.words().to_string();
        let back = Secret::from_words(&words.to_uppercase()).unwrap();
        assert_eq!(back.0[..], TEST_ENTROPY[..]);
        let mut changed: Vec<&str> = words.split(' ').collect();
        changed[3] = if changed[3] == "abandon" {
            "ability"
        } else {
            "abandon"
        };
        assert!(Secret::from_words(&changed.join(" ")).is_err());
        assert_eq!(
            Secret::from_words("abandon").err(),
            Some(Fault("word-count"))
        );
    }

    #[test]
    fn bip39_published_vector() {
        // BIP-39 test vector: 32 bytes of 0x00.
        let words = Secret::from_entropy([0; 32]).words().to_string();
        assert_eq!(
            words,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
        );
        // 32 bytes of 0x7f.
        let words = Secret::from_entropy([0x7f; 32]).words().to_string();
        assert_eq!(
            words,
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
        );
    }

    #[test]
    fn derived_keys_are_stable_and_distinct() {
        let a = Secret::from_entropy(TEST_ENTROPY);
        let b = Secret::from_entropy(TEST_ENTROPY);
        let ka = a.recovery_key().unwrap();
        assert_eq!(
            ka.public_key().as_ref(),
            b.recovery_key().unwrap().public_key().as_ref()
        );
        assert_eq!(ka.public_key().as_ref().len(), doc::PUBLIC_KEY);
        let wa = a.web_authority_key().unwrap();
        assert_eq!(
            wa.public_key().as_ref(),
            b.web_authority_key().unwrap().public_key().as_ref()
        );
        let other = Secret::from_entropy([0x5b; 32]);
        assert_ne!(
            ka.public_key().as_ref(),
            other.recovery_key().unwrap().public_key().as_ref()
        );
    }

    #[test]
    fn phrase_is_four_words_and_follows_the_request() {
        let a = phrase_with(b"request a", 1000);
        assert_eq!(a, phrase_with(b"request a", 1000));
        assert_ne!(a, phrase_with(b"request b", 1000));
    }
}

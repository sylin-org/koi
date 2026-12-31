//! Only explicitly private state uses this codec. The outer atomic envelope
//! remains checksummed. AEAD authenticates the filename and format as well.
use super::{PersistError, Scratch, StateDir};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

const SEALED: u32 = 3;
#[derive(PartialEq, Eq)]
pub(super) struct JournalKey(Zeroizing<[u8; 32]>);
impl std::fmt::Debug for JournalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    nonce: [u8; 12],
    ciphertext: String,
}

fn corrupt() -> PersistError {
    PersistError::Corrupt(
        "cannot authenticate sealed journal. Check the original journal key".into(),
    )
}

impl JournalKey {
    fn cipher(&self) -> Result<LessSafeKey, PersistError> {
        Ok(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, self.0.as_slice()).map_err(|_| corrupt())?,
        ))
    }
    fn aad(name: &str) -> Aad<String> {
        Aad::from(format!("koi/private/v3/aes-256-gcm/{name}"))
    }
    fn seal(&self, name: &str, value: &impl Serialize) -> Result<Sealed, PersistError> {
        let mut data = Zeroizing::new(
            serde_json::to_vec(value).map_err(|e| PersistError::Serialize(e.to_string()))?,
        );
        let nonce = rand::random();
        self.cipher()?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Self::aad(name),
                &mut *data,
            )
            .map_err(|_| corrupt())?;
        Ok(Sealed {
            nonce,
            ciphertext: STANDARD.encode(&*data),
        })
    }
    fn open<T: DeserializeOwned>(&self, name: &str, sealed: Sealed) -> Result<T, PersistError> {
        let mut data = Zeroizing::new(STANDARD.decode(sealed.ciphertext).map_err(|_| corrupt())?);
        let bytes = self
            .cipher()?
            .open_in_place(
                Nonce::assume_unique_for_key(sealed.nonce),
                Self::aad(name),
                &mut data,
            )
            .map_err(|_| corrupt())?;
        serde_json::from_slice(bytes).map_err(|_| corrupt())
    }
}

impl StateDir {
    pub fn with_journal_key(mut self, key: Zeroizing<[u8; 32]>) -> Self {
        self.journal_key = Some(std::sync::Arc::new(JournalKey(key)));
        self
    }
    pub fn sealing_enabled(&self) -> bool {
        self.journal_key.is_some()
    }

    pub(crate) fn write_private(
        &self,
        name: &str,
        version: u32,
        payload: &impl Serialize,
    ) -> Result<[u8; 32], PersistError> {
        match &self.journal_key {
            Some(key) => self.write_with_version(name, SEALED, &key.seal(name, payload)?),
            None => self.write_with_version(name, version, payload),
        }
    }

    /// Report legacy plaintext separately so the domain can validate it
    /// completely before migrating. Never retry failed AEAD as plaintext.
    pub(crate) fn read_private<T: DeserializeOwned>(
        &self,
        name: &str,
    ) -> Result<Option<(bool, T)>, PersistError> {
        let Some((version, raw)) = self.read_versioned::<serde_json::Value>(name, SEALED)? else {
            return Ok(None);
        };
        if version == SEALED {
            let key = self.journal_key.as_ref().ok_or_else(corrupt)?;
            let sealed = serde_json::from_value(raw).map_err(|_| corrupt())?;
            return Ok(Some((false, key.open(name, sealed)?)));
        }
        let legacy = Scratch(raw);
        let value = T::deserialize(&legacy.0)
            .map_err(|_| PersistError::Corrupt("invalid private state".into()))?;
        Ok(Some((self.sealing_enabled(), value)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sealing_authenticates_filename_and_rejects_future_envelopes() {
        let temp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(temp.path())
            .unwrap()
            .with_journal_key(Zeroizing::new([27; 32]));
        dir.write_private("one", 1, &42u32).unwrap();
        std::fs::copy(dir.path("one"), dir.path("two")).unwrap();
        assert!(dir.read_private::<u32>("two").is_err());
        dir.write_versioned("two", 4, &42u32).unwrap();
        assert!(matches!(
            dir.read_private::<u32>("two"),
            Err(PersistError::UnsupportedSchema { .. })
        ));
        assert_eq!(dir.read_private::<u32>("one").unwrap(), Some((false, 42)));
    }
}

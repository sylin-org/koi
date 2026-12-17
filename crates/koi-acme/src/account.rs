//! ACME accounts (RFC 8555 §7.1.2) and their persistence.
//!
//! An account is identified by its EC public key (the JWK in the newAccount
//! request). Its stable id is the RFC 7638 thumbprint of that JWK. Every
//! subsequent ACME request authenticates by `kid` = the account URL, which
//! embeds the account id; the server looks the account's JWK back up by id and
//! verifies the request signature against it.
//!
//! **Persistence:** accounts persist to one JSON file that the host names. A
//! real ACME client caches its account URL and key and renews after a restart;
//! if the account vanished, the client would get `accountDoesNotExist`. The
//! file is written before an account becomes visible. Nonces and orders are
//! short-lived and stay in memory.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::jws::{self, Jwk};
use crate::AcmeError;

/// A registered ACME account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    /// The account id — the RFC 7638 thumbprint of the account JWK. Stable,
    /// derived, and used to build the account URL (`/acme/acct/<id>`).
    pub id: String,
    /// The account's EC public key (its identity). All requests by this account
    /// are verified against this JWK.
    pub jwk: Jwk,
    /// Contact URIs supplied at registration (informational only).
    #[serde(default)]
    pub contacts: Vec<String>,
    /// Account status (`valid` / `deactivated`).
    pub status: AccountStatus,
}

/// ACME account status (RFC 8555 §7.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountStatus {
    Valid,
    Deactivated,
}

/// The on-disk account database.
#[derive(Debug, Default, Serialize, Deserialize)]
struct AccountDb {
    accounts: Vec<Account>,
}

/// A concurrency-safe, persisted account store.
pub struct AccountStore {
    path: PathBuf,
    accounts: Mutex<HashMap<String, Account>>,
}

impl AccountStore {
    /// Load the account file. Only a missing file means no accounts; a
    /// corrupt file or another read failure is an error.
    pub fn load(path: &Path) -> Result<Self, AcmeError> {
        let accounts = match std::fs::read_to_string(path) {
            Ok(json) => parse(&json).map_err(|error| {
                AcmeError::Internal(format!(
                    "persisted ACME account registry at '{}' is invalid: {error}",
                    path.display()
                ))
            })?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(error) => return Err(AcmeError::Io(error)),
        };
        Ok(Self {
            path: path.to_path_buf(),
            accounts: Mutex::new(accounts),
        })
    }

    /// Find an account by its JWK thumbprint id.
    pub fn get(&self, id: &str) -> Option<Account> {
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    /// Register the account for `jwk`, or return the one it already has.
    /// Returns the account and whether it was created. A new account is
    /// written to the file, through a temporary file and a rename, before it
    /// becomes visible.
    pub fn register(&self, jwk: Jwk, contacts: Vec<String>) -> Result<(Account, bool), AcmeError> {
        let id = jws::jwk_thumbprint(&jwk);
        let mut map = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&id) {
            return Ok((existing.clone(), false));
        }
        let account = Account {
            id: id.clone(),
            jwk,
            contacts,
            status: AccountStatus::Valid,
        };
        let mut snapshot = map.values().cloned().collect::<Vec<_>>();
        snapshot.push(account.clone());
        snapshot.sort_by(|left, right| left.id.cmp(&right.id));
        let bytes = serde_json::to_vec_pretty(&AccountDb { accounts: snapshot })
            .map_err(|error| AcmeError::Internal(format!("serialize ACME accounts: {error}")))?;
        write_replacing(&self.path, &bytes)?;
        map.insert(id, account.clone());
        Ok((account, true))
    }
}

fn parse(json: &str) -> Result<HashMap<String, Account>, String> {
    let db: AccountDb = serde_json::from_str(json).map_err(|error| error.to_string())?;
    let mut accounts = HashMap::with_capacity(db.accounts.len());
    for account in db.accounts {
        if account.id != jws::jwk_thumbprint(&account.jwk) {
            return Err(format!(
                "account id '{}' does not match its key",
                account.id
            ));
        }
        if accounts.insert(account.id.clone(), account).is_some() {
            return Err("duplicate account ids".into());
        }
    }
    Ok(accounts)
}

fn write_replacing(path: &Path, bytes: &[u8]) -> Result<(), AcmeError> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension("json.tmp");
    let mut file = std::fs::File::create(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::Generate;

    fn b64() -> base64::engine::general_purpose::GeneralPurpose {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
    }

    fn random_jwk() -> Jwk {
        let sk = SigningKey::generate();
        let point = sk.verifying_key().to_sec1_point(false);
        Jwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: b64().encode(point.x().unwrap()),
            y: b64().encode(point.y().unwrap()),
        }
    }

    fn register(
        store: &AccountStore,
        jwk: Jwk,
        contacts: Vec<String>,
    ) -> Result<(Account, bool), AcmeError> {
        store.register(jwk, contacts)
    }

    #[test]
    fn register_is_idempotent_on_key() {
        let dir = std::env::temp_dir().join("koi-acme-acct-test-1");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("accounts.json");
        let store = AccountStore::load(&path).unwrap();

        let jwk = random_jwk();
        let (a1, created1) = register(&store, jwk.clone(), vec![]).unwrap();
        assert!(created1);
        let (a2, created2) = register(&store, jwk, vec![]).unwrap();
        assert!(!created2, "same key must NOT create a second account");
        assert_eq!(a1.id, a2.id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accounts_persist_across_reload() {
        let dir = std::env::temp_dir().join("koi-acme-acct-test-2");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("accounts.json");

        let id = {
            let store = AccountStore::load(&path).unwrap();
            let (a, _) = register(&store, random_jwk(), vec![]).unwrap();
            a.id
        };
        // Reload from disk: the account must still be there (renewal survival).
        let store2 = AccountStore::load(&path).unwrap();
        assert!(
            store2.get(&id).is_some(),
            "account must survive a reload (daemon restart)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_account_is_none() {
        let dir = std::env::temp_dir().join("koi-acme-acct-test-3");
        let _ = std::fs::remove_dir_all(&dir);
        let store = AccountStore::load(&dir.join("accounts.json")).unwrap();
        assert!(store.get("nonexistent-thumbprint").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_persisted_accounts_fail_instead_of_becoming_empty() {
        let dir = std::env::temp_dir().join(format!(
            "koi-acme-acct-corrupt-{}",
            koi_common::id::generate_short_id()
        ));
        let path = dir.join("accounts.json");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, b"{ definitely not account json").unwrap();

        let error = match AccountStore::load(&path) {
            Ok(_) => panic!("corrupt account registry must fail"),
            Err(error) => error,
        };
        assert!(
            matches!(error, AcmeError::Internal(ref message) if message.contains("persisted ACME account registry")),
            "unexpected error: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_not_found_account_read_errors_are_propagated() {
        let dir = std::env::temp_dir().join(format!(
            "koi-acme-acct-read-error-{}",
            koi_common::id::generate_short_id()
        ));
        let path = dir.join("accounts.json");
        std::fs::create_dir_all(&path).unwrap();

        assert!(matches!(AccountStore::load(&path), Err(AcmeError::Io(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Scoped bearer credentials. Only the digest and public grant metadata survive issuance.
use super::{KernelError, grant::CallerContext, persist::StateDir, sync::MutexRecoverExt};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const FILE: &str = "workload_tokens.json";
const LIMIT: usize = 1024;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Grant {
    id: String,
    owner_prefix: String,
    network_scope: Option<String>,
    expires_at_ms: Option<u64>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Record {
    grant: Grant,
    digest: [u8; 32],
}

#[derive(Default)]
struct Registry {
    records: Vec<Record>,
    dir: Option<Arc<StateDir>>,
}
impl Registry {
    fn commit(&mut self, next: Vec<Record>) -> Result<(), KernelError> {
        if let Some(dir) = &self.dir {
            dir.write_versioned(FILE, 1, &next)?;
        }
        self.records = next;
        Ok(())
    }
}

#[derive(Default)]
pub struct WorkloadTokens {
    registry: Mutex<Registry>,
    strict: AtomicBool,
}
impl WorkloadTokens {
    pub fn set_strict(&self, strict: bool) {
        self.strict.store(strict, Ordering::Release);
    }
    pub(crate) fn strict(&self) -> bool {
        self.strict.load(Ordering::Acquire)
    }
    pub(super) fn attach(&self, dir: Arc<StateDir>) -> Result<(), KernelError> {
        let (_, records) = dir
            .read_versioned::<Vec<Record>>(FILE, 1)?
            .unwrap_or_default();
        if records.len() > LIMIT {
            return Err(KernelError::Capacity("workload token limit".into()));
        }
        *self.registry.lock_or_recover() = Registry {
            records,
            dir: Some(dir),
        };
        Ok(())
    }
    pub(crate) fn create(
        &self,
        owner_prefix: String,
        network_scope: Option<String>,
        expires_at_ms: Option<u64>,
        now: u64,
    ) -> Result<(Grant, Zeroizing<String>), KernelError> {
        if !CallerContext::container_bridge("validation").can_mutate_owner(&owner_prefix)
            || owner_prefix.len() > 253
            || owner_prefix.ends_with([':', '/'])
            || owner_prefix.chars().any(char::is_control)
            || network_scope
                .as_ref()
                .is_some_and(|s| s.trim().is_empty() || s.len() > 253)
            || expires_at_ms.is_some_and(|t| t <= now)
        {
            return Err(KernelError::Forbidden(
                "invalid workload token grant".into(),
            ));
        }
        let grant = Grant {
            id: format!("{:032x}", rand::random::<u128>()),
            owner_prefix,
            network_scope,
            expires_at_ms,
        };
        let mut reg = self.registry.lock_or_recover();
        let mut next: Vec<_> = reg
            .records
            .iter()
            .filter(|r| r.grant.expires_at_ms.is_none_or(|t| t > now))
            .cloned()
            .collect();
        if next.len() >= LIMIT {
            return Err(KernelError::Capacity("workload token limit".into()));
        }
        let bytes = Zeroizing::new(rand::random::<[u8; 32]>());
        let mut secret = Zeroizing::new(String::with_capacity(50));
        secret.push_str("koi-wl-");
        URL_SAFE_NO_PAD.encode_string(bytes.as_slice(), &mut secret);
        next.push(Record {
            grant: grant.clone(),
            digest: Sha256::digest(secret.as_bytes()).into(),
        });
        reg.commit(next)?;
        Ok((grant, secret))
    }
    pub(crate) fn revoke(&self, id: &str) -> Result<bool, KernelError> {
        let mut reg = self.registry.lock_or_recover();
        let mut next = reg.records.clone();
        next.retain(|r| r.grant.id != id);
        if next.len() == reg.records.len() {
            return Ok(false);
        }
        reg.commit(next)?;
        Ok(true)
    }
    pub(crate) fn list(&self) -> Vec<Grant> {
        self.registry
            .lock_or_recover()
            .records
            .iter()
            .map(|r| r.grant.clone())
            .collect()
    }
    pub(crate) fn authenticate(&self, value: &str, now: u64) -> Option<CallerContext> {
        let digest: [u8; 32] = Sha256::digest(value.as_bytes()).into();
        let guard = self.registry.lock_or_recover();
        let g = &guard
            .records
            .iter()
            .find(|r| bool::from(r.digest.ct_eq(&digest)))?
            .grant;
        if g.expires_at_ms.is_some_and(|t| t <= now) {
            return None;
        }
        Some(CallerContext::workload(
            format!("workload:{}", g.id),
            &g.owner_prefix,
            g.network_scope.clone(),
        ))
    }
}

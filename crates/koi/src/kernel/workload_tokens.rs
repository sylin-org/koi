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

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Grant {
    id: String,
    owner_prefix: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    message_purposes: Vec<String>,
    network_scope: Option<String>,
    expires_at_ms: Option<u64>,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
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
            dir.replace_rows(FILE, 1, &self.records, &next)?;
        }
        self.records = next;
        Ok(())
    }
}

#[derive(Default)]
pub struct WorkloadTokens {
    registry: Mutex<Registry>,
    strict: AtomicBool,
    changes: tokio::sync::watch::Sender<()>,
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
        message_purposes: Vec<String>,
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
        // Messaging is never implied by permission to register offers.
        if !message_purposes.is_empty()
            && (!valid_message_label(&owner_prefix)
                || network_scope.as_deref().is_some_and(|s| s != "lan")
                || message_purposes.len() > 16
                || message_purposes.iter().any(|p| !valid_message_label(p)))
        {
            return Err(KernelError::Forbidden("invalid message grant".into()));
        }
        let grant = Grant {
            message_purposes,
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
        self.changes.send_replace(());
        Ok(true)
    }
    /// Subscribe before testing the grant so revocation cannot race stream setup.
    pub(crate) async fn revoked(&self, kernel: &super::Kernel, caller: &CallerContext) {
        let Some(id) = caller.workload_grant.as_deref() else {
            return std::future::pending().await;
        };
        let mut changes = self.changes.subscribe();
        let mut clock = kernel.clock_changes();
        loop {
            let Some(expiry) = self
                .registry
                .lock_or_recover()
                .records
                .iter()
                .find(|r| r.grant.id == id)
                .map(|r| r.grant.expires_at_ms)
            else {
                return;
            };
            let now = kernel.now_ms();
            if expiry.is_some_and(|t| t <= now) {
                return;
            }
            tokio::select! {
                _=changes.changed()=>{},
                _=clock.next()=>{},
                _=tokio::time::sleep(std::time::Duration::from_millis(
                    expiry.unwrap_or(u64::MAX).saturating_sub(now).min(1000))), if expiry.is_some()=>{},
            }
        }
    }

    pub(crate) fn list(&self) -> Vec<Grant> {
        self.registry
            .lock_or_recover()
            .records
            .iter()
            .map(|r| r.grant.clone())
            .collect()
    }
    pub(crate) fn authorizes_message(
        &self,
        caller: &CallerContext,
        service: &str,
        purpose: &str,
        now: u64,
    ) -> bool {
        let Some(id) = caller.workload_grant.as_deref() else {
            return false;
        };
        self.registry
            .lock_or_recover()
            .records
            .iter()
            .any(|record| {
                let g = &record.grant;
                g.id == id
                    && g.owner_prefix == service
                    && g.message_purposes.iter().any(|p| p == purpose)
                    && g.expires_at_ms.is_none_or(|t| t > now)
            })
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
        let mut caller = CallerContext::workload(
            format!("workload:{}", g.id),
            &g.owner_prefix,
            g.network_scope.clone(),
        );
        caller.workload_grant = Some(g.id.clone());
        Some(caller)
    }
}

fn valid_message_label(s: &str) -> bool {
    (1..=96).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-_.".contains(&c))
}

#[cfg(test)]
mod tests {
    use crate::kernel::{Kernel, clock::ManualClock};

    #[test]
    fn message_grants_are_opt_in_and_exact() {
        let kernel = Kernel::new();
        let tokens = &kernel.workload_tokens;
        for enabled in [false, true] {
            let (grant, secret) = tokens
                .create(
                    "demo".into(),
                    None,
                    Some(200),
                    100,
                    if enabled {
                        vec!["query".into()]
                    } else {
                        vec![]
                    },
                )
                .unwrap();
            let caller = tokens.authenticate(&secret, 100).unwrap();
            assert_eq!(
                tokens.authorizes_message(&caller, "demo", "query", 100),
                enabled
            );
            assert!(!tokens.authorizes_message(&caller, "demo:child", "query", 100));
            assert!(!tokens.authorizes_message(&caller, "other", "query", 100));
            assert!(!tokens.authorizes_message(&caller, "demo", "reply", 100));
            assert!(!tokens.authorizes_message(&caller, "demo", "query", 200));
            tokens.revoke(&grant.id).unwrap();
            assert!(!tokens.authorizes_message(&caller, "demo", "query", 101));
        }
    }

    #[tokio::test]
    async fn open_stream_stops_at_revocation_or_expiry() {
        let clock = ManualClock::new(100);
        let kernel = Kernel::with_clock(clock.clone());
        let tokens = &kernel.workload_tokens;
        for revoke in [true, false] {
            let (grant, token) = tokens
                .create("bridge".into(), None, Some(200), 100, vec![])
                .expect("grant");
            let caller = tokens.authenticate(&token, 100).expect("caller");
            let closed = tokens.revoked(&kernel, &caller);
            tokio::pin!(closed);
            assert!(futures_util::poll!(&mut closed).is_pending());
            if revoke {
                assert!(tokens.revoke(&grant.id).expect("revoke"));
            } else {
                clock.advance_ms(100);
            }
            tokio::time::timeout(std::time::Duration::from_millis(500), closed)
                .await
                .expect("closed");
        }
    }
}

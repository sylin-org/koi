//! Certmesh OpenSSH CA HTTP surface (`/v1/certmesh/ssh/{ca,host-cert,user-cert}`).

use super::CredentialError;
use crate::kernel::sync::MutexRecoverExt;
use koi_roster::{
    DEFAULT_HOST_CERT_TTL_SECS, DEFAULT_USER_CERT_TTL_SECS, MAX_HOST_CERT_TTL_SECS,
    MAX_USER_CERT_TTL_SECS, SshCaKeyPair, SshCertRequest, SshCertType, default_user_extensions,
    parse_openssh_ed25519_pubkey,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Process-local Certmesh SSH CA holder (lazy-initialized Ed25519 CA key + monotonic serial).
pub struct SshCaState {
    key: Mutex<Option<SshCaKeyPair>>,
    next_serial: AtomicU64,
}

impl Default for SshCaState {
    fn default() -> Self {
        Self {
            key: Mutex::new(None),
            next_serial: AtomicU64::new(1),
        }
    }
}

impl SshCaState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn with_ca<T>(
        &self,
        f: impl FnOnce(&SshCaKeyPair) -> Result<T, CredentialError>,
    ) -> Result<T, CredentialError> {
        let mut guard = self.key.lock_or_recover();
        if guard.is_none() {
            let kp = SshCaKeyPair::generate()
                .map_err(|e| CredentialError::Internal(format!("SSH CA keygen failed: {e}")))?;
            *guard = Some(kp);
        }
        let ca = guard
            .as_ref()
            .ok_or_else(|| CredentialError::Internal("SSH CA unavailable".into()))?;
        f(ca)
    }

    fn alloc_serial(&self) -> u64 {
        self.next_serial.fetch_add(1, Ordering::Relaxed)
    }
}

#[derive(Deserialize)]
pub(crate) struct IssueHostCertRequest {
    public_key: String,
    #[serde(default)]
    machine: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Deserialize)]
pub(crate) struct IssueUserCertRequest {
    public_key: String,
    principals: Vec<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

impl SshCaState {
    pub(crate) fn info(&self, suffix: &str) -> Result<Value, CredentialError> {
        let (pub_line, known_hosts) = self.with_ca(|ca| {
            Ok((
                ca.public_key_line(&format!("koi-ssh-ca.{suffix}")),
                ca.known_hosts_ca_line(suffix),
            ))
        })?;
        Ok(json!({
            "public_key": pub_line,
            "known_hosts_line": known_hosts,
            "issuer_lifetime": "daemon_process",
            "suffix": suffix,
        }))
    }

    pub(crate) fn host(
        &self,
        req: IssueHostCertRequest,
        suffix: &str,
        machine: String,
        now: u64,
    ) -> Result<koi_roster::SignedSshCert, CredentialError> {
        let subject_pubkey = parse_openssh_ed25519_pubkey(&req.public_key)
            .map_err(|e| CredentialError::BadRequest(e.to_string()))?;
        let ttl = req
            .ttl_secs
            .unwrap_or(DEFAULT_HOST_CERT_TTL_SECS)
            .clamp(60, MAX_HOST_CERT_TTL_SECS);
        let raw_machine = req.machine.unwrap_or(machine);
        let label = koi_wire::sanitize_dns_label(&raw_machine);
        if label.is_empty() {
            return Err(CredentialError::BadRequest(
                "invalid machine hostname".into(),
            ));
        }
        let fqdn = format!("{label}.{suffix}");

        let serial = self.alloc_serial();
        let signed = self.with_ca(|ca| {
            ca.sign_certificate(&SshCertRequest {
                subject_pubkey,
                cert_type: SshCertType::Host,
                serial,
                key_id: format!("koi-host:{fqdn}"),
                valid_principals: vec![fqdn.clone(), label.clone()],
                valid_after: now.saturating_sub(60),
                valid_before: now.saturating_add(ttl),
                extensions: Vec::new(),
            })
            .map_err(|e| CredentialError::BadRequest(e.to_string()))
        })?;
        Ok(signed)
    }

    pub(crate) fn user(
        &self,
        req: IssueUserCertRequest,
        now: u64,
    ) -> Result<koi_roster::SignedSshCert, CredentialError> {
        let subject_pubkey = parse_openssh_ed25519_pubkey(&req.public_key)
            .map_err(|e| CredentialError::BadRequest(e.to_string()))?;
        if req.principals.is_empty() {
            return Err(CredentialError::BadRequest(
                "at least one SSH user principal is required".into(),
            ));
        }
        let ttl = req
            .ttl_secs
            .unwrap_or(DEFAULT_USER_CERT_TTL_SECS)
            .clamp(60, MAX_USER_CERT_TTL_SECS);

        let serial = self.alloc_serial();
        let key_id = format!("koi-user:{}", req.principals.join(","));
        let signed = self.with_ca(|ca| {
            ca.sign_certificate(&SshCertRequest {
                subject_pubkey,
                cert_type: SshCertType::User,
                serial,
                key_id,
                valid_principals: req.principals,
                valid_after: now.saturating_sub(60),
                valid_before: now.saturating_add(ttl),
                extensions: default_user_extensions(),
            })
            .map_err(|e| CredentialError::BadRequest(e.to_string()))
        })?;
        Ok(signed)
    }
}

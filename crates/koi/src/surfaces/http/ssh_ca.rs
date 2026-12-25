//! Certmesh OpenSSH CA HTTP surface (`/v1/certmesh/ssh/{ca,host-cert,user-cert}`).

use super::*;
use crate::kernel::sync::MutexRecoverExt;
use koi_roster::{
    DEFAULT_HOST_CERT_TTL_SECS, DEFAULT_USER_CERT_TTL_SECS, MAX_HOST_CERT_TTL_SECS,
    MAX_USER_CERT_TTL_SECS, SshCaKeyPair, SshCertRequest, SshCertType, default_user_extensions,
    parse_openssh_ed25519_pubkey,
};
use serde::Deserialize;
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
        f: impl FnOnce(&SshCaKeyPair) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let mut guard = self.key.lock_or_recover();
        if guard.is_none() {
            let kp = SshCaKeyPair::generate()
                .map_err(|e| ApiError::Internal(format!("SSH CA keygen failed: {e}")))?;
            *guard = Some(kp);
        }
        let ca = guard
            .as_ref()
            .ok_or_else(|| ApiError::Internal("SSH CA unavailable".into()))?;
        f(ca)
    }

    fn alloc_serial(&self) -> u64 {
        self.next_serial.fetch_add(1, Ordering::Relaxed)
    }
}

#[derive(Deserialize)]
pub(super) struct IssueHostCertRequest {
    public_key: String,
    #[serde(default)]
    machine: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Deserialize)]
pub(super) struct IssueUserCertRequest {
    public_key: String,
    principals: Vec<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

pub(super) async fn ssh_ca_info(
    State(state): State<HttpState>,
) -> Result<impl IntoResponse, ApiError> {
    let suffix = state
        .providers
        .certmesh_node
        .as_ref()
        .and_then(|n| n.space_summary())
        .map(|s| s.suffix)
        .unwrap_or_else(|| "internal".to_owned());
    let (pub_line, known_hosts) = state.ssh_ca.with_ca(|ca| {
        Ok((
            ca.public_key_line(&format!("koi-ssh-ca.{suffix}")),
            ca.known_hosts_ca_line(&suffix),
        ))
    })?;
    Ok(Json(json!({
        "public_key": pub_line,
        "known_hosts_line": known_hosts,
        "suffix": suffix,
    })))
}

pub(super) async fn ssh_issue_host_cert(
    State(state): State<HttpState>,
    Json(req): Json<IssueHostCertRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let subject_pubkey = parse_openssh_ed25519_pubkey(&req.public_key)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let ttl = req
        .ttl_secs
        .unwrap_or(DEFAULT_HOST_CERT_TTL_SECS)
        .clamp(60, MAX_HOST_CERT_TTL_SECS);
    let summary = state
        .providers
        .certmesh_node
        .as_ref()
        .and_then(|n| n.space_summary());
    let suffix = summary
        .as_ref()
        .map(|s| s.suffix.clone())
        .unwrap_or_else(|| "internal".to_owned());
    let raw_machine = req
        .machine
        .or_else(|| summary.map(|s| s.local_machine_name))
        .unwrap_or_else(crate::platform::detect_local_hostname);
    let label = koi_wire::sanitize_dns_label(&raw_machine);
    if label.is_empty() {
        return Err(ApiError::BadRequest("invalid machine hostname".into()));
    }
    let fqdn = format!("{label}.{suffix}");
    let now = state.kernel.now_ms() / 1000;
    let serial = state.ssh_ca.alloc_serial();
    let signed = state.ssh_ca.with_ca(|ca| {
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
        .map_err(|e| ApiError::BadRequest(e.to_string()))
    })?;
    Ok(Json(signed))
}

pub(super) async fn ssh_issue_user_cert(
    State(state): State<HttpState>,
    Json(req): Json<IssueUserCertRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let subject_pubkey = parse_openssh_ed25519_pubkey(&req.public_key)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if req.principals.is_empty() {
        return Err(ApiError::BadRequest(
            "at least one SSH user principal is required".into(),
        ));
    }
    let ttl = req
        .ttl_secs
        .unwrap_or(DEFAULT_USER_CERT_TTL_SECS)
        .clamp(60, MAX_USER_CERT_TTL_SECS);
    let now = state.kernel.now_ms() / 1000;
    let serial = state.ssh_ca.alloc_serial();
    let key_id = format!("koi-user:{}", req.principals.join(","));
    let signed = state.ssh_ca.with_ca(|ca| {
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
        .map_err(|e| ApiError::BadRequest(e.to_string()))
    })?;
    Ok(Json(signed))
}

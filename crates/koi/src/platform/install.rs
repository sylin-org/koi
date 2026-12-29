//! Progressive ADR-049 service installation planner and minimal self-verifying OS privilege step.
//!
//! Boundary law: may import only `koi_roster`, `serde`, `serde_json`, `sha2`,
//! and `thiserror`. Never imports sibling domain contexts.

pub use crate::web_pki::sha256_hex;
use koi_roster::{MachineKeyId, MeshStore, RosterError, SignedRoster, SpacePin};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Installation privilege scope under ADR-049 progressive elevation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallScope {
    /// Default unprivileged per-user installation: zero elevation, no Certmesh, no port-53 DNS.
    #[default]
    User,
    /// Whole-machine installation: elevated service with Certmesh, loopback DNS, and root step.
    Machine,
}

/// Target operating system for installation plan rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetOs {
    Linux,
    Windows,
    MacOs,
    FreeBsd,
}

impl TargetOs {
    /// Detects the host operating system at compile time.
    pub fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "freebsd") {
            Self::FreeBsd
        } else {
            Self::Linux
        }
    }
}

/// Concrete ADR-049 installation plan produced by a [`crate::platform::PlatformAdapter`]
/// before executing OS service registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlan {
    pub adapter_id: String,
    pub scope: InstallScope,
    pub os: TargetOs,
    pub service_name: String,
    pub binary_path: String,
    pub data_dir: String,
    pub certmesh_enabled: bool,
    pub requires_elevation: bool,
    pub unit_or_task_preview: String,
    pub notes: Vec<String>,
}

pub(crate) fn user_scope_notes() -> Vec<String> {
    vec![
        "Runs with user privileges only; zero OS elevation required.".into(),
        "Certmesh private-space trust and OS root-store steps are disabled.".into(),
        "Binds unprivileged local discovery and HTTP/API ports only (no port-53 DNS).".into(),
    ]
}

pub(crate) fn machine_scope_notes() -> Vec<String> {
    vec![
        "Requires administrative/root elevation for whole-machine installation.".into(),
        "Enables Certmesh private-space trust, loopback DNS (5354 on Unix, 53 on Windows), and mDNS responder.".into(),
        "OS trust-store updates execute through the minimal self-verifying root step.".into(),
    ]
}

/// Staged payload handed from the unprivileged daemon to the privileged OS root step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootStepStage {
    pub space_pin: SpacePin,
    pub proof_chain: Vec<SignedRoster>,
    pub web_root_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix_ca_pem: Option<String>,
    pub web_root_sha256: String,
    pub distrusted_certs_sha256: Vec<String>,
}

/// Verified summary emitted after the root step validates all cryptographic invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedRootStep {
    pub space_name: String,
    pub suffix: String,
    pub epoch: u64,
    pub number: u64,
    pub web_root_sha256: String,
}

/// Errors raised when validating a staged root-step trust update.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RootStepError {
    #[error("staged space pin does not match admin-recorded pin")]
    PinMismatch,
    #[error("staged proof chain is empty")]
    EmptyProofChain,
    #[error("proof chain verification failed: {0}")]
    ProofInvalid(#[from] RosterError),
    #[error("web root PEM cannot be empty")]
    EmptyWebRoot,
    #[error("invalid Web Root CA or suffix intermediate")]
    InvalidWebCa,
    #[error("web root SHA-256 mismatch: expected {expected}, computed {actual}")]
    WebRootHashMismatch { expected: String, actual: String },
    #[error("distrust list length {actual} exceeds bound {max_distrust}")]
    DistrustBoundExceeded { actual: usize, max_distrust: usize },
}

/// Validates a staged root-step payload strictly against the admin-recorded [`SpacePin`],
/// verifying the full ML-DSA-65 proof chain, web root digest, and bounded distrust list.
pub fn verify_root_step_stage(
    admin_recorded_pin: &SpacePin,
    stage: &RootStepStage,
    max_distrust: usize,
) -> Result<VerifiedRootStep, RootStepError> {
    if stage.space_pin != *admin_recorded_pin {
        return Err(RootStepError::PinMismatch);
    }
    if stage.proof_chain.is_empty() {
        return Err(RootStepError::EmptyProofChain);
    }
    if stage.web_root_pem.trim().is_empty() {
        return Err(RootStepError::EmptyWebRoot);
    }
    if stage.distrusted_certs_sha256.len() > max_distrust {
        return Err(RootStepError::DistrustBoundExceeded {
            actual: stage.distrusted_certs_sha256.len(),
            max_distrust,
        });
    }

    let verifier_key_id = MachineKeyId("koi-root-step-verifier".into());
    let mut store = MeshStore::asking(verifier_key_id, admin_recorded_pin.clone(), None);
    store.apply_proof(&stage.proof_chain)?;
    let latest = store.current().ok_or(RootStepError::EmptyProofChain)?;

    let computed_sha256 = sha256_hex(stage.web_root_pem.as_bytes());
    let signed = latest.body.web_root_sha256.as_deref();
    if signed != Some(computed_sha256.as_str()) {
        return Err(RootStepError::WebRootHashMismatch {
            expected: signed.unwrap_or("missing signed CA pin").into(),
            actual: computed_sha256,
        });
    }
    if !computed_sha256.eq_ignore_ascii_case(&stage.web_root_sha256) {
        return Err(RootStepError::WebRootHashMismatch {
            expected: stage.web_root_sha256.clone(),
            actual: computed_sha256,
        });
    }

    if !crate::web_pki::root_valid(&stage.web_root_pem)
        || stage.suffix_ca_pem.as_ref().is_some_and(|pem| {
            !crate::web_pki::certificate(pem).is_some_and(|der| {
                crate::web_pki::suffix_valid(&stage.web_root_pem, &der, &latest.body.suffix)
            })
        })
    {
        return Err(RootStepError::InvalidWebCa);
    }
    Ok(VerifiedRootStep {
        space_name: latest.body.space_name.clone(),
        suffix: latest.body.suffix.clone(),
        epoch: latest.body.epoch,
        number: latest.body.number,
        web_root_sha256: computed_sha256,
    })
}

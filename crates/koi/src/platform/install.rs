//! Progressive ADR-049 service installation planner and minimal self-verifying OS privilege step.
//!
//! Boundary law: may import only `koi_roster`, `serde`, `serde_json`, `sha2`,
//! and `thiserror`. Never imports sibling domain contexts.

use koi_roster::{MachineKeyId, MeshStore, RosterError, SignedRoster, SpacePin};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Installation privilege scope under ADR-049 progressive elevation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallScope {
    /// Default unprivileged per-user installation: zero elevation, no Certmesh, no port-53 DNS.
    #[default]
    User,
    /// Whole-machine installation: elevated service with Certmesh, port-53 DNS, and root step.
    Machine,
}

/// Target operating system for installation plan rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetOs {
    Linux,
    Windows,
    MacOs,
}

impl TargetOs {
    /// Detects the host operating system at compile time.
    pub fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

/// Concrete ADR-049 installation plan produced before executing OS service registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlan {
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

/// Builds a progressive ADR-049 installation plan for `(scope, os, binary_path)`.
pub fn plan_install(
    scope: InstallScope,
    os: TargetOs,
    binary_path: impl Into<String>,
) -> InstallPlan {
    let binary_path = binary_path.into();
    match (scope, os) {
        (InstallScope::User, TargetOs::Linux) => InstallPlan {
            scope,
            os,
            service_name: "koi.service".into(),
            binary_path: binary_path.clone(),
            data_dir: "~/.local/share/koi".into(),
            certmesh_enabled: false,
            requires_elevation: false,
            unit_or_task_preview: format!(
                "[Unit]\nDescription=Koi local-network daemon (user scope)\n\n\
                 [Service]\nExecStart={binary_path} daemon --scope user\nRestart=on-failure\n\n\
                 [Install]\nWantedBy=default.target"
            ),
            notes: user_scope_notes(),
        },
        (InstallScope::User, TargetOs::Windows) => InstallPlan {
            scope,
            os,
            service_name: "KoiUser".into(),
            binary_path: binary_path.clone(),
            data_dir: r"%LOCALAPPDATA%\koi".into(),
            certmesh_enabled: false,
            requires_elevation: false,
            unit_or_task_preview: format!(
                r#"schtasks /Create /TN "KoiUser" /SC ONLOGON /TR "\"{binary_path}\" daemon --scope user""#
            ),
            notes: user_scope_notes(),
        },
        (InstallScope::User, TargetOs::MacOs) => InstallPlan {
            scope,
            os,
            service_name: "org.sylin.koi.user".into(),
            binary_path: binary_path.clone(),
            data_dir: "~/Library/Application Support/koi".into(),
            certmesh_enabled: false,
            requires_elevation: false,
            unit_or_task_preview: format!(
                "~/Library/LaunchAgents/org.sylin.koi.user.plist -> {binary_path} daemon --scope user"
            ),
            notes: user_scope_notes(),
        },
        (InstallScope::Machine, TargetOs::Linux) => InstallPlan {
            scope,
            os,
            service_name: "koi.service".into(),
            binary_path: binary_path.clone(),
            data_dir: "/var/lib/koi".into(),
            certmesh_enabled: true,
            requires_elevation: true,
            unit_or_task_preview: format!(
                "[Unit]\nDescription=Koi whole-machine daemon (ADR-049)\nAfter=network-online.target\n\n\
                 [Service]\nExecStart={binary_path} daemon --scope machine\nRestart=always\n\n\
                 [Install]\nWantedBy=multi-user.target"
            ),
            notes: machine_scope_notes(),
        },
        (InstallScope::Machine, TargetOs::Windows) => InstallPlan {
            scope,
            os,
            service_name: "Koi".into(),
            binary_path: binary_path.clone(),
            data_dir: r"C:\ProgramData\koi".into(),
            certmesh_enabled: true,
            requires_elevation: true,
            unit_or_task_preview: format!(
                r#"sc.exe create Koi binPath= "\"{binary_path}\" daemon --scope machine" start= auto"#
            ),
            notes: machine_scope_notes(),
        },
        (InstallScope::Machine, TargetOs::MacOs) => InstallPlan {
            scope,
            os,
            service_name: "org.sylin.koi".into(),
            binary_path: binary_path.clone(),
            data_dir: "/Library/Application Support/koi".into(),
            certmesh_enabled: true,
            requires_elevation: true,
            unit_or_task_preview: format!(
                "/Library/LaunchDaemons/org.sylin.koi.plist -> {binary_path} daemon --scope machine"
            ),
            notes: machine_scope_notes(),
        },
    }
}

fn user_scope_notes() -> Vec<String> {
    vec![
        "Runs with user privileges only; zero OS elevation required.".into(),
        "Certmesh private-space trust and OS root-store steps are disabled.".into(),
        "Binds unprivileged local discovery and HTTP/API ports only (no port-53 DNS).".into(),
    ]
}

fn machine_scope_notes() -> Vec<String> {
    vec![
        "Requires administrative/root elevation for whole-machine installation.".into(),
        "Enables Certmesh private-space trust, port-53 local DNS, and mDNS responder.".into(),
        "OS trust-store updates execute through the minimal self-verifying root step.".into(),
    ]
}

/// Staged payload handed from the unprivileged daemon to the privileged OS root step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootStepStage {
    pub space_pin: SpacePin,
    pub proof_chain: Vec<SignedRoster>,
    pub web_root_pem: String,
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
    #[error("web root SHA-256 mismatch: expected {expected}, computed {actual}")]
    WebRootHashMismatch { expected: String, actual: String },
    #[error("distrust list length {actual} exceeds bound {max_distrust}")]
    DistrustBoundExceeded { actual: usize, max_distrust: usize },
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    koi_roster::crypto::hex_encode(&digest)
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
    if computed_sha256 != stage.web_root_sha256.to_ascii_lowercase() {
        return Err(RootStepError::WebRootHashMismatch {
            expected: stage.web_root_sha256.clone(),
            actual: computed_sha256,
        });
    }

    Ok(VerifiedRootStep {
        space_name: latest.body.space_name.clone(),
        suffix: latest.body.suffix.clone(),
        epoch: latest.body.epoch,
        number: latest.body.number,
        web_root_sha256: computed_sha256,
    })
}

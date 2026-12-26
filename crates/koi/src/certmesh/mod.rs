//! ADR-048 Certmesh bounded context (runtime service & I/O over pure `koi-roster`).
//!
//! Boundary law: may depend only on `koi-roster`, `kernel`, and `platform`,
//! never on `network`, `workloads`, or `surfaces`.

// Preserve the public Debug implementations without printing secret-bearing
// payloads, even if a later ceremony adds more sensitive fields.
macro_rules! redacted_debug {
    ($($ty:ty),* $(,)?) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
                f.write_str(concat!(stringify!($ty)," [REDACTED]"))
            }
        }
    )*};
}

redacted_debug!(
    transport::IncomingInviteOffer,
    transport::OperatorReclaimOutcome,
    node::IncomingInviteRow,
    node::RecoverSpaceRequest,
    service::FoundSpaceRequest,
    service::FoundSpaceResponse,
    service::InviteResponse,
    service::JoinSpaceRequest,
);

pub mod acme;
mod admission;
pub mod identity;
pub mod ssh_ca;

#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error(transparent)]
    Mesh(#[from] CertmeshError),
    #[error(transparent)]
    Persistence(#[from] crate::kernel::persist::PersistError),
    #[error("{0}")]
    Internal(String),
    #[error("{0}")]
    Busy(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    Unavailable(String),
}

pub mod node;
mod projection;
pub mod revocation;
pub(crate) mod route;
pub mod service;
pub mod transport;
pub mod web;

pub use koi_roster::{LinkEffect, LinkEvent, LinkMachine, LinkState, MachineKeyId, SpacePin};
pub use node::{
    CertmeshNode, DelegateOperatorResponse, DelegatedPeerInfo, DutyChangeResponse,
    GovernanceStatus, IncomingInviteRow, InviteFleetResponse, OnboardingPolicy,
    ReclaimOperatorResponse, RecoverSpaceRequest, RecoverSpaceResponse, SpaceSummary,
};
pub use service::{
    AdmitBatchRequest, AdmitBatchResponse, CertmeshError, CertmeshService, FoundSpaceRequest,
    FoundSpaceResponse, InviteRequest, InviteResponse, JoinSpaceRequest, JoinSpaceResponse,
    PendingRenameRow, RemoveMemberRequest, RemoveMemberResponse, RenameMemberRequest,
    RenameMemberResponse,
};

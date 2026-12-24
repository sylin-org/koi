//! ADR-048 Certmesh bounded context (runtime service & I/O over pure `koi-roster`).
//!
//! Boundary law: may depend only on `koi-roster`, `kernel`, and `platform`,
//! never on `network`, `workloads`, or `surfaces`.

pub mod node;
mod projection;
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

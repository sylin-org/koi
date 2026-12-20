//! ADR-048 Certmesh bounded context (I/O link/door shell over pure `koi-roster`).
//!
//! Boundary law: may depend only on `koi-roster`, `kernel`, and `platform`,
//! never on `network`, `workloads`, or `surfaces`.

pub use koi_roster::{LinkEffect, LinkEvent, LinkMachine, LinkState, MachineKeyId, SpacePin};

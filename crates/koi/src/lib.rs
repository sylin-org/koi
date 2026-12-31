//! Koi — Clean DDD monolith organized into six bounded contexts:
//! `kernel`, `network`, `certmesh`, `workloads`, `platform`, and `surfaces`.

pub mod certmesh;
pub mod kernel;
pub mod network;
pub mod platform;
pub mod surfaces;
mod tcp;
#[doc(hidden)]
pub mod web_pki;
pub mod workloads;

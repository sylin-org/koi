//! Certmesh's signed roster (ADR-048): the documents, their one byte
//! encoding, and the rules a member applies to them (Phase 1), and machine
//! trust on the peer port (Phase 2).
//!
//! The Phase 1 modules (`document`, `chain`, `cosign`, `words`, `request`,
//! `container`, `join_string`) read no clock, network or disk: a caller
//! supplies the pin, the documents and, for freshness, the time.
//! `docs/reference/certmesh-format.md` is their specification. So does the
//! link rules' `link`, specified by `docs/reference/certmesh-links.md`.
//! The Phase 2 modules that do (`keycheck`, `messages`, `trust`, `links`,
//! `journal`, `node`) take their clock from the caller.
//!
//! The public surface is provisional. It is what the tests, the fuzz
//! targets and the daemon wiring need, and no more.

pub mod chain;
pub mod container;
pub mod cosign;
pub mod document;
pub mod join_string;
pub mod request;
pub mod words;

mod error;
mod journal;
pub mod keycheck;
pub mod link;
pub mod links;
pub mod machine;
pub mod messages;
pub mod node;
pub mod trust;

pub use error::{Error, Result};
pub use journal::JOURNAL_BYTES;

#[cfg(test)]
mod testkit;
#[cfg(test)]
mod vectors;

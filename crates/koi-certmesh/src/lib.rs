//! Certmesh's signed roster (ADR-048): the documents, their one byte
//! encoding, and the rules a member applies to them.
//!
//! Nothing here reads a clock, the network or a disk. A caller supplies the
//! pin, the documents and, for freshness, the time.
//! `docs/reference/certmesh-format.md` is the specification; this crate is
//! its reference reader and writer.
//!
//! The public surface is provisional until Phase 2 consumes it. It is what
//! the tests, the fuzz targets and the next phase need, and no more.

pub mod chain;
pub mod container;
pub mod cosign;
pub mod document;
pub mod join_string;
pub mod request;
pub mod words;

#[cfg(test)]
mod testkit;
#[cfg(test)]
mod vectors;

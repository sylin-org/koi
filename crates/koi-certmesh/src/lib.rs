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
//! In the daemon, `runtime` owns the machine and `http` is its provisional
//! local surface; `mdns_tag` is the day's tag members advertise under.
//!
//! Phase 3: `founding` is the operator's side of founding and the sheet,
//! run by the command line; `authority` is the local socket that alone
//! reaches founding and approval; `code` is the authenticator code.
//!
//! Phase 4: `join` is the join window, a keeper's waiting list and the
//! review that turns it and the operator's evidence into one batch.
//!
//! Phase 5: `attention` is the list of what wants a decision and the keeper
//! suggestion from observed uptime; `grants` is what a destination lets a
//! member do there, carried by the member's own link.
//!
//! Phase 7: `web` is the web branch for members: the root and authorities,
//! renewal by keepers, the certificates a machine issues itself and the
//! names members answer locally.
//!
//! The public surface is provisional. It is what the tests, the fuzz
//! targets and the daemon wiring need, and no more.

pub mod attention;
pub mod chain;
pub mod container;
pub mod cosign;
pub mod document;
pub mod grants;
pub mod join;
pub mod join_string;
pub mod request;
pub mod words;

mod error;
mod journal;
pub mod kept;
pub mod keycheck;
pub mod link;
pub mod links;
pub mod machine;
pub mod mdns_tag;
pub mod messages;
pub mod node;
pub mod recovery;
pub mod standby;
pub mod trust;
pub mod web;
pub mod web_root;

pub mod authority;
pub mod code;
pub mod founding;
pub mod http;
pub mod runtime;

pub use error::{Error, Result};
pub use journal::JOURNAL_BYTES;
pub use runtime::{CertmeshEvent, CertmeshRuntime, CertmeshStatus};

#[cfg(test)]
mod testkit;
#[cfg(test)]
mod vectors;

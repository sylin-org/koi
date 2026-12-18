//! An RFC 8555 ACME server: dns-01 and http-01 challenges, ES256 accounts
//! only, and external account binding (HS256) when enrollment is closed.
//!
//! The server owns the protocol: accounts, nonces, orders, authorizations, the
//! dns-01 check and the rule that a certificate names only what its order
//! authorized. The host supplies the [`Issuer`], which decides which names an
//! account may hold and signs the certificate. Mount [`routes`] under `/acme`.
//!
//! Module map:
//! - [`problem`]: the `application/problem+json` responder.
//! - [`nonce`]: the replay-nonce store (RFC 8555 §6.5).
//! - [`jws`]: ES256 JWS verification, RFC 7638 thumbprints and the HS256
//!   external account binding.
//! - [`account`]: account registration and its JSON file.
//! - [`order`]: orders, authorizations and issued certificates, in memory.
//! - [`challenge`]: challenge kinds, dns-01 key authorization and zone checks.
//! - [`csr`]: the names a certificate request asks for.

pub mod account;
pub mod challenge;
pub mod csr;
mod error;
mod issuer;
pub mod jws;
pub mod nonce;
pub mod order;
pub mod problem;
mod router;
mod state;

pub use error::AcmeError;
pub use issuer::{Issuer, IssuerFuture};
pub use router::routes;
pub use state::{AcmeState, AcmeStateConfig};

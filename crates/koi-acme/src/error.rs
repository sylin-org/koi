//! What can go wrong between the ACME server, its account file and its issuer.

/// An error from the ACME server's state or from the host's [`crate::Issuer`].
#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    /// New accounts are not accepted now.
    #[error("new accounts are not accepted")]
    Closed,
    /// The account may not hold a name, or may not act on an order.
    #[error("not allowed: {0}")]
    Forbidden(String),
    /// The request asks for something malformed or outside what was authorized.
    #[error("invalid request: {0}")]
    Invalid(String),
    /// The issuer cannot sign now.
    #[error("cannot issue now: {0}")]
    NotReady(String),
    /// No such order or account.
    #[error("not found: {0}")]
    NotFound(String),
    /// Anything else.
    #[error("{0}")]
    Internal(String),
    /// The account file could not be read or written.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

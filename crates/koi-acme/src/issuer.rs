//! The host's side of issuance.

use std::future::Future;
use std::pin::Pin;

use crate::AcmeError;

/// A boxed future returned by [`Issuer`] methods.
pub type IssuerFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AcmeError>> + Send + 'a>>;

/// What the host supplies to the ACME server: who may hold which names, and
/// the signature.
///
/// The server has already checked the JWS, the nonce, the zone, the dns-01
/// challenge and that the request names nothing outside the order before it
/// calls [`Issuer::issue`]. The issuer still signs only `names`, never names
/// taken from the request.
pub trait Issuer: Send + Sync {
    /// Whether a new account may register now.
    fn open(&self) -> bool;

    /// Whether the issuer can sign now.
    fn ready(&self) -> IssuerFuture<'_, ()>;

    /// The names, out of `names`, that `account` may hold, or
    /// [`AcmeError::Forbidden`]. Called when an order is made, and again just
    /// before signing.
    fn authorize<'a>(
        &'a self,
        account: &'a str,
        names: &'a [String],
    ) -> IssuerFuture<'a, Vec<String>>;

    /// Sign a certificate for exactly `names`, with the public key of the
    /// request in `csr_pem`, and return the chain as PEM, leaf first.
    fn issue<'a>(
        &'a self,
        account: &'a str,
        names: &'a [String],
        csr_pem: &'a str,
    ) -> IssuerFuture<'a, String>;

    /// Revoke the certificate whose DER has this SHA-256 hex fingerprint.
    /// Returns whether the issuer knew it.
    fn revoke<'a>(&'a self, fingerprint: &'a str) -> IssuerFuture<'a, bool>;
}

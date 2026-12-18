//! The host's side of issuance.

use std::future::Future;
use std::pin::Pin;

use crate::challenge::ChallengeKind;
use crate::jws::Jwk;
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

    /// The challenge types an order offers for each name. Any one proves
    /// it. dns-01 alone unless the host says otherwise.
    fn challenges(&self) -> Vec<ChallengeKind> {
        vec![ChallengeKind::Dns01]
    }

    /// The host's own check of a challenge: `Some` when it reads the proof
    /// itself (an http-01 fetch, or a TXT record it reads elsewhere), with
    /// whether `key_authorization` was found for `identifier`. `None` lets
    /// the server read dns-01 from its own resolver.
    fn validate<'a>(
        &'a self,
        _kind: ChallengeKind,
        _identifier: &'a str,
        _token: &'a str,
        _key_authorization: &'a str,
    ) -> Option<IssuerFuture<'a, bool>> {
        None
    }

    /// An external account binding (RFC 8555 §7.3.4), asked only while
    /// [`Issuer::open`] is false. The host finds the binding `kid` names,
    /// checks its MAC with `mac_ok` (given the binding's MAC key), spends it
    /// and ties the account to it, all at once, so a binding admits one
    /// account. [`AcmeError::Closed`] unless the host keeps bindings.
    fn bind(
        &self,
        _kid: &str,
        _account_id: &str,
        _jwk: &Jwk,
        _mac_ok: &dyn Fn(&[u8]) -> bool,
    ) -> Result<(), AcmeError> {
        Err(AcmeError::Closed)
    }

    /// An account the host knows that the account file may not hold (one
    /// bound on another server for the same names). Its requests are then
    /// verified against this key.
    fn known_account(&self, _id: &str) -> Option<Jwk> {
        None
    }
}

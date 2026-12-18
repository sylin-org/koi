//! ACME server state: the account, nonce and order stores, the dns-01 solver
//! and the host's [`Issuer`].

use std::path::PathBuf;
use std::sync::Arc;

use koi_common::integration::AcmeDnsResolver;

use crate::account::{Account, AccountStore};
use crate::nonce::NonceStore;
use crate::order::{OrderStatus, OrderStore};
use crate::{challenge, csr, AcmeError, Issuer};

/// Construction parameters for [`AcmeState`].
pub struct AcmeStateConfig {
    /// The base URL clients use to reach this server, for example
    /// `https://daemon.lan:5643`. Directory, account and order URLs are built
    /// from it.
    pub base_url: String,
    /// The zone every identifier must be inside, for example `lan`.
    pub zone: String,
    /// The dns-01 solver that reads `_acme-challenge.*` TXT records.
    pub dns: Arc<dyn AcmeDnsResolver>,
    /// The file that holds the accounts.
    pub accounts: PathBuf,
    /// Who may hold which names, and the signature.
    pub issuer: Arc<dyn Issuer>,
}

/// The ACME server's shared state.
pub struct AcmeState {
    issuer: Arc<dyn Issuer>,
    accounts: Arc<AccountStore>,
    base_url: String,
    zone: String,
    dns: Arc<dyn AcmeDnsResolver>,
    nonces: NonceStore,
    orders: OrderStore,
    /// One finalization at a time, so an order is signed at most once.
    finalizing: tokio::sync::Mutex<()>,
}

impl AcmeState {
    /// Build the state, loading the account file.
    pub fn new(cfg: AcmeStateConfig) -> Result<Arc<Self>, AcmeError> {
        Ok(Arc::new(Self {
            issuer: cfg.issuer,
            accounts: Arc::new(AccountStore::load(&cfg.accounts)?),
            base_url: cfg.base_url.trim_end_matches('/').to_string(),
            zone: cfg.zone.trim().trim_end_matches('.').to_string(),
            dns: cfg.dns,
            nonces: NonceStore::new(),
            orders: OrderStore::new(),
            finalizing: tokio::sync::Mutex::new(()),
        }))
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn zone(&self) -> &str {
        &self.zone
    }

    pub fn nonces(&self) -> &NonceStore {
        &self.nonces
    }

    pub fn orders(&self) -> &OrderStore {
        &self.orders
    }

    pub fn dns(&self) -> &Arc<dyn AcmeDnsResolver> {
        &self.dns
    }

    /// An absolute URL from a path under the base.
    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// Whether a new account may register now.
    pub fn open(&self) -> bool {
        self.issuer.open()
    }

    /// Whether the issuer can sign now.
    pub async fn ready(&self) -> Result<(), AcmeError> {
        self.issuer.ready().await
    }

    /// One account by id: from the account file, or one the issuer knows.
    pub fn account(&self, id: &str) -> Option<Account> {
        self.accounts.get(id).or_else(|| {
            let jwk = self.issuer.known_account(id)?;
            (crate::jws::jwk_thumbprint(&jwk) == id).then(|| Account {
                id: id.to_owned(),
                jwk,
                contacts: Vec::new(),
                status: crate::account::AccountStatus::Valid,
            })
        })
    }

    /// The issuer, for the handlers that ask it directly.
    pub(crate) fn issuer(&self) -> &Arc<dyn Issuer> {
        &self.issuer
    }

    /// Register an account an external account binding admitted, while
    /// enrollment is otherwise closed: the issuer checks and spends the
    /// binding first.
    pub async fn register_bound_account(
        &self,
        jwk: crate::jws::Jwk,
        contacts: Vec<String>,
        kid: &str,
        mac_ok: &(dyn Fn(&[u8]) -> bool + Sync),
    ) -> Result<(Account, bool), AcmeError> {
        let id = crate::jws::jwk_thumbprint(&jwk);
        if let Some(existing) = self.account(&id) {
            // A known key gets its account back; no binding is spent.
            return Ok((existing, false));
        }
        self.issuer.bind(kid, &id, &jwk, mac_ok)?;
        let accounts = Arc::clone(&self.accounts);
        tokio::task::spawn_blocking(move || accounts.register(jwk, contacts))
            .await
            .map_err(|error| AcmeError::Internal(format!("account registration: {error}")))?
    }

    /// Register the account for `jwk`, or return the one it has. The account
    /// file is written before the account is visible.
    pub async fn register_account(
        &self,
        jwk: crate::jws::Jwk,
        contacts: Vec<String>,
    ) -> Result<(Account, bool), AcmeError> {
        if !self.issuer.open() {
            return Err(AcmeError::Closed);
        }
        let accounts = Arc::clone(&self.accounts);
        tokio::task::spawn_blocking(move || accounts.register(jwk, contacts))
            .await
            .map_err(|error| AcmeError::Internal(format!("account registration: {error}")))?
    }

    /// Whether an identifier is inside the zone. `*.<zone>` is.
    pub fn is_issuable(&self, identifier: &str) -> bool {
        challenge::is_in_zone(identifier, &self.zone)
    }

    /// The names of an order that the account may hold.
    pub async fn authorize_order_identifiers(
        &self,
        account_id: &str,
        identifiers: &[String],
    ) -> Result<Vec<String>, AcmeError> {
        self.issuer.authorize(account_id, identifiers).await
    }

    /// Sign one ready order: the request may name nothing outside the order,
    /// the issuer authorizes the names again, then signs them. Returns the
    /// certificate id attached to the order.
    pub(crate) async fn finalize_order_certificate(
        &self,
        order_id: &str,
        account_id: &str,
        csr_der: &[u8],
    ) -> Result<String, AcmeError> {
        let _one = self.finalizing.lock().await;
        let order = self
            .orders
            .get_order(order_id)
            .ok_or_else(|| AcmeError::NotFound(format!("ACME order '{order_id}'")))?;
        if order.account_id != account_id {
            return Err(AcmeError::Forbidden(
                "ACME order belongs to another account".into(),
            ));
        }
        if let Some(certificate_id) = order.certificate_id {
            return Ok(certificate_id);
        }
        if order.status != OrderStatus::Ready {
            return Err(AcmeError::Invalid(
                "ACME order is not ready for finalization".into(),
            ));
        }
        let ordered = order.authorized_names().to_vec();
        let csr_pem = csr::der_to_pem(csr_der);
        for name in csr::requested_names(&csr_pem)? {
            if !ordered.iter().any(|o| csr::names_match(o, &name)) {
                return Err(AcmeError::Invalid(format!(
                    "CSR requests unauthorized identifier '{name}' not in the order"
                )));
            }
        }
        // A challenge proves control of a name at one moment; the issuer's
        // authorization may have been withdrawn since the order was made.
        let names = self.issuer.authorize(account_id, &ordered).await?;
        let chain_pem = self.issuer.issue(account_id, &names, &csr_pem).await?;
        Ok(self.orders.record_certificate(order_id, chain_pem))
    }

    /// Revoke a certificate by the SHA-256 hex fingerprint of its DER.
    pub async fn revoke_by_fingerprint(&self, fingerprint: &str) -> Result<bool, AcmeError> {
        self.issuer.revoke(fingerprint).await
    }
}

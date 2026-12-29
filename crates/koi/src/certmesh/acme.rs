//! Embedded local ACME v2 (RFC 8555) server backed by the host's Certmesh
//! name-constrained `MachineWebAuthority`.
//!
//! Strictly operator/loopback-gated: external LAN callers cannot enroll accounts
//! or request certificates, and every issued leaf is bounded by the local
//! machine's `<machine>.<suffix>` domain constraint.

use super::{CertmeshNode, CredentialError};
use crate::kernel::persist::StateDir;
use crate::kernel::sync::MutexRecoverExt;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::Mutex;

const MAX_ACTIVE_NONCES: usize = 1024;
const MAX_ACCOUNTS: usize = 256;
const MAX_ORDERS: usize = 256;
const DEFAULT_ACME_CERT_DAYS: u32 = 2;
const SHORT_LIVED_ACME_CERT_DAYS: u32 = 1;
const MAX_ACME_CERT_DAYS: u32 = 2;
const STATE_FILE: &str = "acme_state.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AcmeAccount {
    alg: String,
    public_key_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AcmeOrder {
    account_id: String,
    identifiers: Vec<String>,
    validity_days: u32,
    status: String,
    cert_pem_chain: Option<String>,
    issued_at_unix: Option<i64>,
    expires_at_unix: Option<i64>,
    issued_roster_hash: Option<String>,
    // Derived at issuance and on journal load, including pre-2.2 journals.
    #[serde(skip)]
    renewal_id: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct AcmeState {
    #[serde(skip)]
    nonces: VecDeque<String>,
    accounts: BTreeMap<String, AcmeAccount>,
    orders: BTreeMap<String, AcmeOrder>,
}

/// RFC 9773 uses the authority key identifier and the DER INTEGER contents
/// (including a leading sign octet, if present), both unpadded base64url.
pub(crate) fn renewal_id(chain: &str) -> Option<String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use x509_parser::extensions::ParsedExtension;
    let der = CertificateDer::from_pem_slice(chain.as_bytes()).ok()?;
    let (_, leaf) = x509_parser::parse_x509_certificate(&der).ok()?;
    let aki = leaf
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(id) => id.key_identifier.as_ref(),
            _ => None,
        })?;
    Some(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(aki.0),
        URL_SAFE_NO_PAD.encode(leaf.raw_serial())
    ))
}

/// Bounded ACME journal with process-local, single-use nonces.
#[derive(Default)]
pub struct AcmeStore {
    inner: Mutex<AcmeState>,
    dir: Option<Arc<StateDir>>,
}

impl AcmeStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn open(dir: Arc<StateDir>) -> Result<Arc<Self>, CredentialError> {
        let (_, mut state) = dir
            .read_versioned::<AcmeState>(STATE_FILE, 1)?
            .unwrap_or_default();
        if state.accounts.len() > MAX_ACCOUNTS || state.orders.len() > MAX_ORDERS {
            return Err(CredentialError::Internal(
                "invalid ACME journal size".into(),
            ));
        }
        for order in state.orders.values_mut() {
            order.renewal_id = order.cert_pem_chain.as_deref().and_then(renewal_id);
        }
        Ok(Arc::new(Self {
            inner: Mutex::new(state),
            dir: Some(dir),
        }))
    }
    fn update(
        &self,
        change: impl FnOnce(&mut AcmeState) -> Result<(), CredentialError>,
    ) -> Result<(), CredentialError> {
        let mut current = self.inner.lock_or_recover();
        let mut candidate = current.clone();
        change(&mut candidate)?;
        if let Some(dir) = &self.dir {
            dir.write_versioned(STATE_FILE, 1, &candidate)?;
        }
        *current = candidate;
        Ok(())
    }
    pub fn issue_nonce(&self) -> String {
        let mut bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut bytes);
        let nonce = URL_SAFE_NO_PAD.encode(bytes);
        let mut guard = self.inner.lock_or_recover();
        if guard.nonces.len() >= MAX_ACTIVE_NONCES {
            guard.nonces.pop_front();
        }
        guard.nonces.push_back(nonce.clone());
        nonce
    }

    fn consume_nonce(&self, nonce: &str) -> bool {
        let mut guard = self.inner.lock_or_recover();
        if let Some(pos) = guard.nonces.iter().position(|n| n == nonce) {
            guard.nonces.remove(pos);
            true
        } else {
            false
        }
    }

    fn put_account(&self, id: String, account: AcmeAccount) -> Result<(), CredentialError> {
        self.update(|guard| {
            if !guard.accounts.contains_key(&id) && guard.accounts.len() >= MAX_ACCOUNTS {
                return Err(CredentialError::Busy("ACME account limit reached".into()));
            }
            guard.accounts.insert(id, account);
            Ok(())
        })
    }

    fn get_account(&self, id: &str) -> Option<AcmeAccount> {
        self.inner.lock_or_recover().accounts.get(id).cloned()
    }

    fn put_order(&self, id: String, order: AcmeOrder) -> Result<(), CredentialError> {
        self.update(|guard| {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            guard
                .orders
                .retain(|_, o| o.expires_at_unix.is_none_or(|until| until > now));
            if guard.orders.len() >= MAX_ORDERS {
                return Err(CredentialError::Busy("ACME order limit reached".into()));
            }
            guard.orders.insert(id, order);
            Ok(())
        })
    }

    fn get_order(&self, id: &str) -> Option<AcmeOrder> {
        self.inner.lock_or_recover().orders.get(id).cloned()
    }

    fn complete_order(
        &self,
        id: &str,
        pem_chain: String,
        issued_at_unix: i64,
        expires_at_unix: i64,
        roster_hash: Option<String>,
    ) -> Result<(), CredentialError> {
        self.update(|guard| {
            let order = guard
                .orders
                .get_mut(id)
                .ok_or_else(|| CredentialError::NotFound("unknown order".into()))?;
            order.status = "valid".to_owned();
            order.renewal_id = renewal_id(&pem_chain);
            order.cert_pem_chain = Some(pem_chain);
            order.issued_at_unix = Some(issued_at_unix);
            order.expires_at_unix = Some(expires_at_unix);
            order.issued_roster_hash = roster_hash;
            Ok(())
        })
    }
}

#[derive(Deserialize)]
pub(crate) struct JwsBody {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
struct JwsProtected {
    alg: String,
    nonce: String,
    #[serde(default)]
    jwk: Option<Jwk>,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Deserialize)]
struct NewOrderPayload {
    identifiers: Vec<OrderIdentifier>,
    #[serde(default)]
    profile: Option<String>,
}

#[derive(Deserialize)]
struct OrderIdentifier {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Deserialize)]
struct FinalizePayload {
    csr: String,
}

fn jwk_to_account(alg: &str, jwk: &Jwk) -> Result<(String, AcmeAccount), CredentialError> {
    let key_bytes = match (alg, jwk.kty.as_str(), jwk.crv.as_deref()) {
        ("ES256", "EC", Some("P-256")) => {
            let x = URL_SAFE_NO_PAD
                .decode(
                    jwk.x
                        .as_deref()
                        .ok_or_else(|| CredentialError::BadRequest("missing JWK x".into()))?,
                )
                .map_err(|_| CredentialError::BadRequest("invalid JWK x".into()))?;
            let y = URL_SAFE_NO_PAD
                .decode(
                    jwk.y
                        .as_deref()
                        .ok_or_else(|| CredentialError::BadRequest("missing JWK y".into()))?,
                )
                .map_err(|_| CredentialError::BadRequest("invalid JWK y".into()))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(CredentialError::BadRequest(
                    "EC P-256 JWK coordinates must be 32 bytes each".into(),
                ));
            }
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            uncompressed
        }
        ("EdDSA", "OKP", Some("Ed25519")) => {
            let x = URL_SAFE_NO_PAD
                .decode(
                    jwk.x
                        .as_deref()
                        .ok_or_else(|| CredentialError::BadRequest("missing JWK x".into()))?,
                )
                .map_err(|_| CredentialError::BadRequest("invalid JWK x".into()))?;
            if x.len() != 32 {
                return Err(CredentialError::BadRequest(
                    "Ed25519 JWK x coordinate must be 32 bytes".into(),
                ));
            }
            x
        }
        _ => {
            return Err(CredentialError::BadRequest(format!(
                "unsupported ACME JWS algorithm/key `{alg}` (`{}`)",
                jwk.kty
            )));
        }
    };

    let thumbprint = Sha256::digest(&key_bytes);
    let account_id = koi_roster::crypto::hex_encode(&thumbprint[..16]);
    Ok((
        account_id,
        AcmeAccount {
            alg: alg.to_owned(),
            public_key_bytes: key_bytes,
        },
    ))
}

fn verify_jws_signature(account: &AcmeAccount, jws: &JwsBody) -> Result<Vec<u8>, CredentialError> {
    let signing_input = format!("{}.{}", jws.protected, jws.payload);
    let sig = URL_SAFE_NO_PAD
        .decode(&jws.signature)
        .map_err(|_| CredentialError::BadRequest("invalid base64url JWS signature".into()))?;
    let verified = match account.alg.as_str() {
        "ES256" => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &account.public_key_bytes)
            .verify(signing_input.as_bytes(), &sig),
        "EdDSA" => UnparsedPublicKey::new(&ED25519, &account.public_key_bytes)
            .verify(signing_input.as_bytes(), &sig),
        _ => {
            return Err(CredentialError::BadRequest(
                "unsupported JWS algorithm".into(),
            ));
        }
    };
    verified
        .map_err(|_| CredentialError::Forbidden("ACME JWS signature verification failed".into()))?;
    URL_SAFE_NO_PAD
        .decode(&jws.payload)
        .map_err(|_| CredentialError::BadRequest("invalid base64url JWS payload".into()))
}

fn verify_and_decode_jws(
    store: &AcmeStore,
    jws: &JwsBody,
    require_jwk: bool,
) -> Result<(String, AcmeAccount, Vec<u8>), CredentialError> {
    let protected_bytes = URL_SAFE_NO_PAD.decode(&jws.protected).map_err(|_| {
        CredentialError::BadRequest("invalid base64url JWS protected header".into())
    })?;
    let protected: JwsProtected = serde_json::from_slice(&protected_bytes)
        .map_err(|e| CredentialError::BadRequest(format!("invalid JWS protected JSON: {e}")))?;

    if !store.consume_nonce(&protected.nonce) {
        return Err(CredentialError::BadRequest(
            "invalid or replayed ACME nonce".into(),
        ));
    }

    let (account_id, account) = if require_jwk {
        let jwk = protected.jwk.as_ref().ok_or_else(|| {
            CredentialError::BadRequest("new-account requires JWK in protected header".into())
        })?;
        jwk_to_account(&protected.alg, jwk)?
    } else {
        let kid = protected.kid.as_deref().ok_or_else(|| {
            CredentialError::BadRequest("ACME request requires kid in protected header".into())
        })?;
        let id = kid
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CredentialError::BadRequest("malformed ACME kid".into()))?
            .to_owned();
        let account = store
            .get_account(&id)
            .ok_or_else(|| CredentialError::Forbidden("unknown ACME account kid".into()))?;
        if account.alg != protected.alg {
            return Err(CredentialError::Forbidden(
                "JWS alg mismatch for ACME account".into(),
            ));
        }
        (id, account)
    };

    let payload = verify_jws_signature(&account, jws)?;
    Ok((account_id, account, payload))
}

impl AcmeStore {
    pub(crate) fn register(&self, jws: &JwsBody) -> Result<String, CredentialError> {
        let (account_id, account, _payload) = verify_and_decode_jws(self, jws, true)?;
        self.put_account(account_id.clone(), account)?;
        Ok(account_id)
    }
    pub(crate) fn new_order(
        &self,
        node: &CertmeshNode,
        jws: &JwsBody,
    ) -> Result<(String, Vec<String>), CredentialError> {
        let summary = node
            .space_summary()
            .ok_or_else(|| CredentialError::Unavailable("no active Certmesh space".into()))?;
        let allowed_domain = summary.web_authority_domain.ok_or_else(|| {
            CredentialError::Unavailable("machine web authority is not ready".into())
        })?;

        let (account_id, _account, payload) = verify_and_decode_jws(self, jws, false)?;
        let req: NewOrderPayload = serde_json::from_slice(&payload).map_err(|e| {
            CredentialError::BadRequest(format!("invalid ACME newOrder payload: {e}"))
        })?;
        if req.identifiers.is_empty() || req.identifiers.len() > 16 {
            return Err(CredentialError::BadRequest(
                "ACME order requires between 1 and 16 DNS identifiers".into(),
            ));
        }

        let mut names = Vec::with_capacity(req.identifiers.len());
        for ident in &req.identifiers {
            if !ident.kind.eq_ignore_ascii_case("dns") {
                return Err(CredentialError::BadRequest(format!(
                    "unsupported ACME identifier type `{}`",
                    ident.kind
                )));
            }
            let value = ident
                .value
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let base_value = value.strip_prefix("*.").unwrap_or(&value);
            if base_value != allowed_domain && !base_value.ends_with(&format!(".{allowed_domain}"))
            {
                return Err(CredentialError::Forbidden(format!(
                    "identifier `{value}` is outside machine authority domain `{allowed_domain}`"
                )));
            }
            names.push(value);
        }

        let validity_days = match req.profile.as_deref() {
            Some("shortlived" | "short-lived") => SHORT_LIVED_ACME_CERT_DAYS,
            _ => DEFAULT_ACME_CERT_DAYS,
        }
        .clamp(1, MAX_ACME_CERT_DAYS);

        let mut id_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut id_bytes);
        let order_id = koi_roster::crypto::hex_encode(&id_bytes);
        self.put_order(
            order_id.clone(),
            AcmeOrder {
                account_id,
                identifiers: names.clone(),
                validity_days,
                status: "ready".to_owned(),
                cert_pem_chain: None,
                issued_at_unix: None,
                expires_at_unix: Some(time::OffsetDateTime::now_utc().unix_timestamp() + 86_400),
                issued_roster_hash: None,
                renewal_id: None,
            },
        )?;

        Ok((order_id, names))
    }
    pub(crate) async fn finalize(
        &self,
        node: Arc<CertmeshNode>,
        order_id: &str,
        jws: &JwsBody,
    ) -> Result<Vec<String>, CredentialError> {
        let (account_id, _account, payload) = verify_and_decode_jws(self, jws, false)?;
        let order = self.get_order(order_id).ok_or_else(|| {
            CredentialError::NotFound(format!("ACME order `{order_id}` not found"))
        })?;
        if order.account_id != account_id {
            return Err(CredentialError::Forbidden(
                "ACME order belongs to another account".into(),
            ));
        }
        let req: FinalizePayload = serde_json::from_slice(&payload).map_err(|e| {
            CredentialError::BadRequest(format!("invalid ACME finalize payload: {e}"))
        })?;
        let csr_der = URL_SAFE_NO_PAD
            .decode(&req.csr)
            .map_err(|_| CredentialError::BadRequest("invalid base64url CSR".into()))?;
        let identifiers = order.identifiers.clone();
        let validity_days = order.validity_days;
        let roster_hash = node
            .space_summary()
            .map(|s| format!("{}:{}", s.suffix, s.local_machine_name));
        let leaf = tokio::task::spawn_blocking(move || {
            node.issue_member_leaf_from_csr(&csr_der, &identifiers, validity_days)
        })
        .await
        .map_err(|e| CredentialError::Internal(e.to_string()))??;

        let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
        let expires_unix = super::web::not_after(&leaf.cert_pem)
            .map_err(|e| CredentialError::Internal(e.to_string()))?
            .unix_timestamp();
        self.complete_order(
            order_id,
            leaf.full_chain_pem.clone(),
            now_unix,
            expires_unix,
            roster_hash,
        )?;
        Ok(order.identifiers)
    }
    pub(crate) fn chain(&self, order_id: &str) -> Result<String, CredentialError> {
        let order = self.get_order(order_id).ok_or_else(|| {
            CredentialError::NotFound(format!("ACME order `{order_id}` not found"))
        })?;
        let chain = order.cert_pem_chain.ok_or_else(|| {
            CredentialError::BadRequest("ACME order has not been finalized yet".into())
        })?;
        Ok(chain)
    }
    pub(crate) fn renewal_info(&self, cert_id: &str, node: Option<&CertmeshNode>) -> Value {
        let now = time::OffsetDateTime::now_utc();
        let now_unix = now.unix_timestamp();

        let current_identity = node
            .and_then(|n| n.space_summary())
            .map(|s| format!("{}:{}", s.suffix, s.local_machine_name));

        // Keep accepting the order IDs used by earlier local clients.
        let order = {
            let state = self.inner.lock_or_recover();
            state
                .orders
                .get(cert_id)
                .or_else(|| {
                    state
                        .orders
                        .values()
                        .find(|o| o.renewal_id.as_deref() == Some(cert_id))
                })
                .cloned()
        };
        let (start_unix, end_unix, reason) = match order {
            Some(order) if order.issued_at_unix.is_some() && order.expires_at_unix.is_some() => {
                let issued = order.issued_at_unix.unwrap_or(now_unix);
                let expires = order.expires_at_unix.unwrap_or(now_unix + 7 * 86_400);
                let drifted = order.issued_roster_hash.is_some()
                    && order.issued_roster_hash != current_identity;
                if drifted {
                    (
                        now_unix - 60,
                        now_unix + 300,
                        Some("Host Certmesh identity or authority changed; rotate immediately"),
                    )
                } else {
                    let lifetime = (expires - issued).max(3600);
                    let start = issued + (lifetime * 2) / 3;
                    let end = (start + (lifetime / 10).max(1800)).min(expires);
                    (start, end, None)
                }
            }
            _ => (now_unix + 4 * 86_400, now_unix + 5 * 86_400, None),
        };

        let fmt = &time::format_description::well_known::Rfc3339;
        let start_str = time::OffsetDateTime::from_unix_timestamp(start_unix)
            .unwrap_or(now)
            .format(fmt)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
        let end_str = time::OffsetDateTime::from_unix_timestamp(end_unix)
            .unwrap_or(now)
            .format(fmt)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

        let mut payload = json!({
            "suggestedWindow": {
                "start": start_str,
                "end": end_str
            }
        });
        if let Some(detail) = reason {
            payload["explanation"] = Value::String(detail.to_owned());
        }
        payload
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use rcgen::{CertificateParams, KeyPair as RcgenKeyPair, PKCS_ECDSA_P256_SHA256};

    #[test]
    fn acme_jws_es256_account_and_nonce_replay_protection() {
        let store = AcmeStore::new();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let pub_bytes = key.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);

        let nonce = store.issue_nonce();
        let protected = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "alg": "ES256",
                "nonce": nonce,
                "jwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]),
                    "y": URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]),
                }
            }))
            .unwrap(),
        );
        let payload = URL_SAFE_NO_PAD.encode(b"{\"termsOfServiceAgreed\":true}");
        let signing_input = format!("{protected}.{payload}");
        let sig = key.sign(&rng, signing_input.as_bytes()).unwrap();
        let jws = JwsBody {
            protected,
            payload,
            signature: URL_SAFE_NO_PAD.encode(sig.as_ref()),
        };

        let (account_id, account, decoded) = verify_and_decode_jws(&store, &jws, true).unwrap();
        assert_eq!(account_id.len(), 32);
        assert!(
            String::from_utf8(decoded)
                .unwrap()
                .contains("termsOfServiceAgreed")
        );
        store.put_account(account_id, account).unwrap();

        // Replaying the same JWS/nonce must fail immediately.
        assert!(verify_and_decode_jws(&store, &jws, true).is_err());

        // Verify CSR signing helper produces a valid SPIFFE-tagged leaf certificate.
        let bundle = crate::certmesh::web::WebRootBundle::generate("Lab", "internal").unwrap();
        let auth = crate::certmesh::web::issue_machine_authority(&bundle, "box-1", 1).unwrap();
        let leaf_kp = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr_params = CertificateParams::new(vec!["app.box-1.internal".to_owned()]).unwrap();
        let csr = csr_params.serialize_request(&leaf_kp).unwrap();
        let leaf = crate::certmesh::web::issue_leaf_cert_from_csr(
            &auth,
            csr.der().as_ref(),
            &["app.box-1.internal".to_owned()],
            DEFAULT_ACME_CERT_DAYS,
        )
        .unwrap();
        assert_eq!(
            crate::certmesh::web::not_after(&leaf.cert_pem).unwrap(),
            crate::certmesh::web::not_after(&auth.cert_pem).unwrap()
        );
        assert!(leaf.cert_pem.contains("BEGIN CERTIFICATE"));
        let der = crate::web_pki::certificate(&leaf.cert_pem).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        let san = parsed.subject_alternative_name().unwrap().unwrap();
        assert!(san.value.general_names.iter().any(|g| matches!(
            g,
            x509_parser::extensions::GeneralName::URI(u) if *u == "spiffe://internal/machine/box-1"
        )));
    }

    #[tokio::test]
    async fn acme_ari_returns_suggested_window_and_pulls_forward_on_identity_drift() {
        let store = AcmeStore::new();
        let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
        let order_id = "ord-shortlived-1".to_owned();
        store
            .put_order(
                order_id.clone(),
                AcmeOrder {
                    account_id: "acct-1".to_owned(),
                    identifiers: vec!["app.box-1.internal".to_owned()],
                    validity_days: SHORT_LIVED_ACME_CERT_DAYS,
                    status: "pending".to_owned(),
                    cert_pem_chain: None,
                    issued_at_unix: None,
                    expires_at_unix: None,
                    issued_roster_hash: None,
                    renewal_id: None,
                },
            )
            .unwrap();
        // Normal order with matching identity (None == None).
        store
            .complete_order(
                &order_id,
                "-----BEGIN CERTIFICATE-----\n".to_owned(),
                now_unix,
                now_unix + i64::from(SHORT_LIVED_ACME_CERT_DAYS) * 86_400,
                None,
            )
            .unwrap();
        let normal = store.renewal_info(&order_id, None);
        assert!(normal["suggestedWindow"]["start"].as_str().is_some());
        assert!(normal["suggestedWindow"]["end"].as_str().is_some());
        assert!(normal.get("explanation").is_none());

        // Simulate space identity drift after issuance -> ARI must pull window to now.
        let drift_id = "ord-drifted-2".to_owned();
        store
            .put_order(
                drift_id.clone(),
                AcmeOrder {
                    account_id: "acct-1".to_owned(),
                    identifiers: vec!["app.box-1.internal".to_owned()],
                    validity_days: DEFAULT_ACME_CERT_DAYS,
                    status: "pending".to_owned(),
                    cert_pem_chain: None,
                    issued_at_unix: None,
                    expires_at_unix: None,
                    issued_roster_hash: None,
                    renewal_id: None,
                },
            )
            .unwrap();
        store
            .complete_order(
                &drift_id,
                "-----BEGIN CERTIFICATE-----\n".to_owned(),
                now_unix,
                now_unix + i64::from(DEFAULT_ACME_CERT_DAYS) * 86_400,
                Some("old-space:box-1".to_owned()),
            )
            .unwrap();
        let drifted = store.renewal_info(&drift_id, None);
        assert!(
            drifted["explanation"]
                .as_str()
                .unwrap_or_default()
                .contains("rotate immediately")
        );
    }
}

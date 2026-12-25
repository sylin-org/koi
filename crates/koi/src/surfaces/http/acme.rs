//! Embedded local ACME v2 (RFC 8555) server backed by the host's Certmesh
//! name-constrained `MachineWebAuthority`.
//!
//! Strictly operator/loopback-gated: external LAN callers cannot enroll accounts
//! or request certificates, and every issued leaf is bounded by the local
//! machine's `<machine>.<suffix>` domain constraint.

use super::*;
use crate::kernel::sync::MutexRecoverExt;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

const MAX_ACTIVE_NONCES: usize = 1024;
const MAX_ACCOUNTS: usize = 256;
const MAX_ORDERS: usize = 256;
const DEFAULT_ACME_CERT_DAYS: u32 = 30;
const SHORT_LIVED_ACME_CERT_DAYS: u32 = 7;
const MAX_ACME_CERT_DAYS: u32 = 30;
const REPLAY_NONCE_HEADER: &str = "replay-nonce";

#[derive(Clone, Debug)]
struct AcmeAccount {
    alg: String,
    public_key_bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct AcmeOrder {
    account_id: String,
    identifiers: Vec<String>,
    validity_days: u32,
    status: String,
    cert_pem_chain: Option<String>,
    issued_at_unix: Option<i64>,
    expires_at_unix: Option<i64>,
    issued_roster_hash: Option<String>,
}

#[derive(Default)]
struct AcmeState {
    nonces: VecDeque<String>,
    accounts: BTreeMap<String, AcmeAccount>,
    orders: BTreeMap<String, AcmeOrder>,
}

/// Process-local, bounded in-memory ACME v2 state (nonces, registered accounts, orders).
#[derive(Default)]
pub struct AcmeStore {
    inner: Mutex<AcmeState>,
}

impl AcmeStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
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

    fn put_account(&self, id: String, account: AcmeAccount) -> Result<(), ApiError> {
        let mut guard = self.inner.lock_or_recover();
        if !guard.accounts.contains_key(&id) && guard.accounts.len() >= MAX_ACCOUNTS {
            return Err(ApiError::Busy("ACME account limit reached".into()));
        }
        guard.accounts.insert(id, account);
        Ok(())
    }

    fn get_account(&self, id: &str) -> Option<AcmeAccount> {
        self.inner.lock_or_recover().accounts.get(id).cloned()
    }

    fn put_order(&self, id: String, order: AcmeOrder) -> Result<(), ApiError> {
        let mut guard = self.inner.lock_or_recover();
        if guard.orders.len() >= MAX_ORDERS
            && let Some(oldest) = guard.orders.keys().next().cloned()
        {
            guard.orders.remove(&oldest);
        }
        guard.orders.insert(id, order);
        Ok(())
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
    ) {
        let mut guard = self.inner.lock_or_recover();
        if let Some(order) = guard.orders.get_mut(id) {
            order.status = "valid".to_owned();
            order.cert_pem_chain = Some(pem_chain);
            order.issued_at_unix = Some(issued_at_unix);
            order.expires_at_unix = Some(expires_at_unix);
            order.issued_roster_hash = roster_hash;
        }
    }
}

#[derive(Deserialize)]
pub(super) struct JwsBody {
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

fn jwk_to_account(alg: &str, jwk: &Jwk) -> Result<(String, AcmeAccount), ApiError> {
    let key_bytes = match (alg, jwk.kty.as_str(), jwk.crv.as_deref()) {
        ("ES256", "EC", Some("P-256")) => {
            let x = URL_SAFE_NO_PAD
                .decode(
                    jwk.x
                        .as_deref()
                        .ok_or_else(|| ApiError::BadRequest("missing JWK x".into()))?,
                )
                .map_err(|_| ApiError::BadRequest("invalid JWK x".into()))?;
            let y = URL_SAFE_NO_PAD
                .decode(
                    jwk.y
                        .as_deref()
                        .ok_or_else(|| ApiError::BadRequest("missing JWK y".into()))?,
                )
                .map_err(|_| ApiError::BadRequest("invalid JWK y".into()))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(ApiError::BadRequest(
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
                        .ok_or_else(|| ApiError::BadRequest("missing JWK x".into()))?,
                )
                .map_err(|_| ApiError::BadRequest("invalid JWK x".into()))?;
            if x.len() != 32 {
                return Err(ApiError::BadRequest(
                    "Ed25519 JWK x coordinate must be 32 bytes".into(),
                ));
            }
            x
        }
        _ => {
            return Err(ApiError::BadRequest(format!(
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

fn verify_jws_signature(account: &AcmeAccount, jws: &JwsBody) -> Result<Vec<u8>, ApiError> {
    let signing_input = format!("{}.{}", jws.protected, jws.payload);
    let sig = URL_SAFE_NO_PAD
        .decode(&jws.signature)
        .map_err(|_| ApiError::BadRequest("invalid base64url JWS signature".into()))?;
    let verified = match account.alg.as_str() {
        "ES256" => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &account.public_key_bytes)
            .verify(signing_input.as_bytes(), &sig),
        "EdDSA" => UnparsedPublicKey::new(&ED25519, &account.public_key_bytes)
            .verify(signing_input.as_bytes(), &sig),
        _ => return Err(ApiError::BadRequest("unsupported JWS algorithm".into())),
    };
    verified.map_err(|_| ApiError::Forbidden("ACME JWS signature verification failed".into()))?;
    URL_SAFE_NO_PAD
        .decode(&jws.payload)
        .map_err(|_| ApiError::BadRequest("invalid base64url JWS payload".into()))
}

fn verify_and_decode_jws(
    store: &AcmeStore,
    jws: &JwsBody,
    require_jwk: bool,
) -> Result<(String, AcmeAccount, Vec<u8>), ApiError> {
    let protected_bytes = URL_SAFE_NO_PAD
        .decode(&jws.protected)
        .map_err(|_| ApiError::BadRequest("invalid base64url JWS protected header".into()))?;
    let protected: JwsProtected = serde_json::from_slice(&protected_bytes)
        .map_err(|e| ApiError::BadRequest(format!("invalid JWS protected JSON: {e}")))?;

    if !store.consume_nonce(&protected.nonce) {
        return Err(ApiError::BadRequest(
            "invalid or replayed ACME nonce".into(),
        ));
    }

    let (account_id, account) = if require_jwk {
        let jwk = protected.jwk.as_ref().ok_or_else(|| {
            ApiError::BadRequest("new-account requires JWK in protected header".into())
        })?;
        jwk_to_account(&protected.alg, jwk)?
    } else {
        let kid = protected.kid.as_deref().ok_or_else(|| {
            ApiError::BadRequest("ACME request requires kid in protected header".into())
        })?;
        let id = kid
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::BadRequest("malformed ACME kid".into()))?
            .to_owned();
        let account = store
            .get_account(&id)
            .ok_or_else(|| ApiError::Forbidden("unknown ACME account kid".into()))?;
        if account.alg != protected.alg {
            return Err(ApiError::Forbidden(
                "JWS alg mismatch for ACME account".into(),
            ));
        }
        (id, account)
    };

    let payload = verify_jws_signature(&account, jws)?;
    Ok((account_id, account, payload))
}

fn base_url_from_headers(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:5641");
    format!("http://{host}/v1/acme")
}

fn with_nonce(mut resp: Response, nonce: &str) -> Response {
    if let Ok(val) = HeaderValue::from_str(nonce) {
        resp.headers_mut().insert(
            axum::http::header::HeaderName::from_static(REPLAY_NONCE_HEADER),
            val,
        );
    }
    resp
}

pub(super) async fn acme_directory(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    ensure_operator(&state)?;
    let base = base_url_from_headers(&headers);
    let nonce = state.acme.issue_nonce();
    let body = json!({
        "newNonce": format!("{base}/new-nonce"),
        "newAccount": format!("{base}/new-account"),
        "newOrder": format!("{base}/new-order"),
        "renewalInfo": format!("{base}/renewalInfo"),
        "meta": {
            "termsOfService": "local-certmesh",
            "externalAccountRequired": false,
            "profiles": {
                "classic": "30-day name-constrained machine leaf",
                "shortlived": "7-day short-lived automated leaf (CA/B SC-081 aligned)"
            }
        }
    });
    Ok(with_nonce(Json(body).into_response(), &nonce))
}

pub(super) async fn acme_new_nonce(State(state): State<HttpState>) -> Result<Response, ApiError> {
    ensure_operator(&state)?;
    let nonce = state.acme.issue_nonce();
    let resp = (
        StatusCode::NO_CONTENT,
        [(header::CACHE_CONTROL, "no-store")],
    )
        .into_response();
    Ok(with_nonce(resp, &nonce))
}

pub(super) async fn acme_new_account(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(jws): Json<JwsBody>,
) -> Result<Response, ApiError> {
    ensure_operator(&state)?;
    let (account_id, account, _payload) = verify_and_decode_jws(&state.acme, &jws, true)?;
    state.acme.put_account(account_id.clone(), account)?;
    let base = base_url_from_headers(&headers);
    let location = format!("{base}/account/{account_id}");
    let nonce = state.acme.issue_nonce();
    let mut resp = (
        StatusCode::CREATED,
        Json(json!({
            "status": "valid",
            "orders": format!("{base}/orders/{account_id}")
        })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&location) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    Ok(with_nonce(resp, &nonce))
}

pub(super) async fn acme_new_order(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(jws): Json<JwsBody>,
) -> Result<Response, ApiError> {
    ensure_operator(&state)?;
    let node = state
        .providers
        .certmesh_node
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("Certmesh is not active on this daemon".into()))?;
    let summary = node
        .space_summary()
        .ok_or_else(|| ApiError::Unavailable("no active Certmesh space".into()))?;
    let allowed_domain = summary
        .web_authority_domain
        .ok_or_else(|| ApiError::Unavailable("machine web authority is not ready".into()))?;

    let (account_id, _account, payload) = verify_and_decode_jws(&state.acme, &jws, false)?;
    let req: NewOrderPayload = serde_json::from_slice(&payload)
        .map_err(|e| ApiError::BadRequest(format!("invalid ACME newOrder payload: {e}")))?;
    if req.identifiers.is_empty() || req.identifiers.len() > 16 {
        return Err(ApiError::BadRequest(
            "ACME order requires between 1 and 16 DNS identifiers".into(),
        ));
    }

    let mut names = Vec::with_capacity(req.identifiers.len());
    for ident in &req.identifiers {
        if !ident.kind.eq_ignore_ascii_case("dns") {
            return Err(ApiError::BadRequest(format!(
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
        if base_value != allowed_domain && !base_value.ends_with(&format!(".{allowed_domain}")) {
            return Err(ApiError::Forbidden(format!(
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
    state.acme.put_order(
        order_id.clone(),
        AcmeOrder {
            account_id,
            identifiers: names.clone(),
            validity_days,
            status: "ready".to_owned(),
            cert_pem_chain: None,
            issued_at_unix: None,
            expires_at_unix: None,
            issued_roster_hash: None,
        },
    )?;

    let base = base_url_from_headers(&headers);
    let location = format!("{base}/order/{order_id}");
    let nonce = state.acme.issue_nonce();
    let ident_json: Vec<Value> = names
        .iter()
        .map(|n| json!({ "type": "dns", "value": n }))
        .collect();
    let mut resp = (
        StatusCode::CREATED,
        Json(json!({
            "status": "ready",
            "identifiers": ident_json,
            "authorizations": [],
            "finalize": format!("{base}/order/{order_id}/finalize")
        })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&location) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    Ok(with_nonce(resp, &nonce))
}

pub(super) async fn acme_finalize_order(
    State(state): State<HttpState>,
    Path(order_id): Path<String>,
    headers: HeaderMap,
    Json(jws): Json<JwsBody>,
) -> Result<Response, ApiError> {
    ensure_operator(&state)?;
    let node =
        Arc::clone(state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not active on this daemon".into())
        })?);
    let (account_id, _account, payload) = verify_and_decode_jws(&state.acme, &jws, false)?;
    let order = state
        .acme
        .get_order(&order_id)
        .ok_or_else(|| ApiError::NotFound(format!("ACME order `{order_id}` not found")))?;
    if order.account_id != account_id {
        return Err(ApiError::Forbidden(
            "ACME order belongs to another account".into(),
        ));
    }
    let req: FinalizePayload = serde_json::from_slice(&payload)
        .map_err(|e| ApiError::BadRequest(format!("invalid ACME finalize payload: {e}")))?;
    let csr_der = URL_SAFE_NO_PAD
        .decode(&req.csr)
        .map_err(|_| ApiError::BadRequest("invalid base64url CSR".into()))?;
    let identifiers = order.identifiers.clone();
    let validity_days = order.validity_days;
    let roster_hash = node
        .space_summary()
        .map(|s| format!("{}:{}", s.suffix, s.local_machine_name));
    let leaf = tokio::task::spawn_blocking(move || {
        node.issue_member_leaf_from_csr(&csr_der, &identifiers, validity_days)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))??;

    let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
    let expires_unix = now_unix + i64::from(validity_days) * 86_400;
    state.acme.complete_order(
        &order_id,
        leaf.full_chain_pem.clone(),
        now_unix,
        expires_unix,
        roster_hash,
    );
    let base = base_url_from_headers(&headers);
    let nonce = state.acme.issue_nonce();
    let ident_json: Vec<Value> = order
        .identifiers
        .iter()
        .map(|n| json!({ "type": "dns", "value": n }))
        .collect();
    let resp = Json(json!({
        "status": "valid",
        "identifiers": ident_json,
        "certificate": format!("{base}/cert/{order_id}")
    }))
    .into_response();
    Ok(with_nonce(resp, &nonce))
}

pub(super) async fn acme_download_cert(
    State(state): State<HttpState>,
    Path(order_id): Path<String>,
) -> Result<Response, ApiError> {
    ensure_operator(&state)?;
    let order = state
        .acme
        .get_order(&order_id)
        .ok_or_else(|| ApiError::NotFound(format!("ACME order `{order_id}` not found")))?;
    let chain = order
        .cert_pem_chain
        .ok_or_else(|| ApiError::BadRequest("ACME order has not been finalized yet".into()))?;
    let nonce = state.acme.issue_nonce();
    let resp = (
        [(header::CONTENT_TYPE, "application/pem-certificate-chain")],
        chain,
    )
        .into_response();
    Ok(with_nonce(resp, &nonce))
}

/// RFC 9773 ACME Renewal Information (ARI) endpoint (`GET /v1/acme/renewalInfo/{cert_id}`).
///
/// Suggests normal renewal at two-thirds of the certificate lifetime, and immediately
/// pulls the renewal window forward to *now* if the host's space identity rotated since
/// issuance so automated ACME clients re-enroll without manual intervention.
pub(super) async fn acme_renewal_info(
    State(state): State<HttpState>,
    Path(cert_id): Path<String>,
) -> Result<Response, ApiError> {
    ensure_operator(&state)?;
    let now = time::OffsetDateTime::now_utc();
    let now_unix = now.unix_timestamp();

    let current_identity = state
        .providers
        .certmesh_node
        .as_ref()
        .and_then(|n| n.space_summary())
        .map(|s| format!("{}:{}", s.suffix, s.local_machine_name));

    let (start_unix, end_unix, reason) = match state.acme.get_order(&cert_id) {
        Some(order) if order.issued_at_unix.is_some() && order.expires_at_unix.is_some() => {
            let issued = order.issued_at_unix.unwrap_or(now_unix);
            let expires = order.expires_at_unix.unwrap_or(now_unix + 7 * 86_400);
            let drifted =
                order.issued_roster_hash.is_some() && order.issued_roster_hash != current_identity;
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
    Ok((
        [
            (header::RETRY_AFTER, "21600"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(payload),
    )
        .into_response())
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
        let auth = crate::certmesh::web::issue_machine_authority(&bundle, "box-1", 30).unwrap();
        let leaf_kp = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr_params = CertificateParams::new(vec!["app.box-1.internal".to_owned()]).unwrap();
        let csr = csr_params.serialize_request(&leaf_kp).unwrap();
        let leaf = crate::certmesh::web::issue_leaf_cert_from_csr(
            &auth,
            csr.der().as_ref(),
            &["app.box-1.internal".to_owned()],
            30,
        )
        .unwrap();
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
        let kernel = crate::kernel::Kernel::new();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let state = HttpState {
            kernel,
            providers: HttpProviders::default(),
            default_caller: CallerContext::local_operator(),
            shutdown: rx,
            token_required: false,
            acme: AcmeStore::new(),
            ssh_ca: ssh_ca::SshCaState::new(),
            jwt_svid: identity::JwtSvidState::new(),
        };

        let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
        let order_id = "ord-shortlived-1".to_owned();
        state
            .acme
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
                },
            )
            .unwrap();
        // Normal order with matching identity (None == None).
        state.acme.complete_order(
            &order_id,
            "-----BEGIN CERTIFICATE-----\n".to_owned(),
            now_unix,
            now_unix + i64::from(SHORT_LIVED_ACME_CERT_DAYS) * 86_400,
            None,
        );

        let resp = acme_renewal_info(State(state.clone()), Path(order_id.clone()))
            .await
            .unwrap();
        assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "21600");
        let body = axum::body::to_bytes(resp.into_body(), 65_536)
            .await
            .unwrap();
        let normal: Value = serde_json::from_slice(&body).unwrap();
        assert!(normal["suggestedWindow"]["start"].as_str().is_some());
        assert!(normal["suggestedWindow"]["end"].as_str().is_some());
        assert!(normal.get("explanation").is_none());

        // Simulate space identity drift after issuance -> ARI must pull window to now.
        let drift_id = "ord-drifted-2".to_owned();
        state
            .acme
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
                },
            )
            .unwrap();
        state.acme.complete_order(
            &drift_id,
            "-----BEGIN CERTIFICATE-----\n".to_owned(),
            now_unix,
            now_unix + i64::from(DEFAULT_ACME_CERT_DAYS) * 86_400,
            Some("old-space:box-1".to_owned()),
        );

        let drift_resp = acme_renewal_info(State(state), Path(drift_id))
            .await
            .unwrap();
        let drift_body = axum::body::to_bytes(drift_resp.into_body(), 65_536)
            .await
            .unwrap();
        let drifted: Value = serde_json::from_slice(&drift_body).unwrap();
        assert!(
            drifted["explanation"]
                .as_str()
                .unwrap_or_default()
                .contains("rotate immediately")
        );
    }
}

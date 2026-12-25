//! SPIFFE JWT-SVID issuance and standard JWKS publication
//! (`GET /.well-known/jwks.json`, `GET /v1/identity/jwks`, `POST /v1/identity/jwt-svid`).
//!
//! Uses `ES256` (ECDSA P-256 SHA-256 via `aws-lc-rs`) so any standard JWT library
//! (Python, Go, Node.js, Rust, Envoy, Nginx) can verify Koi workload and machine
//! SPIFFE identities (`spiffe://<suffix>/machine/<machine>`) without custom IPC.

use super::*;
use crate::kernel::sync::MutexRecoverExt;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::Mutex;

const DEFAULT_JWT_TTL_SECS: u64 = 300;
const MIN_JWT_TTL_SECS: u64 = 30;
const MAX_JWT_TTL_SECS: u64 = 900;
const MAX_AUDIENCES: usize = 8;

struct Es256Signer {
    key: EcdsaKeyPair,
    kid: String,
    x_b64: String,
    y_b64: String,
}

impl Es256Signer {
    fn generate() -> Result<Self, ApiError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| ApiError::Internal("ES256 key generation failed".into()))?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .map_err(|_| ApiError::Internal("ES256 key parse failed".into()))?;
        let pub_bytes = key.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            return Err(ApiError::Internal(
                "unexpected P-256 public key format".into(),
            ));
        }
        let x_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        // RFC 7638 JWK thumbprint (canonical key order: crv, kty, x, y).
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
        let digest = Sha256::digest(canonical.as_bytes());
        let kid = URL_SAFE_NO_PAD.encode(&digest[..16]);
        Ok(Self {
            key,
            kid,
            x_b64,
            y_b64,
        })
    }

    fn jwk_json(&self) -> Value {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": self.kid,
            "x": self.x_b64,
            "y": self.y_b64,
        })
    }

    fn sign_compact(&self, claims: &Value) -> Result<String, ApiError> {
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": self.kid,
        });
        let header_bytes =
            serde_json::to_vec(&header).map_err(|e| ApiError::Internal(e.to_string()))?;
        let claims_bytes =
            serde_json::to_vec(claims).map_err(|e| ApiError::Internal(e.to_string()))?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_bytes),
            URL_SAFE_NO_PAD.encode(claims_bytes)
        );
        let rng = SystemRandom::new();
        let sig = self
            .key
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| ApiError::Internal("ES256 JWT signing failed".into()))?;
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(sig.as_ref())
        ))
    }
}

/// Process-local lazy ES256 signer for SPIFFE JWT-SVIDs and JWKS publication.
#[derive(Default)]
pub struct JwtSvidState {
    signer: Mutex<Option<Es256Signer>>,
}

impl JwtSvidState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn with_signer<T>(
        &self,
        f: impl FnOnce(&Es256Signer) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let mut guard = self.signer.lock_or_recover();
        if guard.is_none() {
            *guard = Some(Es256Signer::generate()?);
        }
        let signer = guard
            .as_ref()
            .ok_or_else(|| ApiError::Internal("JWT signer unavailable".into()))?;
        f(signer)
    }
}

#[derive(Deserialize)]
pub(super) struct IssueJwtSvidRequest {
    audience: Vec<String>,
    #[serde(default)]
    workload: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

pub(super) async fn jwks(State(state): State<HttpState>) -> Result<Response, ApiError> {
    let key = state.jwt_svid.with_signer(|s| Ok(s.jwk_json()))?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "keys": [key] })),
    )
        .into_response())
}

pub(super) async fn issue_jwt_svid(
    State(state): State<HttpState>,
    Json(req): Json<IssueJwtSvidRequest>,
) -> Result<Response, ApiError> {
    if !matches!(state.default_caller.role, Role::Operator | Role::Workload) {
        return Err(ApiError::Forbidden(
            "SPIFFE JWT-SVID issuance requires Operator or Workload role".into(),
        ));
    }
    if req.audience.is_empty() || req.audience.len() > MAX_AUDIENCES {
        return Err(ApiError::BadRequest(format!(
            "audience must contain between 1 and {MAX_AUDIENCES} non-empty entries"
        )));
    }
    let audiences: Vec<String> = req
        .audience
        .into_iter()
        .map(|a| a.trim().to_owned())
        .collect();
    if audiences.iter().any(|a| a.is_empty() || a.len() > 256) {
        return Err(ApiError::BadRequest(
            "audience entries must be non-empty and at most 256 characters".into(),
        ));
    }

    let summary = state
        .providers
        .certmesh_node
        .as_ref()
        .and_then(|n| n.space_summary());
    let suffix = summary
        .as_ref()
        .map(|s| s.suffix.clone())
        .unwrap_or_else(|| "internal".to_owned());
    let raw_machine = summary
        .as_ref()
        .map(|s| s.local_machine_name.clone())
        .unwrap_or_else(crate::platform::detect_local_hostname);
    let machine = koi_wire::sanitize_dns_label(&raw_machine);
    if machine.is_empty() {
        return Err(ApiError::Internal(
            "unable to determine machine label".into(),
        ));
    }
    let machine_key_id = state
        .providers
        .certmesh_node
        .as_ref()
        .map(|n| n.local_key_id().0);

    let sub = if let Some(wl) = req
        .workload
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let clean = koi_wire::sanitize_dns_label(wl);
        if clean.is_empty() {
            return Err(ApiError::BadRequest("invalid workload label".into()));
        }
        format!("spiffe://{suffix}/machine/{machine}/workload/{clean}")
    } else {
        format!("spiffe://{suffix}/machine/{machine}")
    };

    let ttl = req
        .ttl_secs
        .unwrap_or(DEFAULT_JWT_TTL_SECS)
        .clamp(MIN_JWT_TTL_SECS, MAX_JWT_TTL_SECS);
    let iat = time::OffsetDateTime::now_utc().unix_timestamp();
    let exp = iat + ttl as i64;
    let mut jti_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut jti_bytes);
    let jti = URL_SAFE_NO_PAD.encode(jti_bytes);
    let iss = format!("https://koi.{machine}.{suffix}");

    let mut claims = json!({
        "sub": sub,
        "iss": iss,
        "aud": audiences,
        "iat": iat,
        "exp": exp,
        "jti": jti,
    });
    if let Some(kid) = machine_key_id {
        claims["koi_machine_key_id"] = Value::String(kid);
    }

    let (token, kid) = state
        .jwt_svid
        .with_signer(|s| Ok((s.sign_compact(&claims)?, s.kid.clone())))?;

    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "token": token,
            "spiffe_id": claims["sub"],
            "issuer": claims["iss"],
            "kid": kid,
            "expires_at": exp,
            "ttl_secs": ttl,
        })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::Kernel;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    #[tokio::test]
    async fn spiffe_jwt_svid_verifies_against_published_jwks_and_enforces_bounds() {
        let kernel = Kernel::new();
        let (_tx, rx) = watch::channel(false);
        let state = HttpState {
            kernel,
            providers: HttpProviders::default(),
            default_caller: CallerContext::local_operator(),
            shutdown: rx,
            token_required: false,
            acme: acme::AcmeStore::new(),
            ssh_ca: ssh_ca::SshCaState::new(),
            jwt_svid: JwtSvidState::new(),
        };

        // Empty audience must be rejected.
        let bad = issue_jwt_svid(
            State(state.clone()),
            Json(IssueJwtSvidRequest {
                audience: vec![],
                workload: None,
                ttl_secs: None,
            }),
        )
        .await;
        assert!(bad.is_err());

        // Mint a JWT-SVID with excessive TTL -> clamped to 900s.
        let resp = issue_jwt_svid(
            State(state.clone()),
            Json(IssueJwtSvidRequest {
                audience: vec!["https://api.internal".to_owned()],
                workload: Some("grafana".to_owned()),
                ttl_secs: Some(99_999),
            }),
        )
        .await
        .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 65_536)
            .await
            .unwrap();
        let issued: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(issued["ttl_secs"], MAX_JWT_TTL_SECS);
        assert!(
            issued["spiffe_id"]
                .as_str()
                .unwrap()
                .ends_with("/workload/grafana")
        );

        // Fetch JWKS and cryptographically verify the compact JWS ES256 signature.
        let jwks_resp = jwks(State(state)).await.unwrap();
        let jwks_bytes = axum::body::to_bytes(jwks_resp.into_body(), 65_536)
            .await
            .unwrap();
        let jwks_val: Value = serde_json::from_slice(&jwks_bytes).unwrap();
        let jwk = &jwks_val["keys"][0];
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["alg"], "ES256");
        assert_eq!(jwk["kid"], issued["kid"]);

        let x = URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap();
        let y = URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap();
        let mut pub_uncompressed = Vec::with_capacity(65);
        pub_uncompressed.push(0x04);
        pub_uncompressed.extend_from_slice(&x);
        pub_uncompressed.extend_from_slice(&y);

        let token = issued["token"].as_str().unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pub_uncompressed)
            .verify(signing_input.as_bytes(), &sig)
            .expect("JWKS must verify minted ES256 SPIFFE JWT-SVID");
    }
}

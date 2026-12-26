//! SPIFFE JWT-SVID issuance and standard JWKS publication
//! (`GET /.well-known/jwks.json`, `GET /v1/identity/jwks`, `POST /v1/identity/jwt-svid`).
//!
//! Uses `ES256` (ECDSA P-256 SHA-256 via `aws-lc-rs`) so any standard JWT library
//! (Python, Go, Node.js, Rust, Envoy, Nginx) can verify Koi workload and machine
//! SPIFFE identities (`spiffe://<suffix>/machine/<machine>`) without custom IPC.

use super::CredentialError;
use crate::kernel::sync::MutexRecoverExt;
use crate::kernel::{
    grant::{CallerContext, Role},
    persist::StateDir,
};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng as _;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::Mutex;
use zeroize::Zeroizing;

const DEFAULT_JWT_TTL_SECS: u64 = 300;
const MIN_JWT_TTL_SECS: u64 = 30;
pub(crate) const MAX_JWT_TTL_SECS: u64 = 900;
const MAX_AUDIENCES: usize = 8;

struct Es256Signer {
    key: EcdsaKeyPair,
    kid: String,
    x_b64: String,
    y_b64: String,
}

impl Es256Signer {
    fn parse(pkcs8: &[u8]) -> Result<Self, CredentialError> {
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
            .map_err(|_| CredentialError::Internal("ES256 key parse failed".into()))?;
        let pub_bytes = key.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            return Err(CredentialError::Internal(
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

    fn sign_compact(&self, claims: &Value) -> Result<String, CredentialError> {
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": self.kid,
        });
        let header_bytes =
            serde_json::to_vec(&header).map_err(|e| CredentialError::Internal(e.to_string()))?;
        let claims_bytes =
            serde_json::to_vec(claims).map_err(|e| CredentialError::Internal(e.to_string()))?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_bytes),
            URL_SAFE_NO_PAD.encode(claims_bytes)
        );
        let rng = SystemRandom::new();
        let sig = self
            .key
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| CredentialError::Internal("ES256 JWT signing failed".into()))?;
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(sig.as_ref())
        ))
    }
}

const KEY_FILE: &str = "jwt_svid.json";

#[derive(serde::Serialize, Deserialize)]
struct KeyRecord {
    pkcs8: Zeroizing<String>,
    previous: Option<(i64, Value)>,
}
struct KeySet {
    active: Es256Signer,
    previous: Option<(i64, Value)>,
}
#[derive(Default)]
pub struct JwtSvidState {
    keys: Mutex<Option<KeySet>>,
    dir: Option<Arc<StateDir>>,
}

impl JwtSvidState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn open(dir: Arc<StateDir>) -> Result<Arc<Self>, CredentialError> {
        let service = Self {
            dir: Some(dir.clone()),
            ..Default::default()
        };
        let keys = match dir.read_private::<KeyRecord>(KEY_FILE)? {
            Some((migrate, record)) => {
                let der =
                    Zeroizing::new(URL_SAFE_NO_PAD.decode(&*record.pkcs8).map_err(|_| {
                        CredentialError::Internal("invalid JWT key encoding".into())
                    })?);
                let active = Es256Signer::parse(&der)?;
                if migrate {
                    dir.write_private(KEY_FILE, 1, &record)?;
                }
                KeySet {
                    active,
                    previous: record.previous,
                }
            }
            None => service.generate(None)?,
        };
        *service.keys.lock_or_recover() = Some(keys);
        Ok(Arc::new(service))
    }

    fn generate(&self, previous: Option<(i64, Value)>) -> Result<KeySet, CredentialError> {
        let der =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| CredentialError::Internal("ES256 key generation failed".into()))?;
        let active = Es256Signer::parse(der.as_ref())?;
        if let Some(dir) = &self.dir {
            let record = KeyRecord {
                pkcs8: Zeroizing::new(URL_SAFE_NO_PAD.encode(der.as_ref())),
                previous: previous.clone(),
            };
            dir.write_private(KEY_FILE, 1, &record)?;
        }
        Ok(KeySet { active, previous })
    }

    /// Retain the previous public key for the maximum token lifetime and clock skew.
    pub fn rotate(&self) -> Result<(), CredentialError> {
        let mut guard = self.keys.lock_or_recover();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if guard
            .as_ref()
            .and_then(|k| k.previous.as_ref())
            .is_some_and(|(until, _)| *until > now)
        {
            return Err(CredentialError::Busy(
                "previous JWT key still required".into(),
            ));
        }
        let previous = guard
            .as_ref()
            .map(|k| (now + MAX_JWT_TTL_SECS as i64 + 60, k.active.jwk_json()));
        *guard = Some(self.generate(previous)?);
        Ok(())
    }
    fn with_keys<T>(
        &self,
        f: impl FnOnce(&KeySet) -> Result<T, CredentialError>,
    ) -> Result<T, CredentialError> {
        let mut guard = self.keys.lock_or_recover();
        if guard.is_none() {
            *guard = Some(self.generate(None)?);
        }
        f(guard
            .as_ref()
            .ok_or_else(|| CredentialError::Internal("JWT signer unavailable".into()))?)
    }
    pub fn active_jwk(&self) -> Result<Value, CredentialError> {
        self.with_keys(|k| Ok(k.active.jwk_json()))
    }
    pub fn jwks(&self) -> Result<Value, CredentialError> {
        self.with_keys(|k| {
            let mut keys = vec![k.active.jwk_json()];
            if let Some((until, jwk)) = &k.previous
                && *until > time::OffsetDateTime::now_utc().unix_timestamp()
            {
                keys.push(jwk.clone());
            }
            Ok(json!({"keys":keys}))
        })
    }
}
#[derive(Deserialize)]
pub(crate) struct IssueJwtSvidRequest {
    pub(crate) audience: Vec<String>,
    #[serde(default)]
    pub(crate) workload: Option<String>,
    #[serde(default)]
    pub(crate) ttl_secs: Option<u64>,
}

impl JwtSvidState {
    pub(crate) fn issue(
        &self,
        caller: &CallerContext,
        req: IssueJwtSvidRequest,
        suffix: &str,
        raw_machine: &str,
        machine_key_id: Option<String>,
    ) -> Result<Value, CredentialError> {
        if caller.role == Role::Workload {
            let permitted = caller
                .allowed_owner_prefix
                .as_deref()
                .zip(req.workload.as_deref())
                .is_some_and(|(prefix, wl)| {
                    caller.can_mutate_owner(wl)
                        && (wl == prefix
                            || wl
                                .strip_prefix(prefix)
                                .is_some_and(|tail| tail.starts_with(':')))
                });
            if !permitted {
                return Err(CredentialError::Forbidden(
                    "workload identity outside grant".into(),
                ));
            }
        }
        if !matches!(caller.role, Role::Operator | Role::Workload) {
            return Err(CredentialError::Forbidden(
                "SPIFFE JWT-SVID issuance requires Operator or Workload role".into(),
            ));
        }
        if req.audience.is_empty() || req.audience.len() > MAX_AUDIENCES {
            return Err(CredentialError::BadRequest(format!(
                "audience must contain between 1 and {MAX_AUDIENCES} non-empty entries"
            )));
        }
        let audiences: Vec<String> = req
            .audience
            .into_iter()
            .map(|a| a.trim().to_owned())
            .collect();
        if audiences.iter().any(|a| a.is_empty() || a.len() > 256) {
            return Err(CredentialError::BadRequest(
                "audience entries must be non-empty and at most 256 characters".into(),
            ));
        }

        let machine = koi_wire::sanitize_dns_label(raw_machine);
        if machine.is_empty() {
            return Err(CredentialError::Internal(
                "unable to determine machine label".into(),
            ));
        }
        let sub = if let Some(wl) = req
            .workload
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            // Preserve component boundaries so distinct grants cannot alias through normalization.
            let clean = if wl
                .split(':')
                .all(|part| !part.is_empty() && koi_wire::sanitize_dns_label(part) == part)
            {
                wl.replace(':', "/")
            } else if caller.role == Role::Operator {
                koi_wire::sanitize_dns_label(wl)
            } else {
                return Err(CredentialError::BadRequest(
                    "workload components must be canonical DNS labels".into(),
                ));
            };
            if clean.is_empty() {
                return Err(CredentialError::BadRequest("invalid workload label".into()));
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

        let (token, kid) = self
            .with_keys(|keys| Ok((keys.active.sign_compact(&claims)?, keys.active.kid.clone())))?;
        Ok(json!({
                    "token": token,
                    "spiffe_id": claims["sub"],
                    "issuer": claims["iss"],
                    "kid": kid,
                    "expires_at": exp,
                    "ttl_secs": ttl,
        }))
    }
}

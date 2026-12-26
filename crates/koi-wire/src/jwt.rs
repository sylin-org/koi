//! Verify JWT-SVIDs against an explicitly configured issuer and key endpoint.
//! Never derive the JWKS location from token contents.
use crate::{ClientError, KoiClient, member::valid_key_id, sanitize_dns_label};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::Deserialize;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSvid {
    pub sub: String,
    pub iss: String,
    pub machine: String,
    pub workload: Option<String>,
    pub machine_key_id: Option<String>,
    pub exp: u64,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    crit: Option<Vec<String>>,
}
#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Key>,
}
#[derive(Deserialize)]
struct Key {
    kid: String,
    kty: String,
    crv: String,
    alg: String,
    x: String,
    y: String,
    #[serde(rename = "use")]
    usage: Option<String>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}
#[derive(Deserialize)]
struct Claims {
    sub: String,
    iss: String,
    aud: Audience,
    exp: u64,
    nbf: Option<u64>,
    koi_machine_key_id: Option<String>,
}
fn invalid() -> ClientError {
    ClientError::Decode("invalid JWT-SVID or verification key".into())
}
fn decode(value: &str) -> Result<Vec<u8>, ClientError> {
    B64.decode(value).map_err(|_| invalid())
}
fn parse<T: serde::de::DeserializeOwned>(value: &[u8]) -> Result<T, ClientError> {
    serde_json::from_slice(value).map_err(|_| invalid())
}
impl Jwks {
    fn lookup(&self, kid: &str) -> Result<Option<[u8; 65]>, ClientError> {
        let mut matching = self.keys.iter().filter(|k| k.kid == kid);
        let Some(key) = matching.next() else {
            return Ok(None);
        };
        if matching.next().is_some()
            || key.kty != "EC"
            || key.crv != "P-256"
            || key.alg != "ES256"
            || key.usage.as_deref().is_some_and(|u| u != "sig")
        {
            return Err(invalid());
        }
        let (x, y) = (decode(&key.x)?, decode(&key.y)?);
        if x.len() != 32 || y.len() != 32 {
            return Err(invalid());
        }
        let mut point = [4; 65];
        point[1..33].copy_from_slice(&x);
        point[33..].copy_from_slice(&y);
        Ok(Some(point))
    }
}
pub struct Verifier {
    client: KoiClient,
    issuer: String,
    keys: Mutex<Option<(Instant, Jwks)>>,
}
impl Verifier {
    /// Use the local daemon or a CA-pinned HTTPS client. The issuer must
    /// match the canonical https://koi.<machine>.<suffix> identity.
    pub fn new(client: KoiClient, issuer: impl Into<String>) -> Self {
        Self {
            client,
            issuer: issuer.into(),
            keys: Mutex::new(None),
        }
    }
    async fn key(&self, kid: &str) -> Result<[u8; 65], ClientError> {
        if !self.client.trusted_key_transport() {
            return Err(invalid());
        }
        let mut cache = self.keys.lock().await;
        if let Some((at, keys)) = &*cache
            && at.elapsed() < Duration::from_secs(300)
        {
            if let Some(key) = keys.lookup(kid)? {
                return Ok(key);
            }
            // Bound refresh traffic for unknown key IDs.
            if at.elapsed() < Duration::from_secs(1) {
                return Err(invalid());
            }
        }
        let bytes = self
            .client
            .request_bytes("GET", "/.well-known/jwks.json", None, None)
            .await?;
        let keys: Jwks = parse(&bytes)?;
        let key = keys.lookup(kid)?;
        *cache = Some((Instant::now(), keys));
        key.ok_or_else(invalid)
    }
    pub async fn verify(&self, token: &str, audience: &str) -> Result<VerifiedSvid, ClientError> {
        if token.len() > 32768 || audience.trim().is_empty() {
            return Err(invalid());
        }
        let (signed, sig) = token.rsplit_once('.').ok_or_else(invalid)?;
        let (header, payload) = signed.split_once('.').ok_or_else(invalid)?;
        let h: Header = parse(&decode(header)?)?;
        if h.alg != "ES256" || h.kid.is_empty() || h.crit.is_some() || payload.contains('.') {
            return Err(invalid());
        }
        let key = self.key(&h.kid).await?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key)
            .verify(signed.as_bytes(), &decode(sig)?)
            .map_err(|_| invalid())?;
        let c: Claims = parse(&decode(payload)?)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_secs();
        let intended = match c.aud {
            Audience::One(a) => a == audience,
            Audience::Many(a) => a.iter().any(|a| a == audience),
        };
        if !intended
            || c.iss != self.issuer
            || c.exp.saturating_add(30) <= now
            || c.nbf.is_some_and(|t| t > now + 30 || t >= c.exp)
            || c.koi_machine_key_id
                .as_deref()
                .is_some_and(|k| !valid_key_id(k))
        {
            return Err(invalid());
        }
        let (suffix, path) = c
            .sub
            .strip_prefix("spiffe://")
            .and_then(|v| v.split_once("/machine/"))
            .ok_or_else(invalid)?;
        let label = |s: &str| !s.is_empty() && sanitize_dns_label(s) == s;
        let (machine, workload) = if let Some((host, parts)) = path.split_once("/workload/") {
            if !parts.split('/').all(label) {
                return Err(invalid());
            }
            (host, Some(parts.replace('/', ":")))
        } else {
            (path, None)
        };
        if !label(machine)
            || !suffix.split('.').all(label)
            || c.iss != format!("https://koi.{machine}.{suffix}")
        {
            return Err(invalid());
        }
        Ok(VerifiedSvid {
            machine: machine.into(),
            workload,
            sub: c.sub,
            iss: c.iss,
            machine_key_id: c.koi_machine_key_id,
            exp: c.exp,
        })
    }
}

//! A daemon-scoped bearer, deliberately independent of user or peer identities.
use crate::kernel::persist::{StateDir, atomic_write_bytes};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{io, net::SocketAddr, path::Path};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(super) struct Token(Zeroizing<String>);

fn file_name(addr: SocketAddr) -> String {
    format!("operator-{}.token", addr.to_string().replace(':', "-"))
}

impl Token {
    // Rotate after binding. A stale file cannot unlock a replacement daemon.
    pub(super) fn issue(dir: &StateDir, addr: SocketAddr) -> io::Result<Self> {
        let bytes = Zeroizing::new(rand::random::<[u8; 32]>());
        let secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice()));
        atomic_write_bytes(&dir.path(&file_name(addr)), secret.as_bytes())
            .map_err(io::Error::other)?;
        Ok(Self(secret))
    }

    pub(super) fn matches(&self, value: &str) -> bool {
        self.0.as_bytes().ct_eq(value.as_bytes()).into()
    }
}

pub(crate) fn local_endpoint(url: &str) -> Option<SocketAddr> {
    let base = url.trim_end_matches('/');
    let addr = base.strip_prefix("http://")?.parse::<SocketAddr>().ok()?;
    (addr.ip().is_loopback() && base == format!("http://{addr}")).then_some(addr)
}

pub(crate) fn read_local(dir: &Path, url: &str) -> io::Result<Option<String>> {
    let Some(addr) = local_endpoint(url) else {
        return Ok(None);
    };
    let path = dir.join(file_name(addr));
    let meta = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "operator token must be private",
            ));
        }
    }
    if !meta.is_file() || meta.len() != 43 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid operator token file",
        ));
    }
    let token = std::fs::read_to_string(path)?;
    if URL_SAFE_NO_PAD.decode(&token).is_ok_and(|b| b.len() == 32) {
        Ok(Some(token))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid operator token",
        ))
    }
}

use super::{ApiError, HttpState, Json, State, Value, ensure_operator, json};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TokenRequest {
    owner_prefix: String,
    #[serde(default)]
    message_purposes: Vec<String>,
    network_scope: Option<String>,
    expires_at_ms: Option<u64>,
}

pub(super) async fn create(
    State(state): State<HttpState>,
    Json(req): Json<TokenRequest>,
) -> Result<Json<Value>, ApiError> {
    ensure_operator(&state)?;
    let kernel = state.kernel;
    let (grant, secret) = tokio::task::spawn_blocking(move || {
        kernel.workload_tokens.create(
            req.owner_prefix,
            req.network_scope,
            req.expires_at_ms,
            kernel.now_ms(),
            req.message_purposes,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))??;
    let mut response = json!(grant);
    response["token"] = json!(&*secret);
    Ok(Json(response))
}

pub(super) async fn list(State(state): State<HttpState>) -> Result<Json<Value>, ApiError> {
    ensure_operator(&state)?;
    Ok(Json(json!({"tokens":state.kernel.workload_tokens.list()})))
}

pub(super) async fn revoke(
    State(state): State<HttpState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Json<Value>, ApiError> {
    ensure_operator(&state)?;
    if !tokio::task::spawn_blocking(move || state.kernel.workload_tokens.revoke(&id))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))??
    {
        return Err(ApiError::NotFound("unknown workload token".into()));
    }
    Ok(Json(json!({"revoked":true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_never_forwards_an_operator_secret_to_another_authority() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path()).unwrap();
        let addr = "127.0.0.1:5641".parse().unwrap();
        let issued = Token::issue(&dir, addr).unwrap();
        assert!(
            issued.matches(
                &read_local(tmp.path(), "http://127.0.0.1:5641/")
                    .unwrap()
                    .unwrap()
            )
        );
        for url in [
            "http://127.0.0.1:1234",
            "http://localhost:5641",
            "http://127.0.0.1:5641@other",
            "http://127.0.0.1:5641/path",
            "http://192.0.2.1:5641",
        ] {
            assert!(read_local(tmp.path(), url).unwrap().is_none());
        }
    }
}

use super::*;
use crate::certmesh::identity::IssueJwtSvidRequest;
pub(crate) use crate::certmesh::identity::JwtSvidState;

pub(super) async fn jwks(State(state): State<HttpState>) -> Result<Response, ApiError> {
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(state.jwt_svid.jwks()?),
    )
        .into_response())
}

pub(super) fn local_identity(state: &HttpState) -> (String, String) {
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
    (suffix, raw_machine)
}
pub(super) async fn issue_jwt_svid(
    State(state): State<HttpState>,
    Json(req): Json<IssueJwtSvidRequest>,
) -> Result<Response, ApiError> {
    let (suffix, machine) = local_identity(&state);
    let machine_key_id = state
        .providers
        .certmesh_node
        .as_ref()
        .map(|n| n.local_key_id().0);

    let issued = state.jwt_svid.issue(
        &state.default_caller,
        req,
        &suffix,
        &machine,
        machine_key_id,
    )?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(issued)).into_response())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certmesh::identity::MAX_JWT_TTL_SECS;
    use crate::kernel::Kernel;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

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

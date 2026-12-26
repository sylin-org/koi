use super::*;
pub(crate) use crate::certmesh::acme::AcmeStore;
use crate::certmesh::acme::JwsBody;
const REPLAY_NONCE_HEADER: &str = "replay-nonce";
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
    let account_id = state.acme.register(&jws)?;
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
    let (order_id, names) = state.acme.new_order(node, &jws)?;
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
    let names = state.acme.finalize(node, &order_id, &jws).await?;
    let base = base_url_from_headers(&headers);
    let nonce = state.acme.issue_nonce();
    let ident_json: Vec<Value> = names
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
    let chain = state.acme.chain(&order_id)?;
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
    let payload = state
        .acme
        .renewal_info(&cert_id, state.providers.certmesh_node.as_deref());
    Ok((
        [
            (header::RETRY_AFTER, "21600"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(payload),
    )
        .into_response())
}

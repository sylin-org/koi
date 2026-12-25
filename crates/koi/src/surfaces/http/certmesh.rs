use super::*;

#[derive(serde::Deserialize)]
pub(super) struct CreateSpace {
    #[serde(flatten)]
    request: FoundSpaceRequest,
    /// Caller attestation after the local spot check or saving the recovery card.
    #[serde(default)]
    recovery_sheet_verified: bool,
}

pub(super) async fn ceremony<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    static PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    let permit = PERMITS
        .try_acquire()
        .map_err(|_| ApiError::Unavailable("ceremony busy".into()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
}

pub(super) async fn certmesh_create(
    State(state): State<HttpState>,
    Json(req): Json<CreateSpace>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.found_with_confirmation(
                req.request,
                req.recovery_sheet_verified,
            )?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.found_with_confirmation(
            req.request,
            req.recovery_sheet_verified,
        )?))
    })
    .await
}

pub(super) async fn certmesh_invite(
    State(state): State<HttpState>,
    Json(req): Json<InviteRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.open_invite(req.keeper_hints)?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.open_invite(req)?))
    })
    .await
}

pub(super) async fn certmesh_join(
    State(state): State<HttpState>,
    Json(req): Json<JoinSpaceRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    if let Some(node) = &state.providers.certmesh_node {
        return Ok(Json(node.join_and_knock(req).await?));
    }

    ceremony(move || {
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.join_space(req)?))
    })
    .await
}

pub(super) async fn certmesh_knock(
    State(state): State<HttpState>,
    Json(req): Json<JoinRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.receive_knock(req)?))
    })
    .await
}

pub(super) async fn certmesh_admit(
    State(state): State<HttpState>,
    Json(SignedRequest {
        request: req,
        approval,
    }): Json<SignedRequest<AdmitBatchRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.admit_batch_approved(req, approval)?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.admit_batch_approved(req, approval)?))
    })
    .await
}

#[derive(serde::Deserialize)]
pub(super) struct SyncPeerRequest {
    peer_addr: SocketAddr,
}

pub(super) async fn certmesh_sync(
    State(state): State<HttpState>,
    Json(req): Json<SyncPeerRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh peer transport is not enabled".into())
        })?;
    let outcome = node.sync_with_peer(req.peer_addr).await?;
    Ok(Json(json!({ "outcome": format!("{outcome:?}") })))
}

pub(super) async fn certmesh_web_root(
    State(state): State<HttpState>,
) -> Result<Response, ApiError> {
    // Public Web Root CA certificate PEM (no private key) — safe to download
    // from both the Operator UI and the read-only Pond so phones and browsers
    // can trust `<machine>.<suffix>` HTTPS endpoints.
    let node = state
        .providers
        .certmesh_node
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("no Certmesh web root is active".into()))?;
    let pem = node
        .web_root_pem()
        .ok_or_else(|| ApiError::Unavailable("no Certmesh web root is active".into()))?;
    let suffix = node
        .space_summary()
        .map(|s| s.suffix)
        .unwrap_or_else(|| "internal".to_owned());
    let disp = format!("attachment; filename=\"koi-{suffix}.crt\"");
    let mut resp = ([(header::CONTENT_TYPE, "application/x-x509-ca-cert")], pem).into_response();
    if let Ok(val) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

pub(super) async fn certmesh_apple_profile(
    State(state): State<HttpState>,
) -> Result<Response, ApiError> {
    let node = state
        .providers
        .certmesh_node
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("no Certmesh web root is active".into()))?;
    let space = node
        .space_summary()
        .ok_or_else(|| ApiError::Unavailable("no active Certmesh space".into()))?;
    let pem = node
        .web_root_pem()
        .ok_or_else(|| ApiError::Unavailable("no Certmesh web root is active".into()))?;
    let info = state
        .providers
        .https_pond
        .as_ref()
        .map(|h| h.info())
        .unwrap_or_default();
    let doh_url = info
        .https_urls
        .first()
        .map(|u| format!("{}/dns-query", u.trim_end_matches('/')));
    let xml = render_apple_mobileconfig_with_doh(
        &space.space_name,
        &space.suffix,
        &pem,
        doh_url.as_deref(),
        info.lan_ip.as_deref(),
    )
    .map_err(ApiError::BadRequest)?;
    let disp = format!("attachment; filename=\"koi-{}.mobileconfig\"", space.suffix);
    let mut resp = (
        [(header::CONTENT_TYPE, "application/x-apple-aspen-config")],
        xml,
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

pub(super) async fn certmesh_onboarding_qr(
    State(state): State<HttpState>,
) -> Result<impl IntoResponse, ApiError> {
    let info = if let Some(https_pond) = &state.providers.https_pond {
        https_pond.info()
    } else {
        let mut fallback = HttpsInfoResponse::default();
        if let Some(node) = &state.providers.certmesh_node
            && let Some(space) = node.space_summary()
        {
            fallback.space_name = Some(space.space_name);
            fallback.suffix = Some(space.suffix);
            fallback.machine_name = Some(space.local_machine_name);
            fallback.web_root_available = space.has_web_root;
        }
        fallback
    };
    let payload = build_onboarding_qr(&info).map_err(ApiError::Unavailable)?;
    Ok(Json(payload))
}

pub(super) async fn certmesh_eligible(
    State(state): State<HttpState>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let eligible = match (&state.providers.https_pond, &state.providers.certmesh_node) {
        (Some(https), Some(node)) => https.eligible_machines(&state.kernel, node),
        _ => Vec::new(),
    };
    let incoming_invites = state
        .providers
        .certmesh_node
        .as_ref()
        .map(|n| n.incoming_invites())
        .unwrap_or_default();
    let https_info = state
        .providers
        .https_pond
        .as_ref()
        .map(|h| h.info())
        .unwrap_or_default();
    Ok(Json(json!({
        "eligible": eligible,
        "incoming_invites": incoming_invites,
        "network_posture": https_info.network_posture,
        "onboarding_mode": https_info.onboarding_mode,
    })))
}

#[derive(serde::Deserialize)]
pub(super) struct InviteFleetRequest {
    targets: Vec<SocketAddr>,
    #[serde(default)]
    keeper_hints: Vec<String>,
}

pub(super) async fn certmesh_invite_fleet(
    State(state): State<HttpState>,
    Json(req): Json<InviteFleetRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let report = node
        .invite_and_admit_fleet(req.targets, req.keeper_hints)
        .await?;
    Ok(Json(report))
}

#[derive(serde::Deserialize)]
pub(super) struct IncomingInviteAction {
    offer_id: String,
}

pub(super) async fn certmesh_accept_incoming_invite(
    State(state): State<HttpState>,
    Json(req): Json<IncomingInviteAction>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let res = node.accept_incoming_invite(&req.offer_id).await?;
    Ok(Json(res))
}

pub(super) async fn certmesh_ignore_incoming_invite(
    State(state): State<HttpState>,
    Json(req): Json<IncomingInviteAction>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let removed = node.ignore_incoming_invite(&req.offer_id);
    Ok(Json(json!({ "removed": removed })))
}

pub(super) async fn certmesh_crl_pem(State(state): State<HttpState>) -> Result<Response, ApiError> {
    let node = Arc::clone(
        state
            .providers
            .certmesh_node
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable("no Certmesh authority is active".into()))?,
    );
    let crl = ceremony(move || Ok(node.signed_crl()?)).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-pem-file"),
            (header::CACHE_CONTROL, "max-age=300"),
        ],
        crl.pem,
    )
        .into_response())
}

pub(super) async fn certmesh_crl_der(State(state): State<HttpState>) -> Result<Response, ApiError> {
    let node = Arc::clone(
        state
            .providers
            .certmesh_node
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable("no Certmesh authority is active".into()))?,
    );
    let crl = ceremony(move || Ok(node.signed_crl()?)).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/pkix-crl"),
            (header::CACHE_CONTROL, "max-age=300"),
        ],
        crl.der,
    )
        .into_response())
}

pub(super) async fn certmesh_ocsp_status(
    State(state): State<HttpState>,
    Path(serial): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let node = state
        .providers
        .certmesh_node
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("no Certmesh authority is active".into()))?;
    let status = node.ocsp_status(&serial)?;
    Ok(Json(status))
}

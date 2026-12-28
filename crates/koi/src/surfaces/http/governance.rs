use super::*;

pub(super) async fn certmesh_governance(
    State(state): State<HttpState>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(node.governance_status()))
    })
    .await
}

#[derive(serde::Deserialize)]
pub(super) struct SetDutiesRequest {
    machine_key_id: String,
    keeper: bool,
    lan_names: Option<bool>,
}

pub(super) async fn certmesh_set_duties(
    State(state): State<HttpState>,
    Json(SignedRequest {
        request: req,
        approval,
    }): Json<SignedRequest<SetDutiesRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let res = match req.lan_names {
            Some(names) => {
                node.member_duties_approved(&req.machine_key_id, req.keeper, names, approval)?
            }
            None => node.duties_approved(&req.machine_key_id, req.keeper, approval)?,
        };
        Ok(Json(res))
    })
    .await
}

#[derive(serde::Deserialize)]
pub(super) struct DelegateOperatorRequest {
    machine_key_id: String,
    #[serde(default)]
    target_addr: Option<SocketAddr>,
}

pub(super) async fn certmesh_delegate_operator(
    State(state): State<HttpState>,
    Json(SignedRequest {
        request: req,
        approval,
    }): Json<SignedRequest<DelegateOperatorRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let res = node
        .delegate_approved(&req.machine_key_id, req.target_addr, approval)
        .await?;
    Ok(Json(res))
}

#[derive(serde::Deserialize)]
pub(super) struct ReclaimOperatorRequest {
    #[serde(default)]
    target_addr: Option<SocketAddr>,
}

pub(super) async fn certmesh_reclaim_operator(
    State(state): State<HttpState>,
    Json(req): Json<ReclaimOperatorRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let node =
        state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
    let res = node.reclaim_operator(req.target_addr).await?;
    Ok(Json(res))
}

#[derive(serde::Deserialize)]
pub(super) struct RecoveryCardRequest {
    #[serde(default)]
    words: Option<Vec<String>>,
    #[serde(default)]
    passphrase: Option<String>,
    #[serde(default)]
    space_name: Option<String>,
    #[serde(default)]
    suffix: Option<String>,
}

pub(super) async fn certmesh_recovery_card(
    State(state): State<HttpState>,
    Json(req): Json<RecoveryCardRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let sheet = crate::certmesh::service::founding_sheet(req.words, false)?;

        let words: Vec<String> = sheet.words().iter().map(|w| (*w).to_owned()).collect();
        let space_name = req
            .space_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "home".to_owned());
        let suffix = req
            .suffix
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "internal".to_owned());

        let passphrase = req.passphrase.map(zeroize::Zeroizing::new);
        let (token, encrypted) = match passphrase
            .as_ref()
            .map(|pass| pass.trim())
            .filter(|p| !p.is_empty())
        {
            Some(pass) => (
                zeroize::Zeroizing::new(
                    koi_roster::encode_encrypted_recovery_token(&sheet, pass)
                        .map_err(|e| ApiError::BadRequest(e.to_string()))?,
                ),
                true,
            ),
            None => (koi_roster::encode_plain_recovery_token(&sheet), false),
        };

        let qr_svg = render_qr_svg(&token).map_err(ApiError::BadRequest)?;
        let card_svg = render_recovery_card_svg(&space_name, &suffix, &token, encrypted)
            .map_err(ApiError::BadRequest)?;

        Ok(Json(json!({
            "words": words,
            "token": token,
            "encrypted": encrypted,
            "qr_svg": qr_svg,
            "card_svg": card_svg,
        })))
    })
    .await
}

pub(super) async fn certmesh_recover(
    State(state): State<HttpState>,
    Json(req): Json<RecoverSpaceRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let res = node.recover_space(req)?;
        Ok(Json(res))
    })
    .await
}

pub(super) async fn certmesh_trust_network(
    State(state): State<HttpState>,
    Json(_): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let https = state
            .providers
            .https_pond
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable("HTTPS coordinator is not enabled".into()))?;
        let info = https.info();
        let Some(fp) = info.network_posture.fingerprint else {
            return Err(ApiError::BadRequest(
                "no gateway fingerprint detected on the current network".into(),
            ));
        };
        node.trust_network_fingerprint(fp.clone())?;
        https.poke();
        Ok(Json(json!({ "trusted_fingerprint": fp })))
    })
    .await
}

pub(super) async fn certmesh_remove_preview(
    State(state): State<HttpState>,
    Path(key_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.preview_removal(&key_id)?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.preview_removal(&key_id)?))
    })
    .await
}

pub(super) async fn certmesh_remove(
    State(state): State<HttpState>,
    Json(SignedRequest {
        request: req,
        approval,
    }): Json<SignedRequest<RemoveMemberRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            return Ok(Json(node.remove_member_approved(req, approval)?));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.remove_member_approved(req, approval)?))
    })
    .await
}

pub(super) async fn certmesh_rename(
    State(state): State<HttpState>,
    Json(SignedRequest {
        request: req,
        approval,
    }): Json<SignedRequest<RenameMemberRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        if let Some(node) = &state.providers.certmesh_node {
            let res = node.rename_member_approved(req, approval)?;
            if let Some(https) = &state.providers.https_pond {
                https.poke();
            }
            return Ok(Json(res));
        }
        let cm = state.providers.certmesh.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        Ok(Json(cm.rename_member_approved(req, approval)?))
    })
    .await
}

#[derive(serde::Deserialize)]
pub(super) struct PendingRenameKeyPayload {
    machine_key_id: String,
}

pub(super) async fn certmesh_approve_rename(
    State(state): State<HttpState>,
    Json(SignedRequest {
        request: req,
        approval,
    }): Json<SignedRequest<PendingRenameKeyPayload>>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let res = node.approve_pending_rename_approved(&req.machine_key_id, approval)?;
        if let Some(https) = &state.providers.https_pond {
            https.poke();
        }
        Ok(Json(res))
    })
    .await
}

pub(super) async fn certmesh_dismiss_rename(
    State(state): State<HttpState>,
    Json(req): Json<PendingRenameKeyPayload>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    ceremony(move || {
        let node = state.providers.certmesh_node.as_ref().ok_or_else(|| {
            ApiError::Unavailable("Certmesh is not enabled on this daemon".into())
        })?;
        let dismissed = node.dismiss_pending_rename(&req.machine_key_id);
        Ok(Json(json!({ "dismissed": dismissed })))
    })
    .await
}

use crate::certmesh::node::approval::{Approval, Change};

#[derive(serde::Deserialize)]
pub(super) struct SignedRequest<T> {
    #[serde(flatten)]
    pub(super) request: T,
    #[serde(flatten)]
    pub(super) approval: Approval,
}

#[derive(serde::Deserialize)]
pub(super) struct Code {
    otp: zeroize::Zeroizing<String>,
}

fn approval_node(state: &HttpState) -> Result<Arc<CertmeshNode>, ApiError> {
    ensure_operator(state)?;
    state
        .providers
        .certmesh_node
        .clone()
        .ok_or_else(|| ApiError::Unavailable("Certmesh is not enabled on this daemon".into()))
}

pub(super) async fn totp_begin(
    State(state): State<HttpState>,
    Json(_): Json<serde_json::Map<String, serde_json::Value>>,
) -> Result<impl IntoResponse, ApiError> {
    let node = approval_node(&state)?;
    ceremony(move || {
        let (secret, uri) = node.begin_totp()?;
        let svg = render_qr_svg(&uri).map_err(ApiError::Internal)?;
        Ok(Json(
            json!({"secret":secret.as_str(),"uri":uri.as_str(),"qr_svg":svg}),
        ))
    })
    .await
}

pub(super) async fn totp_confirm(
    State(state): State<HttpState>,
    Json(code): Json<Code>,
) -> Result<impl IntoResponse, ApiError> {
    let node = approval_node(&state)?;
    ceremony(move || {
        node.confirm_totp(&code.otp)?;
        Ok(Json(json!({"totp_enabled":true})))
    })
    .await
}

pub(super) async fn totp_disable(
    State(state): State<HttpState>,
    Json(code): Json<Code>,
) -> Result<impl IntoResponse, ApiError> {
    let node = approval_node(&state)?;
    ceremony(move || {
        node.disable_totp(&code.otp)?;
        Ok(Json(json!({"totp_enabled":false})))
    })
    .await
}

pub(super) async fn totp_preview(
    State(state): State<HttpState>,
    Json(change): Json<Change>,
) -> Result<impl IntoResponse, ApiError> {
    let node = approval_node(&state)?;
    ceremony(move || Ok(Json(node.preview_approval(&change)?))).await
}

#[derive(serde::Deserialize)]
pub(super) struct VerifySshSigRequest {
    public_key: String,
    signature: String,
    roster_hash: String,
    proposal_hash: String,
}

/// Verifies a hardware-backed OpenSSH `SSHSIG` v1 co-signature (`ssh-ed25519` or
/// FIDO2 `sk-ssh-ed25519@openssh.com` with User Presence required) over
/// `<roster_hash>:<proposal_hash>` in namespace `koi-operator-approval-v1`.
pub(super) async fn approval_verify_sshsig(
    State(state): State<HttpState>,
    Json(req): Json<VerifySshSigRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let key = koi_roster::parse_approver_public_key(&req.public_key)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let payload = format!("{}:{}", req.roster_hash, req.proposal_hash);
    let verified = koi_roster::verify_sshsig(
        &req.signature,
        payload.as_bytes(),
        &key,
        koi_roster::SSHSIG_APPROVAL_NAMESPACE,
    )
    .map_err(|e| ApiError::Forbidden(e.to_string()))?;
    Ok(Json(json!({
        "verified": true,
        "algorithm": verified.algorithm,
        "namespace": verified.namespace,
        "fido_flags": verified.fido_flags,
        "fido_counter": verified.fido_counter,
    })))
}

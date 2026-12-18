//! The provisional local surface under `/v1/certmesh` (brief B2).
//!
//! Provisional under STACK-0001 D7: no consumer may take it for a contract.
//! Status and verified peers stay. `prepare` (Phase 3) previews a change
//! and signs nothing. Founding and approval are not here: a token cannot
//! authorize a mesh change, so they are reached only through the local
//! authority socket (`crate::authority`), and so is joining (Phase 4).
//! `pin` and `offer` still give a daemon a mesh's pin and roster, as Gate 2
//! did: the Gate 2 daemon tests (`crates/koi/tests/certmesh_daemons.rs`)
//! build their rosters by hand with a test operator key and need them.
//! Status carries the join window, the waiting list a keeper holds and,
//! while a machine asks to join, its phrase and fingerprint; all read-only.
//! Phase 5 adds three reads: the attention list, the keepers with the
//! suggestions for the duty, and the grants this machine made. A removal's
//! preview is `prepare` with `remove`. Granting, and asking a member for an
//! operation, are only on the local authority socket. Phase 6 adds one
//! read, what recovery would rest on here: the checkpoint, the members that
//! lack it, the recovery-level keys, the kept rosters and the standby.
//! Recovery itself, replacing the words, changing who may approve and
//! leaving are only on the local authority socket.
//! Phase 7 adds two reads: the web branch's state on this machine, and the
//! revocation list the held roster carries (DER). Where the branch writes
//! its files is set only on the local authority socket.
//! Phase 8 adds one read: the guests the held roster lists, with their
//! routes, the guest issuer and its role name, and the LAN-names holders a
//! gateway forwards the suffix to. Adding guests, bindings and signing are
//! only on the local authority socket.
//! The serving layer requires the daemon token on every method of this
//! prefix, reads included.

use std::sync::Arc;

use axum::{
    Router,
    extract::Extension,
    response::{IntoResponse, Json, Response},
    routing::{get, post},
};
use koi_common::error::ErrorCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    attention::{AttentionItem, Suggestion},
    grants::Grant,
    runtime::{
        Admit, AdmitWaiting, CertmeshRuntime, CertmeshStatus, ChangeRequest, DutiesStatus,
        DutyChange, Expect, GuestChange, JoiningStatus, KeeperStatus, LinkStatus, OfferAnswer,
        PeerStatus, Protection, RecoveryKeyStatus, RecoveryStatus, RoleChange, Verify,
        WaitingStatus, WindowChange, WindowStatus,
    },
    web::branch::WebStatus,
};

/// The sentence every provisional operation and the tag carry.
pub const PROVISIONAL: &str = "Provisional (STACK-0001 D7): this surface may change or go \
     away without notice and is not a contract.";

pub mod paths {
    pub const PREFIX: &str = "/v1/certmesh";
    pub const STATUS: &str = "/v1/certmesh/status";
    pub const PEERS: &str = "/v1/certmesh/peers";
    pub const PIN: &str = "/v1/certmesh/pin";
    pub const OFFER: &str = "/v1/certmesh/offer";
    pub const PREPARE: &str = "/v1/certmesh/prepare";
    pub const ATTENTION: &str = "/v1/certmesh/attention";
    pub const DUTIES: &str = "/v1/certmesh/duties";
    pub const GRANTS: &str = "/v1/certmesh/grants";
    pub const RECOVERY: &str = "/v1/certmesh/recovery";
    pub const WEB: &str = "/v1/certmesh/web";
    pub const WEB_REVOCATIONS: &str = "/v1/certmesh/web/revocations";
    pub const GUESTS: &str = "/v1/certmesh/guests";

    /// Strip the mount prefix for an axum router nested at [`PREFIX`].
    pub fn rel(full: &str) -> &str {
        full.strip_prefix(PREFIX).unwrap_or(full)
    }
}

/// Gives a machine its mesh's pin and addresses with no key yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PinRequest {
    /// The pin: the hash of the mesh's first roster, 64 hex digits.
    pub pin: String,
    /// Addresses (`ip:port`) to call until they show a key.
    #[serde(default)]
    pub hints: Vec<String>,
}

/// A hand-built proof and stamps, in base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OfferRequest {
    /// The frames that prove the roster, the pinned first roster first.
    pub proof: Vec<String>,
    #[serde(default)]
    pub stamps: Vec<String>,
}

/// The verified peers: the Joined links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PeersResponse {
    pub peers: Vec<PeerStatus>,
}

/// Everything on this machine that wants a decision. Empty means healthy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AttentionResponse {
    pub attention: Vec<AttentionItem>,
}

/// What this machine lets members do here, and the operations it can grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GrantsResponse {
    pub grants: Vec<Grant>,
    pub operations: Vec<String>,
}

pub fn routes(runtime: Arc<CertmeshRuntime>) -> Router {
    use paths::rel;
    Router::new()
        .route(rel(paths::STATUS), get(status_handler))
        .route(rel(paths::PEERS), get(peers_handler))
        .route(rel(paths::PIN), post(pin_handler))
        .route(rel(paths::OFFER), post(offer_handler))
        .route(rel(paths::PREPARE), post(prepare_handler))
        .route(rel(paths::ATTENTION), get(attention_handler))
        .route(rel(paths::DUTIES), get(duties_handler))
        .route(rel(paths::GRANTS), get(grants_handler))
        .route(rel(paths::RECOVERY), get(recovery_handler))
        .route(rel(paths::WEB), get(web_handler))
        .route(rel(paths::WEB_REVOCATIONS), get(revocations_handler))
        .route(rel(paths::GUESTS), get(guests_handler))
        .layer(Extension(runtime))
}

#[utoipa::path(get, path = "/status", tag = "certmesh",
    summary = "This machine's Certmesh state (provisional)",
    description = "The machine state and its reason, the roster's number and epoch, and each \
        link's state, presence and answered bits. Provisional (STACK-0001 D7): not a contract.",
    responses((status = 200, body = CertmeshStatus)))]
async fn status_handler(
    Extension(runtime): Extension<Arc<CertmeshRuntime>>,
) -> Json<CertmeshStatus> {
    Json(runtime.status())
}

#[utoipa::path(get, path = "/peers", tag = "certmesh",
    summary = "The verified peers (provisional)",
    description = "The peers whose link is Joined. Each change is also sent on /v1/events as \
        certmesh.peers_changed. Provisional (STACK-0001 D7): not a contract.",
    responses((status = 200, body = PeersResponse)))]
async fn peers_handler(Extension(runtime): Extension<Arc<CertmeshRuntime>>) -> Json<PeersResponse> {
    Json(PeersResponse {
        peers: runtime.verified(),
    })
}

#[utoipa::path(post, path = "/pin", tag = "certmesh",
    summary = "Give this machine its mesh's pin (provisional)",
    description = "Opens the machine and its peer port with the pin, and calls the given \
        addresses until they show a key. A machine joins with `koi certmesh join` instead; \
        this stays for the hand-built Gate 2 tests. Provisional (STACK-0001 D7): not a \
        contract.",
    request_body = PinRequest,
    responses((status = 200, body = CertmeshStatus)))]
async fn pin_handler(
    Extension(runtime): Extension<Arc<CertmeshRuntime>>,
    Json(request): Json<PinRequest>,
) -> Response {
    match runtime.give_pin(&request.pin, &request.hints).await {
        Ok(status) => Json(status).into_response(),
        Err(error) => {
            koi_common::http::error_response(ErrorCode::InvalidPayload, error.to_string())
        }
    }
}

#[utoipa::path(post, path = "/offer", tag = "certmesh",
    summary = "Offer a hand-built roster (provisional)",
    description = "Offers a proof and stamps exactly as a member would. A roster is accepted on \
        its signatures alone. Founding, approval and joining deliver rosters instead; this \
        stays for the hand-built Gate 2 tests. Provisional (STACK-0001 D7): not a contract.",
    request_body = OfferRequest,
    responses((status = 200, body = OfferAnswer)))]
async fn offer_handler(
    Extension(runtime): Extension<Arc<CertmeshRuntime>>,
    Json(request): Json<OfferRequest>,
) -> Response {
    match runtime.offer(&request.proof, &request.stamps).await {
        Ok(answer) => Json(answer).into_response(),
        Err(error) => {
            koi_common::http::error_response(ErrorCode::InvalidPayload, error.to_string())
        }
    }
}

#[utoipa::path(post, path = "/prepare", tag = "certmesh",
    summary = "Preview a roster change (provisional)",
    description = "Builds the next roster with the asked change and returns its preview: the \
        changes, the confirmations an approval needs and the bytes a security key would sign. \
        A join window is opened or closed the same way, and the requests a keeper holds are \
        reviewed as one batch: each with its evidence, or held back with the reason. \
        Signs nothing. No call on this surface, or through MCP, approves a change: approval \
        is only on the local authority socket, as Koi's account or an administrator, with \
        `koi certmesh approve`. Provisional (STACK-0001 D7): not a contract.",
    request_body = ChangeRequest,
    responses((status = 200, body = serde_json::Value)))]
async fn prepare_handler(
    Extension(runtime): Extension<Arc<CertmeshRuntime>>,
    Json(request): Json<ChangeRequest>,
) -> Response {
    match runtime.prepare_by_agent(&request) {
        Ok(preview) => Json(preview).into_response(),
        Err(error) => {
            koi_common::http::error_response(ErrorCode::InvalidPayload, error.to_string())
        }
    }
}

#[utoipa::path(get, path = "/attention", tag = "certmesh",
    summary = "What wants a decision on this machine (provisional)",
    description = "The attention list, computed when asked from what this machine holds and \
        from its links: waiting requests, a mesh with one keeper or none, a keeper that has \
        gone quiet, a stale roster, a listed machine this machine refuses, a member admitted \
        on the weakest evidence, a link that does not hold, a member that cannot be called, \
        a member on another protocol version, and more. Empty means healthy. Status carries \
        the same list. Provisional (STACK-0001 D7): not a contract.",
    responses((status = 200, body = AttentionResponse)))]
async fn attention_handler(
    Extension(runtime): Extension<Arc<CertmeshRuntime>>,
) -> Json<AttentionResponse> {
    Json(AttentionResponse {
        attention: runtime.attention(),
    })
}

#[utoipa::path(get, path = "/duties", tag = "certmesh",
    summary = "The keepers, and members suggested for the duty (provisional)",
    description = "The keepers the held roster names, each with whether its link is Joined \
        here, and the other members ranked by how long their links have stayed Joined here. \
        A suggestion only: a duty changes with a roster the operator approves, with `koi \
        certmesh duty`. Provisional (STACK-0001 D7): not a contract.",
    responses((status = 200, body = DutiesStatus)))]
async fn duties_handler(Extension(runtime): Extension<Arc<CertmeshRuntime>>) -> Json<DutiesStatus> {
    Json(runtime.duties())
}

#[utoipa::path(get, path = "/grants", tag = "certmesh",
    summary = "What this machine lets members do here (provisional)",
    description = "The grants this machine made, each against a member's machine key, and the \
        operations a machine can grant. Read-only: a grant is made and taken on this machine's \
        local authority socket with `koi certmesh grant`, and a member asks over its own link \
        with `koi certmesh ask`. Provisional (STACK-0001 D7): not a contract.",
    responses((status = 200, body = GrantsResponse)))]
async fn grants_handler(
    Extension(runtime): Extension<Arc<CertmeshRuntime>>,
) -> Json<GrantsResponse> {
    Json(GrantsResponse {
        grants: runtime.grants(),
        operations: crate::grants::OPERATIONS
            .iter()
            .map(|o| (*o).to_owned())
            .collect(),
    })
}

#[utoipa::path(get, path = "/recovery", tag = "certmesh",
    summary = "What recovery would rest on here (provisional)",
    description = "The checkpoint this machine holds, the Joined members that last said they \
        hold a roster without it, the recovery-level keys the roster names (by key id), how \
        many rosters this machine keeps and from when, and whether it keeps a standby key. \
        Read-only: recovery, replacing the words and leaving are on the local authority socket \
        with `koi certmesh`. Provisional (STACK-0001 D7): not a contract.",
    responses((status = 200, body = RecoveryStatus)))]
async fn recovery_handler(
    Extension(runtime): Extension<Arc<CertmeshRuntime>>,
) -> Json<RecoveryStatus> {
    Json(runtime.recovery_status())
}

/// The web branch on this machine; `web` is absent where Certmesh is held
/// back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct WebResponse {
    pub web: Option<WebStatus>,
}

#[utoipa::path(get, path = "/web", tag = "certmesh",
    summary = "The web branch on this machine (provisional)",
    description = "Whether the held roster carries a web root, this machine's name under the \
        suffix, the chain it serves from (the approval's or a keeper's), when its machine \
        authority and certificate end, the web deadline and its warning, whether keepers \
        renew, where its files go, and the mesh names it answers. Where the files go is set \
        on the local authority socket with `koi certmesh web files`. Provisional (STACK-0001 \
        D7): not a contract.",
    responses((status = 200, body = WebResponse)))]
async fn web_handler(Extension(runtime): Extension<Arc<CertmeshRuntime>>) -> Json<WebResponse> {
    Json(WebResponse {
        web: runtime.web().map(|w| w.status()),
    })
}

#[utoipa::path(get, path = "/web/revocations", tag = "certmesh",
    summary = "The mesh's revocation list (provisional)",
    description = "The revocation list the held roster carries, DER, signed by the \
        suffix-limited authority: every machine and renewal authority of a removed member. \
        404 when the roster carries none. Provisional (STACK-0001 D7): not a contract.",
    responses((status = 200, content_type = "application/pkix-crl", body = Vec<u8>),
        (status = 404, description = "No revocation list")))]
async fn revocations_handler(Extension(runtime): Extension<Arc<CertmeshRuntime>>) -> Response {
    match runtime.web_revocations() {
        Some(der) => (
            [(axum::http::header::CONTENT_TYPE, "application/pkix-crl")],
            der,
        )
            .into_response(),
        None => koi_common::http::error_response(
            ErrorCode::NotFound,
            "The held roster carries no revocation list",
        ),
    }
}

#[utoipa::path(get, path = "/guests", tag = "certmesh",
    summary = "Guests, the guest issuer and the LAN-names holders (provisional)",
    description = "The guests the held roster lists: each name, its host under the suffix, its \
        address, its route (`acme`, `signing-request`, or the bundle, labelled as the weakest \
        route) and, for ACME, the recorded account's thumbprint; the member holding the \
        guest-issuer duty, its role name and address; and the LAN-names holders whose \
        addresses a gateway's resolver forwards the suffix to. Guests, bindings, signing \
        requests and bundles are only on the local authority socket with `koi certmesh \
        guest`. 404 where Certmesh holds no roster. Provisional (STACK-0001 D7): not a \
        contract.",
    responses((status = 200, description = "The guests and their duties", body = Object),
        (status = 404, description = "No roster held")))]
async fn guests_handler(Extension(runtime): Extension<Arc<CertmeshRuntime>>) -> Response {
    match runtime.guests_read() {
        Ok(v) => Json(v).into_response(),
        Err(e) => koi_common::http::error_response(ErrorCode::NotFound, e.to_string()),
    }
}

/// OpenAPI description of the provisional Certmesh surface. The serving
/// layer marks every operation and the tag `x-koi-provisional: true`.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        status_handler,
        peers_handler,
        pin_handler,
        offer_handler,
        prepare_handler,
        attention_handler,
        duties_handler,
        grants_handler,
        recovery_handler,
        web_handler,
        revocations_handler,
        guests_handler
    ),
    components(schemas(
        CertmeshStatus,
        LinkStatus,
        PeerStatus,
        PeersResponse,
        PinRequest,
        OfferRequest,
        OfferAnswer,
        Protection,
        ChangeRequest,
        GuestChange,
        RoleChange,
        Admit,
        Verify,
        DutyChange,
        WindowChange,
        AdmitWaiting,
        Expect,
        WindowStatus,
        WaitingStatus,
        JoiningStatus,
        AttentionItem,
        AttentionResponse,
        DutiesStatus,
        KeeperStatus,
        Suggestion,
        Grant,
        GrantsResponse,
        RecoveryStatus,
        RecoveryKeyStatus,
        WebResponse,
        WebStatus,
    ))
)]
pub struct CertmeshApiDoc;

/// The extension that marks a provisional operation or tag.
pub const PROVISIONAL_EXTENSION: &str = "x-koi-provisional";

/// [`CertmeshApiDoc`] with every operation marked `x-koi-provisional: true`.
pub fn api_doc() -> utoipa::openapi::OpenApi {
    use utoipa::OpenApi as _;
    let mut doc = CertmeshApiDoc::openapi();
    for item in doc.paths.paths.values_mut() {
        for operation in [&mut item.get, &mut item.post].into_iter().flatten() {
            operation
                .extensions
                .get_or_insert_with(Default::default)
                .insert(PROVISIONAL_EXTENSION.into(), serde_json::Value::Bool(true));
        }
    }
    doc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// STACK-0001 D7: no consumer may take the surface for a contract, so
    /// every operation says so in its extension and its description.
    #[test]
    fn every_operation_is_marked_provisional() {
        let doc = api_doc();
        let mut operations = 0;
        for item in doc.paths.paths.values() {
            for operation in [&item.get, &item.post].into_iter().flatten() {
                operations += 1;
                let extensions = operation.extensions.as_ref().expect("extensions");
                assert_eq!(
                    extensions.get(PROVISIONAL_EXTENSION),
                    Some(&serde_json::Value::Bool(true))
                );
                assert!(
                    operation
                        .description
                        .as_deref()
                        .is_some_and(|d| d.contains("Provisional")),
                    "{:?}",
                    operation.summary
                );
            }
        }
        assert_eq!(operations, 12);
    }
}

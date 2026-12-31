//! Local, explicitly granted carrier-independent messaging. Requests cannot
//! supply machine identity, signing keys or a remote trust root.
use super::*;
use crate::certmesh::{CertmeshNode, messages::*};
use serde::Serialize;
use std::sync::LazyLock;
use tokio::sync::Semaphore;

static BUDGET: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(4)));

async fn execute<T: Serialize + Send + 'static>(
    state: HttpState,
    scope: Scope,
    op: impl FnOnce(&CertmeshNode, u64) -> Result<T, CredentialError> + Send + 'static,
) -> Result<Response, ApiError> {
    let caller = state.default_caller;
    let kernel = state.kernel;
    let authorized = move || {
        kernel.workload_tokens.authorizes_message(
            &caller,
            &scope.service,
            &scope.purpose,
            kernel.now_ms(),
        )
    };
    let denied = || ApiError::Forbidden("exact service and message purpose grant required".into());
    if !authorized() {
        return Err(denied());
    }
    let node = state
        .providers
        .certmesh_node
        .ok_or_else(|| ApiError::Unavailable("Certmesh is required".into()))?;
    let permit = BUDGET
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::Busy("message concurrency limit".into()))?;
    let answer = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if !authorized() {
            return Err(denied());
        }
        let answer = op(&node, node.message_now())?;
        if !authorized() {
            return Err(denied());
        }
        Ok::<_, ApiError>(answer)
    })
    .await
    .map_err(|_| ApiError::Internal("message worker unavailable".into()))??;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response())
}

pub(super) async fn recipient(
    State(state): State<HttpState>,
    Json(scope): Json<Scope>,
) -> Result<Response, ApiError> {
    execute(state, scope.clone(), move |node, now| {
        node.recipient_key(scope, now)
    })
    .await
}

pub(super) async fn sign(
    State(state): State<HttpState>,
    Json(req): Json<SendRequest>,
) -> Result<Response, ApiError> {
    execute(state, req.scope.clone(), move |node, now| {
        node.sign_message(req, now)
    })
    .await
}

pub(super) async fn encrypt(
    State(state): State<HttpState>,
    Json(req): Json<EncryptRequest>,
) -> Result<Response, ApiError> {
    execute(state, req.message.scope.clone(), move |node, now| {
        node.encrypt_message(req, now)
    })
    .await
}

pub(super) async fn check(
    State(state): State<HttpState>,
    Json(req): Json<OpenRequest>,
) -> Result<Response, ApiError> {
    execute(state, req.scope.clone(), move |node, now| {
        node.open_message(req, Protection::Signed, now)
    })
    .await
}

pub(super) async fn decrypt(
    State(state): State<HttpState>,
    Json(req): Json<OpenRequest>,
) -> Result<Response, ApiError> {
    execute(state, req.scope.clone(), move |node, now| {
        node.open_message(req, Protection::Confidential, now)
    })
    .await
}

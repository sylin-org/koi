use super::*;
pub(crate) use crate::certmesh::ssh_ca::SshCaState;
use crate::certmesh::ssh_ca::{IssueHostCertRequest, IssueUserCertRequest};

pub(super) async fn ssh_ca_info(State(state): State<HttpState>) -> Result<Json<Value>, ApiError> {
    Ok(Json(state.ssh_ca.info(&local_identity(&state).0)?))
}
pub(super) async fn ssh_issue_host_cert(
    State(state): State<HttpState>,
    Json(req): Json<IssueHostCertRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let (suffix, machine) = local_identity(&state);
    Ok(Json(state.ssh_ca.host(
        req,
        &suffix,
        machine,
        state.kernel.now_ms() / 1000,
    )?))
}
pub(super) async fn ssh_issue_user_cert(
    State(state): State<HttpState>,
    Json(req): Json<IssueUserCertRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    Ok(Json(state.ssh_ca.user(req, state.kernel.now_ms() / 1000)?))
}

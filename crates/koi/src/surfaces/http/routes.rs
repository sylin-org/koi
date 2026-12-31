use super::*;

// Allowlist fields so new diagnostics cannot accidentally cross the LAN boundary.
// Endpoint IDs can themselves contain the private socket address.
fn project_routes(role: Role, routes: &[crate::surfaces::https::IngressRouteRow]) -> Value {
    if role == Role::Operator {
        return json!(routes);
    }
    Value::Array(
        routes
            .iter()
            .filter(|r| !r.loopback_only)
            .map(|r| {
                json!({
                    "prefix": r.prefix, "fqdn": r.fqdn, "url": r.url, "source": r.source,
                    "loopback_only": false, "upstream": ""
                })
            })
            .collect(),
    )
}

pub(super) fn project_info(role: Role, info: &HttpsInfoResponse) -> Value {
    if role == Role::Operator {
        return json!(info);
    }
    let mesh_routes: Vec<_> = info
        .mesh_routes
        .iter()
        .map(|r| {
            json!({
                "prefix":r.prefix, "machine":r.machine, "fqdn":r.fqdn, "url":r.url,
                "address":r.address, "port":r.port
            })
        })
        .collect();
    json!({
        "active": info.active, "space_name": info.space_name, "suffix": info.suffix,
        "machine_name": info.machine_name, "https_urls": info.https_urls,
        "routes": project_routes(role, &info.routes), "mesh_routes": mesh_routes,
        "lan_ip": info.lan_ip, "pond_port":info.pond_port, "web_root_url":info.web_root_url,
        "web_root_available":info.web_root_available,
        "route_caller_verification":info.route_caller_verification
    })
}

pub(super) async fn reconcile_trust(
    State(state): State<HttpState>,
) -> Result<Json<crate::platform::SystemTrustStatus>, ApiError> {
    ensure_operator(&state)?;
    let pond = state
        .providers
        .https_pond
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("HTTPS worker unavailable".into()))?;
    let info = pond.info();
    if !info.active || !info.system_trust.is_elevated {
        return Err(ApiError::Unavailable(
            "requires an active whole-machine space".into(),
        ));
    }
    // An unauthenticated loopback caller may only expedite automatic work.
    if !info.system_trust.auto_trust_enabled && !state.token_required {
        return Err(ApiError::Forbidden("manual repair requires a token-protected Operator listener when automatic trust is off".into()));
    }
    pond.repair_trust()
        .await
        .map(Json)
        .map_err(ApiError::Unavailable)
}

pub(super) async fn certmesh_https_info(State(state): State<HttpState>) -> Json<Value> {
    let role = state.default_caller.role();
    let metadata = |mut info: Value| {
        if let Ok(jwk) = state.jwt_svid.active_jwk() {
            info["jwt_svid"] = json!({"kid":jwk["kid"],"jwk":jwk});
        }
        Json(info)
    };
    if let Some(https_pond) = &state.providers.https_pond {
        return metadata(project_info(role, &https_pond.info()));
    }
    let mut info = HttpsInfoResponse::default();
    if let Some(node) = &state.providers.certmesh_node
        && let Some(space) = node.space_summary()
    {
        info.space_name = Some(space.space_name);
        info.suffix = Some(space.suffix);
        info.machine_name = Some(space.local_machine_name);
        info.web_root_available = space.has_web_root;
    }
    metadata(project_info(role, &info))
}

pub(super) async fn list_routes(State(state): State<HttpState>) -> impl IntoResponse {
    if state.default_caller.role() == Role::Operator
        && let Some(h) = &state.providers.https_pond
    {
        h.direct_settled().await;
        return Json(json!({"routes":h.publications()}));
    }
    let routes = state
        .providers
        .https_pond
        .as_ref()
        .map(|h| h.routes())
        .unwrap_or_default();
    Json(json!({ "routes": project_routes(state.default_caller.role(), &routes) }))
}

pub(super) async fn put_route(
    State(state): State<HttpState>,
    Json(spec): Json<IngressRouteSpec>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let https_pond = Arc::clone(state.providers.https_pond.as_ref().ok_or_else(|| {
        ApiError::Unavailable("HTTPS SNI router is not enabled on this daemon".into())
    })?);
    let row = tokio::task::spawn_blocking(move || https_pond.put_route(spec))
        .await
        .map_err(|e| ApiError::Internal(format!("route mutation task failed: {e}")))??;
    let h = state
        .providers
        .https_pond
        .as_ref()
        .expect("operator routes enabled");
    h.direct_settled().await;
    Ok(Json(
        h.publications()
            .into_iter()
            .find(|v| v["prefix"] == row.prefix && v["source"] == "operator")
            .unwrap_or_else(|| json!(row)),
    ))
}

pub(super) async fn delete_route(
    State(state): State<HttpState>,
    Path(prefix): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_operator(&state)?;
    let https_pond = Arc::clone(state.providers.https_pond.as_ref().ok_or_else(|| {
        ApiError::Unavailable("HTTPS SNI router is not enabled on this daemon".into())
    })?);
    let prefix_for_task = prefix.clone();
    let removed = tokio::task::spawn_blocking(move || https_pond.remove_route(&prefix_for_task))
        .await
        .map_err(|e| ApiError::Internal(format!("route mutation task failed: {e}")))??;
    if let Some(h) = &state.providers.https_pond {
        h.direct_settled().await;
    }
    Ok(Json(json!({ "removed": removed, "prefix": prefix })))
}

//! Join route metadata with current signed membership. Never project an
//! upstream, hint address, endpoint ID or free-form provider diagnostic.
use super::*;
use crate::certmesh::route::Side;
use koi_wire::{
    Coverage, MeshPeerRow, PeersResponse, TrustState, member::valid_key_id, sanitize_dns_label,
};
use std::collections::HashMap;

pub(super) async fn list(
    State(state): State<HttpState>,
    Path(prefix): Path<String>,
) -> Result<Response, ApiError> {
    if prefix.is_empty() || sanitize_dns_label(&prefix) != prefix {
        return Err(ApiError::BadRequest(
            "expected a canonical service prefix".into(),
        ));
    }
    let operator = state.default_caller.role() == Role::Operator;
    let node = state.providers.certmesh_node.as_ref();
    let space = node.and_then(|n| n.space_summary());
    let local_machine = space
        .as_ref()
        .map(|s| sanitize_dns_label(&s.local_machine_name))
        .unwrap_or_default();
    let suffix = space.as_ref().map(|s| s.suffix.clone()).unwrap_or_default();
    let info = state
        .providers
        .https_pond
        .as_ref()
        .map(|h| h.info())
        .unwrap_or_default();
    let store = state.kernel.store();
    let machines = store.machines.snapshot();
    let links = store.links.snapshot();
    let offers = store.offers.snapshot();
    let endpoints = store.endpoints.snapshot();
    let evidence = store.evidence.snapshot();
    let now = state.kernel.now_ms();
    let roster = node.and_then(|n| n.route_hash());
    let stale = roster.is_none()
        || machines.coverage != Coverage::Available
        || !machines.rows.iter().any(|m| {
            m.is_local
                && m.state == "member"
                && sanitize_dns_label(&m.name) == local_machine
                && node.is_some_and(|n| n.local_key_id().0 == m.machine_key_id)
        });
    let coverage = if space.is_none() {
        Coverage::Unavailable {
            reason: "no active space".into(),
        }
    } else if stale {
        Coverage::Stale {
            reason: "roster unavailable or expired".into(),
        }
    } else if [
        &links.coverage,
        &offers.coverage,
        &endpoints.coverage,
        &evidence.coverage,
    ]
    .iter()
    .any(|c| **c != Coverage::Available)
    {
        Coverage::Stale {
            reason: "incomplete peer inventory".into(),
        }
    } else {
        Coverage::Available
    };
    let endpoints_by_id: HashMap<_, _> =
        endpoints.rows.iter().map(|e| (&e.endpoint_id, e)).collect();
    let offers_by_id: HashMap<_, _> = offers.rows.iter().map(|o| (&o.endpoint_id, o)).collect();
    let mut latest = HashMap::new();
    for ev in &evidence.rows {
        if ev.expires_at_ms > now && ev.observed_at_ms <= now {
            let item = latest
                .entry((&ev.subject_id, &ev.generation, &ev.owner))
                .or_insert(ev);
            if item.observed_at_ms < ev.observed_at_ms {
                *item = ev;
            }
        }
    }
    let mut peers = Vec::new();
    for m in &machines.rows {
        let machine_name = sanitize_dns_label(&m.name);
        if suffix.is_empty() || machine_name.is_empty() || !valid_key_id(&m.machine_key_id) {
            continue;
        }
        let fqdn = format!("{prefix}.{machine_name}.{suffix}");
        let local = info.routes.iter().find(|r| {
            m.is_local && r.prefix == prefix && r.fqdn == fqdn && (operator || !r.loopback_only)
        });
        let remote = info.mesh_routes.iter().find(|r| {
            !m.is_local && r.prefix == prefix && r.machine == machine_name && r.fqdn == fqdn
        });
        let joined = links.rows.iter().any(|l| {
            l.peer_key_id == m.machine_key_id && l.peer_name == m.name && l.state == "joined"
        });
        let builtin = prefix == "koi" && !m.is_local && joined;
        let endpoint = local
            .and_then(|r| r.endpoint_id.as_ref())
            .or_else(|| remote.and_then(|r| r.endpoint_id.as_ref()));
        let offer = endpoint.and_then(|id| offers_by_id.get(id).copied());
        if !operator
            && ((!builtin && (local.is_none() && remote.is_none() || !info.active))
                || local.is_some() && offer.is_some_and(|o| o.exposure == "local_only"))
        {
            continue;
        }
        let endpoint_ready = offer.and_then(|o| {
            let e = endpoints_by_id.get(&o.endpoint_id)?;
            if e.generation != o.generation || e.owner != o.owner || e.condition == "stale" {
                return None;
            }
            latest
                .get(&(&o.endpoint_id, &o.generation, &o.owner))
                .map(|ev| ev.ok)
        });
        let key = koi_roster::MachineKeyId(m.machine_key_id.clone());
        let trust_state = if m.state == "revoked" {
            TrustState::Revoked
        } else if stale || m.state == "expired" {
            TrustState::Expired
        } else if (m.is_local
            && m.state == "member"
            && node.is_some_and(|n| n.local_key_id() == key))
            || (!m.is_local
                && m.state == "listed"
                && node.is_some_and(|n| n.mesh_binding(Side::Caller, &key, &fqdn).is_ok()))
        {
            TrustState::Verified
        } else {
            TrustState::Unverified
        };
        // The built-in Pond is served over HTTPS, never an application
        // member socket. It has a canonical name even without a route hint.
        let member_callable = trust_state == TrustState::Verified
            && (builtin
                || (prefix != "koi"
                    && !m.is_local
                    && info.active
                    && remote.is_some_and(|route| {
                        (offer.is_some() && endpoint_ready != Some(false))
                            || route.gossip_for(&m.machine_key_id, &links.rows)
                    })));
        let port = remote
            .map(|r| r.port)
            .or_else(|| {
                local.and_then(|_| {
                    info.listen_addr
                        .as_ref()?
                        .parse::<SocketAddr>()
                        .ok()
                        .map(|a| a.port())
                })
            })
            .unwrap_or(443);
        let https_url = if port == 443 {
            format!("https://{fqdn}")
        } else {
            format!("https://{fqdn}:{port}")
        };
        peers.push(MeshPeerRow {
            machine_key_id: m.machine_key_id.clone(),
            machine_name,
            is_local: m.is_local,
            fqdn,
            https_url,
            endpoint_ready,
            trust_state,
            member_callable,
        });
    }
    if let (Some(node), Some(hash)) = (node, roster)
        && !node.route_current(&hash)
    {
        return Err(ApiError::Unavailable(
            "membership changed during peer lookup".into(),
        ));
    }
    peers.sort_by(|a, b| a.fqdn.cmp(&b.fqdn));
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(PeersResponse {
            prefix,
            local_machine,
            suffix,
            roster_stale: stale,
            coverage,
            peers,
        }),
    )
        .into_response())
}

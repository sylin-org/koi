//! Read each peer under its own Pond permit. Only the local client has
//! operator credentials. Keep each response complete before the global merge.
use super::{companion::Result, *};
use crate::kernel::query::QUERY_LIMITS;
use koi_wire::{Answer, Coverage, MeshPeerRow, TrustState};
use linqr_wire::{
    WireQuery, WireResponse, WireTerminal,
    federated::{merge_responses, strip_fields},
};
use serde_json::{Value, json};
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(8);

fn plan(request: &QueryRequest) -> Result<(WireQuery, QueryRequest, Vec<String>)> {
    let mut global = request.query.clone();
    if request.output != QueryOutput::Rows
        && global
            != (WireQuery {
                filter: global.filter.clone(),
                ..Default::default()
            })
    {
        return Err("aggregate outputs accept a filter only".into());
    }
    global.terminal = match request.output {
        QueryOutput::Count => Some(WireTerminal::Count),
        QueryOutput::Exists => Some(WireTerminal::Exists),
        QueryOutput::CountServices => return Err("distinct service counts cannot be merged".into()),
        QueryOutput::Rows => global.terminal,
    };
    merge_responses(&global, Vec::new())?;
    let mut shard = request.clone();
    let mut injected = Vec::new();
    if global.terminal.is_none() && (global.group_by.is_some() || global.aggregate.is_none()) {
        shard.query.skip = None;
        shard.query.take = Some(QUERY_LIMITS.max_take);
        if global.group_by.is_none()
            && let Some(fields) = &mut shard.query.select
        {
            for order in &global.order_by {
                if !fields.contains(&order.field) {
                    fields.push(order.field.clone());
                    injected.push(order.field.clone());
                }
            }
        }
    }
    Ok((global, shard, injected))
}

async fn fetch(client: &KoiClient, mut req: QueryRequest) -> Result<(WireResponse, u64)> {
    let mut rows = Vec::new();
    let mut revision = None;
    let mut total = 0usize;
    loop {
        let answer = client.ask(&req).await?;
        if answer.coverage != Coverage::Available {
            return Err(format!("incomplete coverage: {:?}", answer.coverage).into());
        }
        if revision
            .replace(answer.revision)
            .is_some_and(|old| old != answer.revision)
        {
            return Err("revision changed during paging".into());
        }
        match answer.value {
            Value::Array(page) => {
                total += serde_json::to_vec(&page)?.len();
                if total > 16 * 1024 * 1024 {
                    return Err("peer answer exceeds 16 MiB".into());
                }
                let count = page.len();
                rows.extend(page);
                if count < QUERY_LIMITS.max_take {
                    return Ok((
                        if req.query.group_by.is_some() {
                            WireResponse::Groups(rows)
                        } else {
                            WireResponse::Rows(rows)
                        },
                        answer.revision,
                    ));
                }
                if count > QUERY_LIMITS.max_take {
                    return Err("unexpected oversized page".into());
                }
                req.query.skip = Some(rows.len());
            }
            _ if !rows.is_empty() => return Err("answer changed shape during paging".into()),
            Value::Bool(found) => return Ok((WireResponse::Exists(found), answer.revision)),
            Value::Number(n) => {
                return Ok((
                    WireResponse::Count(n.as_u64().ok_or("invalid count")?),
                    answer.revision,
                ));
            }
            Value::Object(o) => return Ok((WireResponse::Summary(o), answer.revision)),
            _ => return Err("invalid peer answer".into()),
        }
    }
}

fn remote(peer: &MeshPeerRow, suffix: &str, root: &[u8]) -> Result<KoiClient> {
    if peer.trust_state != TrustState::Verified
        || !koi_wire::member::valid_key_id(&peer.machine_key_id)
        || dns_label(&peer.machine_name).is_err()
        || suffix.split('.').any(|s| dns_label(s).is_err())
        || peer.fqdn != format!("koi.{}.{suffix}", peer.machine_name)
    {
        return Err("unverified peer identity".into());
    }
    let uri = peer.https_url.parse::<hyper::Uri>()?;
    if uri.scheme_str() != Some("https")
        || uri.host() != Some(peer.fqdn.as_str())
        || uri.path() != "/"
        || uri.query().is_some()
    {
        return Err("invalid peer HTTPS endpoint".into());
    }
    Ok(KoiClient::new(&peer.https_url).with_ca_pem(root)?)
}

fn combine(global: &WireQuery, answers: Vec<WireResponse>, injected: &[String]) -> Result<Value> {
    let value = match merge_responses(global, answers)? {
        WireResponse::Rows(mut rows) => {
            let extra: Vec<_> = injected.iter().map(String::as_str).collect();
            for row in &mut rows {
                strip_fields(row, &extra);
            }
            Value::Array(rows)
        }
        WireResponse::Groups(rows) => Value::Array(rows),
        WireResponse::Count(n) => n.into(),
        WireResponse::Exists(b) => b.into(),
        WireResponse::Summary(o) => Value::Object(o),
        WireResponse::Page(_) => return Err("cannot merge cursor pages".into()),
    };
    Ok(value)
}

pub(super) async fn ask(url: &str, req: QueryRequest, format: Option<CliFormat>) -> Result<()> {
    let (global, shard, injected) = plan(&req)?;
    let client = companion::local(url)?;
    let mut failures = vec![];
    let (local, version) = timeout(DEADLINE, Box::pin(fetch(&client, shard.clone()))).await??;
    let mut answers = vec![local];
    let mut versions = vec![json!({"peer":"local","revision":version})];
    let mut excluded = Vec::new();
    let mut eligible = 1usize;
    let inventory = timeout(DEADLINE, client.mesh_peers("koi")).await;
    match inventory {
        Ok(Ok(view)) => {
            if view.roster_stale || view.coverage != Coverage::Available {
                failures.push(json!({"peer":"inventory","error":format!("{:?}",view.coverage)}));
            }
            let peers: Vec<_> = view
                .peers
                .into_iter()
                .filter(|p| !p.is_local)
                .filter(|p| {
                    if !p.member_callable {
                        excluded.push(json!({"peer":p.fqdn,"reason":"not callable","trust":p.trust_state,"endpoint_ready":p.endpoint_ready}));
                    }
                    p.member_callable
                })
                .collect();
            eligible += peers.len();
            if !peers.is_empty() {
                let root = timeout(
                    DEADLINE,
                    client.request_bytes("GET", "/v1/certmesh/web-root", None, None),
                )
                .await;
                let query = |peer: MeshPeerRow| async {
                    let result = async {
                        if view.roster_stale {
                            return Err("stale roster".into());
                        }
                        let Ok(Ok(pem)) = &root else {
                            return Err("space Web Root unavailable".into());
                        };
                        let client = remote(&peer, &view.suffix, pem)?;
                        let answer =
                            timeout(DEADLINE, Box::pin(fetch(&client, shard.clone()))).await??;
                        // Keep a malformed remote partial from spoiling valid answers.
                        merge_responses(&global, vec![answer.0.clone()])?;
                        Ok::<_, Box<dyn std::error::Error>>(answer)
                    }
                    .await;
                    (peer.fqdn, result)
                };
                let mut pending = futures_util::stream::iter(peers).map(query).buffered(8);
                while let Some((name, result)) = pending.next().await {
                    match result {
                        Ok((answer, revision)) => {
                            versions.push(json!({"peer":name,"revision":revision}));
                            answers.push(answer);
                        }
                        Err(e) => failures.push(json!({"peer":name,"error":e.to_string()})),
                    }
                }
            }
        }
        Ok(Err(e)) => failures.push(json!({"peer":"inventory","error":e.to_string()})),
        Err(_) => failures.push(json!({"peer":"inventory","error":"timeout"})),
    }
    let sources = answers.len();
    let value = combine(&global, answers, &injected)?;
    let counts = json!({"eligible":eligible,"successful":sources,"failed":eligible-sources,"excluded":excluded.len()});
    let coverage = if failures.is_empty() && excluded.is_empty() {
        Coverage::Available
    } else {
        Coverage::Stale {
            reason: "partial mesh answer".into(),
        }
    };
    if let Some(format) = format {
        eprintln!(
            "{}",
            json!({"counts":counts,"versions":versions,"excluded":excluded,"failures":failures})
        );
        print_answer(
            &req,
            Answer {
                value,
                coverage,
                revision: 0,
            },
            Some(format),
            false,
        )?;
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"value":value,"coverage":coverage,"sources":sources,"counts":counts,"versions":versions,"excluded":excluded,"failures":failures})
            )?
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use koi_wire::ServiceRow;

    fn row(name: &str, origin: &str, count: u64) -> ServiceRow {
        ServiceRow {
            service_id: name.to_owned(),
            name: name.to_owned(),
            kind: "api".into(),
            host: "node".into(),
            owner: "private".into(),
            origin: origin.to_owned(),
            network_scope: "lan".into(),
            project: String::new(),
            ready: true,
            endpoint_count: count,
            condition: "responding".into(),
            primary_url: String::new(),
        }
    }

    #[tokio::test]
    async fn combines_independently_authorized_shards() {
        let local = Kernel::new();
        let pond = Kernel::new();
        local.store().services.publish_known_changed(
            vec![row("local", "app", 3)],
            Coverage::Available,
            local.store().global_rev_counter(),
        );
        pond.store().services.publish_known_changed(
            vec![row("hidden", "app", 12), row("visible", "mdns", 7)],
            Coverage::Available,
            pond.store().global_rev_counter(),
        );
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let first = http::bind_and_serve(addr, local, CallerContext::local_operator())
            .await
            .expect("operator");
        let second = http::bind_and_serve(addr, pond, CallerContext::pond_read_only())
            .await
            .expect("pond");
        let a = KoiClient::new(format!("http://{}", first.addr));
        let b = KoiClient::new(format!("http://{}", second.addr));
        for (clauses, expected) in [
            ("count", json!(2)),
            (
                "groupby kind aggregate count",
                json!([{"kind":"api","count":2}]),
            ),
            (
                "orderby endpoint_count select name skip 1 take 1",
                json!([{"name":"visible"}]),
            ),
            (
                r#"aggregate {"total":{"op":"sum","field":"endpoint_count"}}"#,
                json!({"total":10}),
            ),
        ] {
            let args = clauses
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let request = shell_request(CliSource::Services, CliOutput::Rows, &args).expect("plan");
            let (global, shard, injected) = plan(&request).expect("partial");
            let answers = vec![
                fetch(&a, shard.clone()).await.expect("operator").0,
                fetch(&b, shard).await.expect("pond").0,
            ];
            assert_eq!(
                combine(&global, answers, &injected).expect("combine"),
                expected
            );
        }
        first.shutdown().await;
        second.shutdown().await;
    }
}

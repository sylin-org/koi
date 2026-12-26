//! Read-only + explain Model Context Protocol (MCP) JSON-RPC 2.0 server.

use super::https::HttpsPondHandle;
use crate::kernel::Kernel;
use crate::kernel::grant::{CallerContext, Role};
use koi_wire::{QueryRequest, Source};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

const LINE_LIMIT: u64 = 1024 * 1024;
fn validate_line(bytes: usize) -> std::io::Result<usize> {
    if bytes as u64 > LINE_LIMIT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "MCP input exceeds 1 MiB",
        ));
    }
    Ok(bytes)
}

/// Bound allocation before reading. An oversized line terminates the stream
/// so a suffix of the same message can never become another request.
pub(super) fn read_stdio_line(
    reader: &mut impl std::io::BufRead,
    line: &mut String,
) -> std::io::Result<usize> {
    use std::io::{BufRead, Read};
    line.clear();
    validate_line(reader.take(LINE_LIMIT + 1).read_line(line)?)
}

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const DEFAULT_ACTIVITY_LIMIT: usize = 64;
const MAX_ACTIVITY_LIMIT: usize = 256;

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

/// Pure JSON-RPC 2.0 MCP handler over Koi's kernel.
///
/// Strictly enforces `Role::AgentRead` (preserving only the caller's
/// `principal` and `network_scope` grant) so MCP can never mutate state
/// or approve Certmesh trust.
///
/// Returns `None` for notifications (such as `notifications/initialized`).
pub fn handle_jsonrpc(kernel: &Kernel, caller: &CallerContext, req_value: Value) -> Option<Value> {
    match request(&req_value) {
        Ok((id, method, params)) => Some(dispatch(kernel, caller, id, method, params, None)),
        Err(reply) => reply,
    }
}

fn request(req_value: &Value) -> Result<(Value, &str, Value), Option<Value>> {
    let Some(obj) = req_value.as_object() else {
        return Err(Some(jsonrpc_error(
            Value::Null,
            ERR_INVALID_REQUEST,
            "request must be a JSON object",
        )));
    };

    let id = obj.get("id").cloned();

    if let Some(ver) = obj.get("jsonrpc")
        && ver.as_str() != Some("2.0")
    {
        return Err(id.map(|req_id| {
            jsonrpc_error(
                req_id,
                ERR_INVALID_REQUEST,
                "jsonrpc version must be \"2.0\"",
            )
        }));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Err(Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            ERR_INVALID_REQUEST,
            "missing or non-string `method`",
        )));
    };

    if method == "notifications/initialized" || id.is_none() {
        return Err(None);
    }

    let req_id = id.expect("checked id.is_none()");
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
    Ok((req_id, method, params))
}

pub(super) async fn handle_with_routes(
    kernel: &Kernel,
    caller: &CallerContext,
    req: Value,
    pond: Option<&HttpsPondHandle>,
    local: Option<&super::http::HttpProviders>,
) -> Option<Value> {
    let (id, method, params) = match request(&req) {
        Ok(parsed) => parsed,
        Err(reply) => return reply,
    };
    if method == "tools/call"
        && params["name"] == "koi_explain"
        && params["arguments"]["active_check"] == true
    {
        let Some(target) = params["arguments"]["target"].as_str() else {
            return Some(jsonrpc_error(
                id,
                ERR_INVALID_PARAMS,
                "Expected an HTTPS hostname.",
            ));
        };
        let Some(providers) = local else {
            return Some(jsonrpc_ok(
                id,
                tool_err(super::explain::CheckError::Forbidden.to_string()),
            ));
        };
        let result =
            super::explain::active(kernel, &enforce_agent_read(caller), providers, target).await;
        return Some(jsonrpc_ok(
            id,
            match result {
                Ok(answer) => tool_ok(json!(answer)),
                Err(error) => tool_err(error.to_string()),
            },
        ));
    }
    Some(dispatch(kernel, caller, id, method, params, pond))
}

fn dispatch(
    kernel: &Kernel,
    caller: &CallerContext,
    req_id: Value,
    method: &str,
    params: Value,
    pond: Option<&HttpsPondHandle>,
) -> Value {
    let agent_caller = enforce_agent_read(caller);
    match method {
        "initialize" => jsonrpc_ok(
            req_id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "serverInfo": {
                    "name": "koi",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "instructions": "Koi is a read-only local-network discovery, naming, HTTPS routing, and post-quantum mesh observatory. Start with `koi_find` to locate HTTPS URLs, containers, and AI/MCP endpoints; use `koi_explain` (with `active_check: true` when diagnosing a live failure) for root-cause explanations; use `koi_doctor` for host/fleet health; and use `koi_crypto_posture` or `koi://crypto/cbom` for post-quantum readiness and CycloneDX 1.6 CBOM audits.",
                "capabilities": {
                    "tools": {},
                    "resources": {},
                    "prompts": {}
                }
            }),
        ),
        "ping" => jsonrpc_ok(req_id, json!({})),
        "tools/list" => jsonrpc_ok(req_id, json!({ "tools": tool_definitions(&agent_caller) })),
        "tools/call" => handle_tools_call(kernel, &agent_caller, req_id, params, pond),
        "resources/list" => jsonrpc_ok(req_id, json!({ "resources": resource_definitions() })),
        "resources/read" => handle_resources_read(kernel, &agent_caller, req_id, params, pond),
        "prompts/list" => jsonrpc_ok(req_id, json!({ "prompts": prompt_definitions() })),
        "prompts/get" => handle_prompts_get(req_id, params),
        other => jsonrpc_error(
            req_id,
            ERR_METHOD_NOT_FOUND,
            format!("method not found: `{other}`"),
        ),
    }
}

/// Serves newline-delimited JSON-RPC 2.0 MCP messages over standard input/output.
pub async fn serve_stdio(kernel: Arc<Kernel>, caller: CallerContext) -> std::io::Result<()> {
    let agent_caller = enforce_agent_read(&caller);
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        let mut line = String::new();
        loop {
            let bytes = read_stdio_line(&mut reader, &mut line)?;
            if bytes == 0 {
                break;
            }
            if let Some(resp) = process_jsonrpc_line(&kernel, &agent_caller, &line) {
                let encoded = serde_json::to_string(&resp)
                    .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
                writer.write_all(encoded.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Serves newline-delimited JSON-RPC 2.0 MCP messages over arbitrary async streams.
pub async fn serve_io<R, W>(
    kernel: Arc<Kernel>,
    caller: CallerContext,
    mut reader: R,
    mut writer: W,
) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let agent_caller = enforce_agent_read(&caller);
    let mut line = String::new();
    loop {
        line.clear();
        let bytes = validate_line(
            tokio::io::AsyncReadExt::take(&mut reader, LINE_LIMIT + 1)
                .read_line(&mut line)
                .await?,
        )?;
        if bytes == 0 {
            break;
        }
        if let Some(resp) = process_jsonrpc_line(&kernel, &agent_caller, &line) {
            let encoded = serde_json::to_string(&resp)
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

fn process_jsonrpc_line(kernel: &Kernel, caller: &CallerContext, line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(req) => handle_jsonrpc(kernel, caller, req),
        Err(err) => Some(jsonrpc_error(
            Value::Null,
            ERR_PARSE,
            format!("parse error: {err}"),
        )),
    }
}

fn enforce_agent_read(caller: &CallerContext) -> CallerContext {
    // MCP can lower operator authority, but must never widen a narrower grant.
    let mut agent = caller.clone();
    if agent.role == Role::Operator {
        agent.role = Role::AgentRead;
    }
    agent
}

fn handle_tools_call(
    kernel: &Kernel,
    caller: &CallerContext,
    req_id: Value,
    params: Value,
    pond: Option<&HttpsPondHandle>,
) -> Value {
    let Some(params_obj) = params.as_object() else {
        return jsonrpc_error(req_id, ERR_INVALID_PARAMS, "`params` must be an object");
    };
    let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(
            req_id,
            ERR_INVALID_PARAMS,
            "missing or non-string tool `name`",
        );
    };
    let args = params_obj
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match name {
        "koi_status" => match serde_json::to_value(kernel.status()) {
            Ok(val) => jsonrpc_ok(req_id, tool_ok(val)),
            Err(err) => jsonrpc_ok(req_id, tool_err(err.to_string())),
        },
        "koi_query" => {
            let req: QueryRequest = match serde_json::from_value(args) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return jsonrpc_error(
                        req_id,
                        ERR_INVALID_PARAMS,
                        format!("invalid `koi_query` arguments: {err}"),
                    );
                }
            };
            match kernel.ask(caller, &req) {
                Ok(answer) => match serde_json::to_value(answer) {
                    Ok(val) => jsonrpc_ok(req_id, tool_ok(val)),
                    Err(err) => jsonrpc_ok(req_id, tool_err(err.to_string())),
                },
                Err(err) => jsonrpc_ok(req_id, tool_err(err.to_string())),
            }
        }
        "koi_explain" => {
            if let Some(active) = args.get("active_check")
                && active != false
            {
                return jsonrpc_error(
                    req_id,
                    ERR_INVALID_PARAMS,
                    "active_check must be a boolean and requires the local daemon for live checks.",
                );
            }
            let Some(target) = args.get("target").and_then(Value::as_str) else {
                return jsonrpc_error(
                    req_id,
                    ERR_INVALID_PARAMS,
                    "`koi_explain` requires string argument `target`",
                );
            };
            let explanation = super::explain::explain(kernel, caller, pond, target);
            match serde_json::to_value(explanation) {
                Ok(val) => jsonrpc_ok(req_id, tool_ok(val)),
                Err(err) => jsonrpc_ok(req_id, tool_err(err.to_string())),
            }
        }
        "koi_attention" => match kernel.ask(caller, &QueryRequest::rows(Source::Attention)) {
            Ok(answer) => match serde_json::to_value(answer) {
                Ok(val) => jsonrpc_ok(req_id, tool_ok(val)),
                Err(err) => jsonrpc_ok(req_id, tool_err(err.to_string())),
            },
            Err(err) => jsonrpc_ok(req_id, tool_err(err.to_string())),
        },
        "koi_recent_activity" => {
            let limit = match args.get("limit") {
                None => DEFAULT_ACTIVITY_LIMIT,
                Some(v) => match v.as_u64() {
                    Some(n) if (1..=MAX_ACTIVITY_LIMIT as u64).contains(&n) => n as usize,
                    _ => {
                        return jsonrpc_error(
                            req_id,
                            ERR_INVALID_PARAMS,
                            format!(
                                "`limit` must be an integer between 1 and {MAX_ACTIVITY_LIMIT}"
                            ),
                        );
                    }
                },
            };
            let mut events = kernel.recent_activity();
            if events.len() > limit {
                let start = events.len() - limit;
                events = events.split_off(start);
            }
            jsonrpc_ok(req_id, tool_ok(json!({ "events": events })))
        }
        "koi_find" => {
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("all")
                .trim()
                .to_ascii_lowercase();
            if !matches!(kind.as_str(), "all" | "https" | "mcp" | "ai" | "lan") {
                return jsonrpc_error(
                    req_id,
                    ERR_INVALID_PARAMS,
                    "`kind` must be one of `all`, `https`, `mcp`, `ai`, or `lan`",
                );
            }
            let limit = match args.get("limit") {
                None => 50usize,
                Some(v) => match v.as_u64() {
                    Some(n) if (1..=100).contains(&n) => n as usize,
                    _ => {
                        return jsonrpc_error(
                            req_id,
                            ERR_INVALID_PARAMS,
                            "`limit` must be an integer between 1 and 100",
                        );
                    }
                },
            };
            let result = build_find_result(kernel, caller, pond, &query, &kind, limit);
            jsonrpc_ok(req_id, tool_ok(result))
        }
        "koi_routes" => {
            let result = build_routes_result(caller, pond);
            jsonrpc_ok(req_id, tool_ok(result))
        }
        "koi_doctor" => {
            let result = build_doctor_result(kernel, caller, pond);
            jsonrpc_ok(req_id, tool_ok(result))
        }
        "koi_crypto_posture" => {
            let include_cbom = args
                .get("include_cbom")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut result = super::http::crypto_posture::build_posture_from_kernel(kernel, pond);
            if include_cbom {
                result["cbom"] = super::http::crypto_posture::build_cbom_from_kernel(kernel);
            }
            jsonrpc_ok(req_id, tool_ok(result))
        }
        other => jsonrpc_error(
            req_id,
            ERR_INVALID_PARAMS,
            format!("unknown tool `{other}`"),
        ),
    }
}

fn is_ai_or_mcp(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("mcp")
        || lower.contains("ollama")
        || lower.contains("vllm")
        || lower.contains("llama")
        || lower.contains("comfy")
        || lower.contains("openai")
        || lower.contains("whisper")
        || lower.contains("qdrant")
        || lower.contains("chroma")
}

fn build_routes_result(caller: &CallerContext, pond: Option<&HttpsPondHandle>) -> Value {
    let Some(pond) = pond else {
        return json!({
            "active": false,
            "routes": [],
            "mesh_routes": [],
            "note": "HTTPS route projection is not active on this listener or scope."
        });
    };
    let info = pond.info();
    let scoped = caller.network_scope.is_some();
    let routes: Vec<Value> = info
        .routes
        .iter()
        .filter(|r| !scoped || !r.loopback_only)
        .map(|r| {
            json!({
                "prefix": r.prefix,
                "url": r.url,
                "source": r.source,
                "loopback_only": r.loopback_only,
                "machine": info.machine_name,
            })
        })
        .collect();
    let mesh_routes: Vec<Value> = info
        .mesh_routes
        .iter()
        .map(|mr| {
            json!({
                "prefix": mr.prefix,
                "url": mr.url,
                "machine": mr.machine,
                "address": mr.address,
                "port": mr.port,
            })
        })
        .collect();
    json!({
        "active": info.active,
        "space_name": info.space_name,
        "suffix": info.suffix,
        "machine_name": info.machine_name,
        "web_root_installed": info.system_trust.web_root_installed,
        "split_dns_configured": info.system_trust.split_dns_configured,
        "routes": routes,
        "mesh_routes": mesh_routes,
    })
}

fn build_find_result(
    kernel: &Kernel,
    caller: &CallerContext,
    pond: Option<&HttpsPondHandle>,
    query: &str,
    kind: &str,
    limit: usize,
) -> Value {
    let mut items: Vec<Value> = Vec::new();
    let scoped = caller.network_scope.is_some();

    // 1. HTTPS routes (local + mesh)
    if let Some(pond) = pond
        && matches!(kind, "all" | "https" | "mcp" | "ai")
    {
        let info = pond.info();
        for r in &info.routes {
            if scoped && r.loopback_only {
                continue;
            }
            let machine = info.machine_name.as_deref().unwrap_or("");
            let hay = format!("{} {} {} {}", r.prefix, r.url, r.source, machine);
            if matches!(kind, "mcp" | "ai") && !is_ai_or_mcp(&hay) {
                continue;
            }
            if !query.is_empty() && !hay.to_ascii_lowercase().contains(query) {
                continue;
            }
            items.push(json!({
                "kind": "https_route",
                "name": r.prefix,
                "url": r.url,
                "machine": info.machine_name,
                "source": r.source,
                "loopback_only": r.loopback_only,
            }));
        }
        for mr in &info.mesh_routes {
            let hay = format!("{} {} {} {}", mr.prefix, mr.url, mr.machine, mr.address);
            if matches!(kind, "mcp" | "ai") && !is_ai_or_mcp(&hay) {
                continue;
            }
            if !query.is_empty() && !hay.to_ascii_lowercase().contains(query) {
                continue;
            }
            items.push(json!({
                "kind": "mesh_https_route",
                "name": mr.prefix,
                "url": mr.url,
                "machine": mr.machine,
                "address": format!("{}:{}", mr.address, mr.port),
                "source": "certmesh-mdns",
            }));
        }
    }

    // 2. Caller-visible endpoints (strictly grant-filtered by kernel.ask)
    if matches!(kind, "all" | "mcp" | "ai" | "lan")
        && let Ok(ans) = kernel.ask(caller, &QueryRequest::rows(Source::Endpoints))
    {
        for row in ans.value.as_array().into_iter().flatten() {
            let svc = row["service_name"].as_str().unwrap_or_default();
            let ep_kind = row["kind"].as_str().unwrap_or_default();
            let host = row["host"].as_str().unwrap_or_default();
            let addr = row["address"].as_str().unwrap_or_default();
            let port = row["port"].as_u64().unwrap_or(0);
            let origin = row["origin"].as_str().unwrap_or_default();
            let locality = row["locality"].as_str().unwrap_or_default();
            if kind == "lan" && locality != "lan" {
                continue;
            }
            let hay = format!("{svc} {ep_kind} {host} {addr} {origin}");
            if matches!(kind, "mcp" | "ai") && !is_ai_or_mcp(&hay) {
                continue;
            }
            if !query.is_empty() && !hay.to_ascii_lowercase().contains(query) {
                continue;
            }
            items.push(json!({
                "kind": "endpoint",
                "name": svc,
                "endpoint_id": row["endpoint_id"],
                "service_id": row["service_id"],
                "service_type": ep_kind,
                "host": host,
                "address": format!("{addr}:{port}"),
                "locality": locality,
                "origin": origin,
                "condition": row["condition"],
            }));
        }
    }

    let total = items.len();
    items.truncate(limit);
    json!({
        "query": query,
        "kind": kind,
        "total_matches": total,
        "returned": items.len(),
        "items": items,
    })
}

fn build_doctor_result(
    kernel: &Kernel,
    caller: &CallerContext,
    pond: Option<&HttpsPondHandle>,
) -> Value {
    let status = kernel.status();
    let posture = super::http::crypto_posture::build_posture_from_kernel(kernel, pond);
    let links_rows = kernel
        .ask(caller, &QueryRequest::rows(Source::Links))
        .ok()
        .and_then(|a| a.value.as_array().cloned())
        .unwrap_or_default();
    let joined = links_rows
        .iter()
        .filter(|r| {
            r["state"].as_str() == Some("joined") && r["address_proven"].as_bool() == Some(true)
        })
        .count();
    let unreachable: Vec<String> = links_rows
        .iter()
        .filter(|r| {
            r["state"].as_str() != Some("joined")
                && r["address"].as_str().is_some_and(|a| !a.is_empty())
        })
        .filter_map(|r| r["peer_name"].as_str().map(str::to_owned))
        .collect();
    let https_info = pond.map(|h| h.info()).unwrap_or_default();

    json!({
        "ok": true,
        "daemon": {
            "version": status.version,
            "revision": status.revision,
            "uptime_ms": status.uptime_ms,
            "key_sealing": status.key_sealing,
            "attention_count": status.attention_count,
            "counts": status.counts,
        },
        "https_trust": {
            "space_name": https_info.space_name,
            "active": https_info.active,
            "web_root_installed": https_info.system_trust.web_root_installed,
            "split_dns_configured": https_info.system_trust.split_dns_configured,
            "split_dns_method": https_info.system_trust.split_dns_method,
            "local_routes": https_info.routes.len(),
            "mesh_routes": https_info.mesh_routes.len(),
        },
        "peers": {
            "joined": joined,
            "unreachable": unreachable,
        },
        "post_quantum": {
            "quantum_ready": posture["quantum_ready"],
            "peer_kx_policy": posture["peer_transport"]["key_exchange_policy"],
            "handshakes_pq": posture["web_front_door"]["handshakes_pq"],
            "handshakes_classical": posture["web_front_door"]["handshakes_classical"],
        },
    })
}

fn resource_definitions() -> Vec<Value> {
    vec![
        json!({
            "uri": "koi://status",
            "name": "Koi Daemon Status",
            "description": "Live daemon version, state revision, table counts, counters, and attention summary.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "koi://routes",
            "name": "Active HTTPS Routes",
            "description": "Local and mesh TLS 1.3 SNI HTTPS routes, Web Root trust, and split-DNS state.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "koi://doctor",
            "name": "Host & Fleet Doctor Report",
            "description": "Structured health summary across daemon, trust, peers, attention, and post-quantum transport.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "koi://crypto/posture",
            "name": "Post-Quantum Cryptographic Posture",
            "description": "Live ML-DSA-65 / hybrid ML-KEM policy, handshake telemetry, and hardware custody capabilities.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "koi://crypto/cbom",
            "name": "CycloneDX 1.6 CBOM",
            "description": "Live CycloneDX 1.6 Cryptography Bill of Materials for this Koi daemon.",
            "mimeType": "application/vnd.cyclonedx+json"
        }),
    ]
}

fn handle_resources_read(
    kernel: &Kernel,
    caller: &CallerContext,
    req_id: Value,
    params: Value,
    pond: Option<&HttpsPondHandle>,
) -> Value {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return jsonrpc_error(
            req_id,
            ERR_INVALID_PARAMS,
            "`resources/read` requires string `uri`",
        );
    };
    let (mime, val) = match uri {
        "koi://status" => (
            "application/json",
            serde_json::to_value(kernel.status()).unwrap_or_else(|_| json!({})),
        ),
        "koi://routes" => ("application/json", build_routes_result(caller, pond)),
        "koi://doctor" => (
            "application/json",
            build_doctor_result(kernel, caller, pond),
        ),
        "koi://crypto/posture" => (
            "application/json",
            super::http::crypto_posture::build_posture_from_kernel(kernel, pond),
        ),
        "koi://crypto/cbom" => (
            "application/vnd.cyclonedx+json",
            super::http::crypto_posture::build_cbom_from_kernel(kernel),
        ),
        other => {
            return jsonrpc_error(
                req_id,
                ERR_INVALID_PARAMS,
                format!("unknown resource URI `{other}`"),
            );
        }
    };
    let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    jsonrpc_ok(
        req_id,
        json!({
            "contents": [{
                "uri": uri,
                "mimeType": mime,
                "text": text,
            }]
        }),
    )
}

fn prompt_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "diagnose-service",
            "description": "Root-cause diagnosis for a local or mesh service, container, or HTTPS route.",
            "arguments": [{
                "name": "service",
                "description": "Service name, endpoint ID, or HTTPS hostname (e.g. `grafana` or `koi.box.internal`).",
                "required": true
            }]
        }),
        json!({
            "name": "fleet-health-audit",
            "description": "Run a structured health check across Koi daemon state, peer mesh links, DNS/trust, and attention items.",
            "arguments": []
        }),
        json!({
            "name": "security-cbom-review",
            "description": "Audit live post-quantum transport posture, handshake telemetry, and CycloneDX 1.6 CBOM.",
            "arguments": []
        }),
    ]
}

fn handle_prompts_get(req_id: Value, params: Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(
            req_id,
            ERR_INVALID_PARAMS,
            "`prompts/get` requires string `name`",
        );
    };
    let args = params.get("arguments").and_then(Value::as_object);
    match name {
        "diagnose-service" => {
            let service = args
                .and_then(|m| m.get("service"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(service) = service else {
                return jsonrpc_error(
                    req_id,
                    ERR_INVALID_PARAMS,
                    "`diagnose-service` requires non-empty argument `service`",
                );
            };
            jsonrpc_ok(
                req_id,
                json!({
                    "description": format!("Diagnose `{service}` via Koi"),
                    "messages": [{
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": format!("Diagnose `{service}` on this network using Koi: (1) call `koi_find` with query `{service}` to locate matching routes and endpoints, (2) call `koi_explain` on the exact target (and with `active_check: true` if an HTTPS route exists), and (3) check `koi_recent_activity` for recent transitions. Report the root cause and exact next step.")
                        }
                    }]
                }),
            )
        }
        "fleet-health-audit" => jsonrpc_ok(
            req_id,
            json!({
                "description": "Audit local and mesh health via Koi",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": "Audit this Koi daemon and mesh: call `koi_doctor`, `koi_attention`, and `koi_routes`, then summarize daemon health, OS trust/split-DNS status, joined vs. unreachable peers, and any recommended operator action."
                    }
                }]
            }),
        ),
        "security-cbom-review" => jsonrpc_ok(
            req_id,
            json!({
                "description": "Review post-quantum cryptography posture and CycloneDX 1.6 CBOM",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": "Review this Koi node's cryptographic posture: call `koi_crypto_posture` with `include_cbom: true` and `koi_doctor`. Verify PQ-only peer key exchange, report local HTTPS PQ vs. classical handshake ratios, summarize hardware custody capabilities, and highlight any classical clients or warnings."
                    }
                }]
            }),
        ),
        other => jsonrpc_error(
            req_id,
            ERR_INVALID_PARAMS,
            format!("unknown prompt `{other}`"),
        ),
    }
}

fn tool_ok(val: Value) -> Value {
    let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": val,
        "isError": false
    })
}

fn tool_err(message: String) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": message
            }
        ],
        "isError": true
    })
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn readonly_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn tool_definitions(caller: &CallerContext) -> Vec<Value> {
    let schemas: serde_json::Map<String, Value> = Source::ALL
        .iter()
        .filter_map(|&source| {
            crate::kernel::query::QueryEngine::describe_source_tool(caller, source)
                .ok()
                .map(|tool| (source.as_str().to_owned(), tool))
        })
        .collect();
    let sources: Vec<_> = schemas.keys().collect();
    let ro = readonly_annotations();
    vec![
        json!({
            "name": "koi_status",
            "description": "Daemon status, revision, fact-table counts, and current attention count.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_query",
            "_meta": { "koi/schemas": schemas },
            "description": "Execute a read-only linqr-wire QueryRequest against one Koi fact table.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": {
                        "type": "string",
                        "enum": sources
                    },
                    "output": {
                        "type": "string",
                        "enum": ["rows", "exists", "count", "count_services"]
                    },
                    "query": {
                        "type": "object",
                        "description": "Optional WireQuery. See _meta.koi/schemas for permitted fields and operations by source."
                    }
                },
                "required": ["source"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_explain",
            "description": "Build a plain-language causal chain explaining why a service, endpoint, or host is or is not ready.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Service name, service_id, endpoint_id, selected HTTPS hostname or URL. Active checks require an exact hostname."
                    },
                    "active_check":{
                        "type":"boolean","default":false,
                        "description":"Opt in to a rate-limited system DNS, TLS and HEAD / diagnostic on an eligible route through the local Operator listener."
                    }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_attention",
            "description": "List current human-actionable attention items across observers and trust state.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_recent_activity",
            "description": "Return bounded recent operational transitions recorded by the kernel.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_ACTIVITY_LIMIT
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_find",
            "description": "Unified search across local/mesh HTTPS routes, discovered endpoints, containers, and AI/MCP services.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional case-insensitive substring filter (e.g. `grafana`, `ollama`, `mcp`)."
                    },
                    "kind": {
                        "type": "string",
                        "enum": ["all", "https", "mcp", "ai", "lan"],
                        "default": "all"
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 50
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_routes",
            "description": "List active local and mesh TLS 1.3 HTTPS routes along with OS Web Root trust and split-DNS state.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_doctor",
            "description": "Structured host and mesh health diagnostics (daemon, trust, split-DNS, peers, post-quantum posture, attention).",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_crypto_posture",
            "description": "Live post-quantum cryptographic posture, PQ vs. classical handshake telemetry, custody summary, and optional CycloneDX 1.6 CBOM.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_cbom": {
                        "type": "boolean",
                        "default": false,
                        "description": "Include the full CycloneDX 1.6 CBOM document in the response."
                    }
                },
                "additionalProperties": false
            }
        }),
    ]
}

#[cfg(test)]
mod size_tests {
    use super::*;
    #[test]
    fn blocking_input_caps_the_same_frame_before_dispatch() {
        let input = vec![b'x'; 3 * 1024 * 1024];
        let mut line = String::new();
        let mut stream = input.as_slice();
        assert_eq!(
            read_stdio_line(&mut stream, &mut line).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(line.len(), LINE_LIMIT as usize + 1);
        assert_eq!(stream.len(), input.len() - line.len());
    }
    #[tokio::test]
    async fn oversized_stdio_frame_is_not_dispatched() {
        let input = vec![b' '; 1024 * 1024 + 1];
        let error = serve_io(
            Kernel::new(),
            CallerContext::local_operator(),
            input.as_slice(),
            tokio::io::sink(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}

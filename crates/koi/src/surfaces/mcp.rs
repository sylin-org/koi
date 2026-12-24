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
                "capabilities": {
                    "tools": {}
                }
            }),
        ),
        "ping" => jsonrpc_ok(req_id, json!({})),
        "tools/list" => jsonrpc_ok(req_id, json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tools_call(kernel, &agent_caller, req_id, params, pond),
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
    CallerContext {
        principal: caller.principal.clone(),
        role: Role::AgentRead,
        network_scope: caller.network_scope.clone(),
        allowed_owner_prefix: None,
    }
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
        other => jsonrpc_error(
            req_id,
            ERR_INVALID_PARAMS,
            format!("unknown tool `{other}`"),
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

fn tool_definitions() -> Vec<Value> {
    let sources: Vec<&str> = Source::ALL.iter().map(|s| s.as_str()).collect();
    vec![
        json!({
            "name": "koi_status",
            "description": "Daemon status, revision, fact-table counts, and current attention count.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_query",
            "description": "Execute a read-only linqr-wire QueryRequest against one Koi fact table.",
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
                        "description": "Optional WireQuery filter, order_by, select, skip, take."
                    }
                },
                "required": ["source"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_explain",
            "description": "Build a plain-language causal chain explaining why a service, endpoint, or host is or is not ready.",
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
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "koi_recent_activity",
            "description": "Return bounded recent operational transitions recorded by the kernel.",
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

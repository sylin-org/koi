//! Agentic & human-friendly CLI helpers: `koi find`, `koi posture`, and `koi mcp-config`.

use super::fetch_local_http;
use super::fetch_local_http_get;
use serde_json::{Value, json};

pub async fn run_find(
    url: &str,
    query: Option<&str>,
    kind: &str,
    limit: u64,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Route directly through the daemon's read-only MCP `koi_find` tool so CLI
    // and MCP always return the exact same unified projection.
    let rpc = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "koi_find",
            "arguments": {
                "query": query.unwrap_or(""),
                "kind": kind,
                "limit": limit,
            }
        }
    });
    let body = serde_json::to_vec(&rpc)?;
    let resp = fetch_local_http(url, "POST", "/v1/mcp", Some(body)).await?;
    let val: Value = serde_json::from_slice(&resp)?;
    if let Some(err) = val.get("error") {
        return Err(format!("koi find failed: {err}").into());
    }
    let structured = &val["result"]["structuredContent"];
    if as_json {
        println!("{}", serde_json::to_string_pretty(structured)?);
        return Ok(());
    }
    let items = structured["items"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        println!("No matching services or routes found.");
        return Ok(());
    }
    for item in items {
        let kind_label = item["kind"].as_str().unwrap_or("item");
        let name = item["name"].as_str().unwrap_or("-");
        let dest = item["url"]
            .as_str()
            .or_else(|| item["address"].as_str())
            .unwrap_or("-");
        let host = item["machine"]
            .as_str()
            .or_else(|| item["host"].as_str())
            .unwrap_or("-");
        let extra = item["source"]
            .as_str()
            .or_else(|| item["origin"].as_str())
            .unwrap_or("");
        println!("{kind_label:16} {name:24} {dest:44} ({host} · {extra})");
    }
    Ok(())
}

pub async fn run_posture(url: &str, cbom: bool) -> Result<(), Box<dyn std::error::Error>> {
    let path = if cbom {
        "/v1/crypto/cbom"
    } else {
        "/v1/crypto/posture"
    };
    let bytes = fetch_local_http_get(url, path).await?;
    let val: Value = serde_json::from_slice(&bytes)?;
    println!("{}", serde_json::to_string_pretty(&val)?);
    Ok(())
}

pub fn render_mcp_config(url: &str, client: &str, http: bool) -> String {
    let mcp_url = format!("{}/v1/mcp", url.trim_end_matches('/'));
    match (client, http) {
        ("claude", false) => "claude mcp add koi -- koi mcp-serve\n".to_owned(),
        ("claude", true) => format!("claude mcp add --transport http koi {mcp_url}\n"),
        (_, true) => {
            let doc = json!({
                "mcpServers": {
                    "koi": {
                        "type": "http",
                        "url": mcp_url
                    }
                }
            });
            format!(
                "{}\n",
                serde_json::to_string_pretty(&doc).unwrap_or_default()
            )
        }
        (_, false) => {
            let doc = json!({
                "mcpServers": {
                    "koi": {
                        "command": "koi",
                        "args": ["mcp-serve"]
                    }
                }
            });
            format!(
                "{}\n",
                serde_json::to_string_pretty(&doc).unwrap_or_default()
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_config_renders_stdio_and_http_snippets() {
        let stdio = render_mcp_config("http://127.0.0.1:5641", "generic", false);
        assert!(stdio.contains("\"command\": \"koi\""));
        assert!(stdio.contains("\"mcp-serve\""));

        let http = render_mcp_config("http://127.0.0.1:5641", "cursor", true);
        assert!(http.contains("http://127.0.0.1:5641/v1/mcp"));

        let claude = render_mcp_config("http://127.0.0.1:5641", "claude", false);
        assert_eq!(claude.trim(), "claude mcp add koi -- koi mcp-serve");
    }
}

use super::*;

pub(super) async fn serve_mcp_stdio_proxy(
    base_url: &str,
    scope: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let base_url = base_url.to_owned();
    let scope = scope.map(str::to_owned);
    let handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;

        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        let mut line = String::new();
        let client = operator_client(&base_url)?;
        loop {
            let bytes = crate::surfaces::mcp::read_stdio_line(&mut reader, &mut line)?;
            if bytes == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: serde_json::Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(err) => {
                    let err_resp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": serde_json::Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {err}") }
                    });
                    writeln!(writer, "{err_resp}")?;
                    writer.flush()?;
                    continue;
                }
            };
            let req_id = parsed.get("id").cloned();
            let is_notification = req_id.is_none()
                || parsed.get("method").and_then(serde_json::Value::as_str)
                    == Some("notifications/initialized");

            let resp = handle.block_on(client.request_bytes(
                "POST",
                "/v1/mcp",
                Some(trimmed.as_bytes().to_vec()),
                scope.as_deref(),
            ));
            match resp {
                Ok(resp_bytes) => {
                    if !is_notification && !resp_bytes.is_empty() {
                        writer.write_all(&resp_bytes)?;
                        if !resp_bytes.ends_with(b"\n") {
                            writer.write_all(b"\n")?;
                        }
                        writer.flush()?;
                    }
                }
                Err(err) => {
                    if let Some(id) = req_id {
                        let err_resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32000,
                                "message": format!("Koi daemon at {base_url} is unavailable: {err}")
                            }
                        });
                        writeln!(writer, "{err_resp}")?;
                        writer.flush()?;
                    }
                }
            }
        }
        Ok(())
    })
    .await??;
    Ok(())
}

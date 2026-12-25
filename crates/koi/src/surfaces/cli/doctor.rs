//! Built-in host & fleet diagnostics (`koi doctor [--json]`).

use super::{fetch_local_http_get, operator_client};
use crate::surfaces::https::HttpsInfoResponse;
use koi_wire::{QueryOutput, QueryRequest, Source};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckLevel {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub level: CheckLevel,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
}

pub async fn run(url: &str, as_json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut checks = Vec::new();
    let client = operator_client(url)?;

    let status = match client.status().await {
        Ok(s) => {
            let rev = s
                .build
                .as_ref()
                .and_then(|b| b.git_revision.as_deref())
                .map(|r| r.chars().take(8).collect::<String>())
                .unwrap_or_else(|| "unknown".to_owned());
            let sealing = s
                .key_sealing
                .as_ref()
                .map(|k| format!("{k:?}").to_lowercase())
                .unwrap_or_else(|| "unknown".to_owned());
            checks.push(DoctorCheck {
                name: "daemon",
                level: CheckLevel::Ok,
                detail: format!(
                    "Koi {} (git {rev}, rev #{}, sealing={sealing}, uptime={}s)",
                    s.version,
                    s.revision,
                    s.uptime_ms / 1000
                ),
            });
            Some(s)
        }
        Err(e) => {
            checks.push(DoctorCheck {
                name: "daemon",
                level: CheckLevel::Fail,
                detail: format!("Cannot reach Koi daemon at {url}: {e}"),
            });
            None
        }
    };

    if let Some(status) = status {
        // HTTPS & OS trust
        match fetch_local_http_get(url, "/v1/certmesh/https-info").await {
            Ok(bytes) => {
                if let Ok(info) = serde_json::from_slice::<HttpsInfoResponse>(&bytes) {
                    let trust = &info.system_trust;
                    let level =
                        if info.active && trust.web_root_installed && trust.split_dns_configured {
                            CheckLevel::Ok
                        } else {
                            CheckLevel::Warn
                        };
                    let space = info.space_name.as_deref().unwrap_or("outside space");
                    checks.push(DoctorCheck {
                        name: "https_trust",
                        level,
                        detail: format!(
                            "space={space}, active={}, web_root_trusted={}, split_dns={} ({}), local_routes={}, mesh_routes={}",
                            info.active,
                            trust.web_root_installed,
                            trust.split_dns_configured,
                            trust.split_dns_method,
                            info.routes.len(),
                            info.mesh_routes.len()
                        ),
                    });
                }
            }
            Err(e) => checks.push(DoctorCheck {
                name: "https_trust",
                level: CheckLevel::Warn,
                detail: format!("Could not read https-info: {e}"),
            }),
        }

        // Post-quantum posture
        match fetch_local_http_get(url, "/v1/crypto/posture").await {
            Ok(bytes) => {
                if let Ok(posture) = serde_json::from_slice::<Value>(&bytes) {
                    let pq_ready = posture["quantum_ready"].as_bool().unwrap_or(false);
                    let peer_policy = posture["peer_transport"]["key_exchange_policy"]
                        .as_str()
                        .unwrap_or("unknown");
                    let pq_hs = posture["web_front_door"]["handshakes_pq"]
                        .as_u64()
                        .unwrap_or(0);
                    let cl_hs = posture["web_front_door"]["handshakes_classical"]
                        .as_u64()
                        .unwrap_or(0);
                    checks.push(DoctorCheck {
                        name: "post_quantum",
                        level: if pq_ready && peer_policy == "pq_only" {
                            CheckLevel::Ok
                        } else {
                            CheckLevel::Warn
                        },
                        detail: format!(
                            "quantum_ready={pq_ready}, peer_kx={peer_policy}, https_handshakes={pq_hs} pq / {cl_hs} classical"
                        ),
                    });
                }
            }
            Err(e) => checks.push(DoctorCheck {
                name: "post_quantum",
                level: CheckLevel::Warn,
                detail: format!("Crypto posture unavailable: {e}"),
            }),
        }

        // Peer link & fleet health
        let links_req = QueryRequest {
            source: Source::Links,
            output: QueryOutput::Rows,
            query: Default::default(),
        };
        if let Ok(ans) = client.ask(&links_req).await {
            let rows = ans.value.as_array().cloned().unwrap_or_default();
            let joined = rows
                .iter()
                .filter(|r| {
                    r["state"].as_str() == Some("joined")
                        && r["address_proven"].as_bool() == Some(true)
                })
                .count();
            let degraded: Vec<String> = rows
                .iter()
                .filter(|r| {
                    r["state"].as_str() != Some("joined")
                        && r["address"].as_str().is_some_and(|a| !a.is_empty())
                })
                .filter_map(|r| {
                    Some(format!(
                        "{}({})",
                        r["peer_name"].as_str()?,
                        r["state"].as_str().unwrap_or("unknown")
                    ))
                })
                .collect();
            let level = if degraded.is_empty() {
                CheckLevel::Ok
            } else {
                CheckLevel::Warn
            };
            let detail = if degraded.is_empty() {
                format!("{joined} joined peer link(s) with proven PQ addresses")
            } else {
                format!(
                    "{joined} joined; unreachable/pending: {}",
                    degraded.join(", ")
                )
            };
            checks.push(DoctorCheck {
                name: "peers",
                level,
                detail,
            });
        }

        // Attention & knocks
        let attn = status.attention_count;
        let knocks = status.counts.get("knocks").copied().unwrap_or(0);
        checks.push(DoctorCheck {
            name: "attention",
            level: if attn == 0 && knocks == 0 {
                CheckLevel::Ok
            } else {
                CheckLevel::Warn
            },
            detail: format!("{attn} attention item(s), {knocks} pending knock(s)"),
        });
    }

    let ok = !checks.iter().any(|c| c.level == CheckLevel::Fail);
    let report = DoctorReport { ok, checks };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for c in &report.checks {
            let tag = match c.level {
                CheckLevel::Ok => "OK  ",
                CheckLevel::Warn => "WARN",
                CheckLevel::Fail => "FAIL",
            };
            println!("[{tag}] {:12} {}", c.name, c.detail);
        }
    }
    if !ok {
        return Err("koi doctor found failing checks".into());
    }
    Ok(())
}

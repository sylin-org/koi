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
    pub status: &'static str,
    pub client_version: &'static str,
    pub checks: Vec<DoctorCheck>,
}

fn healthy(trust: &crate::platform::SystemTrustStatus) -> bool {
    trust.web_root_installed && (trust.split_dns_configured || trust.split_dns_method == "off")
}

fn guidance(url: &str) -> String {
    let target = if url == "http://127.0.0.1:5641" {
        String::new()
    } else {
        format!(" --url {url}")
    };
    if cfg!(windows) {
        format!("Run in Administrator PowerShell: koi{target} doctor --fix")
    } else {
        format!("Run: sudo koi{target} doctor --fix")
    }
}

async fn repair(
    url: &str,
    info: &mut HttpsInfoResponse,
    elevated: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    if !info.active {
        return Ok("no active space".into());
    }
    if super::http::local_endpoint(url).is_none() {
        return Err("repair requires the daemon's numeric loopback HTTP URL".into());
    }
    if !elevated {
        return Ok(if healthy(&info.system_trust) {
            "no reported drift".into()
        } else {
            guidance(url)
        });
    }
    // A cached success cannot prove that the OS kept the rule. Ask the
    // serialized worker to audit the live state and return its post-check.
    let client = operator_client(url)?.with_timeouts(koi_wire::ClientTimeouts {
        request: std::time::Duration::from_secs(50),
        ..Default::default()
    });
    let bytes = client
        .request_bytes("POST", "/v1/certmesh/trust/reconcile", None, None)
        .await?;
    let after: crate::platform::SystemTrustStatus = serde_json::from_slice(&bytes)?;
    info.system_trust = after;
    if !healthy(&info.system_trust) {
        return Err(format!("repair incomplete: {}", info.system_trust.detail).into());
    }
    Ok(info.system_trust.detail.clone())
}

pub async fn run(url: &str, as_json: bool, fix: bool) -> Result<(), Box<dyn std::error::Error>> {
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
                level: if s.version == env!("CARGO_PKG_VERSION") {
                    CheckLevel::Ok
                } else {
                    CheckLevel::Warn
                },
                detail: format!(
                    "Koi {} (CLI {}) (git {rev}, rev #{}, sealing={sealing}, uptime={}s)",
                    s.version,
                    env!("CARGO_PKG_VERSION"),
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
                if let Ok(mut info) = serde_json::from_slice::<HttpsInfoResponse>(&bytes) {
                    let (note, failed) = if fix && info.active {
                        match repair(url, &mut info, crate::platform::is_process_elevated()).await {
                            Ok(message) => (format!("; {message}"), false),
                            Err(e) => (format!("; {e}"), true),
                        }
                    } else {
                        (String::new(), false)
                    };
                    let trust = &info.system_trust;
                    let note = if info.active
                        && !trust.web_root_installed
                        && trust.detail.contains("Another CA is recorded")
                    {
                        let pin = fetch_local_http_get(url, "/v1/certmesh/web-root")
                            .await
                            .ok()
                            .and_then(|bytes| {
                                crate::web_pki::certificate(std::str::from_utf8(&bytes).ok()?)
                            })
                            .map(|der| crate::web_pki::sha256_hex(&der))
                            .unwrap_or_else(|| "<verified DER digest>".into());
                        format!(
                            "{note}. A different managed root owns this suffix. Verify the new DER SHA-256 with a keeper before running as administrator: koi trust install --replace --expect-sha256 {pin}"
                        )
                    } else if info.active && !trust.web_root_installed {
                        format!("{note}. {}", guidance(url))
                    } else {
                        note
                    };
                    let degraded = [
                        crate::platform::DnsMethod::CompetingDns,
                        crate::platform::DnsMethod::NrptUnavailable,
                    ]
                    .iter()
                    .any(|m| trust.split_dns_method == m.label());
                    let note = if degraded || trust.split_dns_method == "retrying" {
                        format!("{note}. {}", trust.detail)
                    } else if trust.split_dns_method == "off" {
                        format!("{note}. OS DNS disabled by policy")
                    } else {
                        note
                    };
                    let level = if failed {
                        CheckLevel::Fail
                    } else if info.active && healthy(trust) && !degraded {
                        CheckLevel::Ok
                    } else {
                        CheckLevel::Warn
                    };
                    let space = info.space_name.as_deref().unwrap_or("outside space");
                    checks.push(DoctorCheck {
                        name: "https_trust",
                        level,
                        detail: format!(
                            "space={space}, active={}, web_root_trusted={}, split_dns={} ({}), local_routes={}, mesh_routes={}{note}",
                            info.active,
                            trust.web_root_installed,
                            trust.split_dns_configured,
                            trust.split_dns_method,
                            info.routes.len(),
                            info.mesh_routes.len()
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "https_trust",
                        level: if fix {
                            CheckLevel::Fail
                        } else {
                            CheckLevel::Warn
                        },
                        detail: "invalid HTTPS status or missing Operator access".into(),
                    });
                }
            }
            Err(e) => checks.push(DoctorCheck {
                name: "https_trust",
                level: if fix {
                    CheckLevel::Fail
                } else {
                    CheckLevel::Warn
                },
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
                } else {
                    checks.push(DoctorCheck {
                        name: "post_quantum",
                        level: CheckLevel::Warn,
                        detail: "Cannot read the daemon posture response.".into(),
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
        let peers = crate::surfaces::diagnosis::Peers::read(client.ask(&links_req).await.ok());
        checks.push(DoctorCheck {
            name: "peers",
            level: if peers.complete && peers.unreachable.is_empty() {
                CheckLevel::Ok
            } else {
                CheckLevel::Warn
            },
            detail: peers.detail(),
        });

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
    let status = if !ok {
        "failed"
    } else if checks.iter().any(|c| c.level == CheckLevel::Warn) {
        "degraded"
    } else {
        "healthy"
    };
    let report = DoctorReport {
        ok,
        checks,
        status,
        client_version: env!("CARGO_PKG_VERSION"),
    };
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_os_dns_needs_no_repair_but_root_trust_still_matters() {
        let mut trust = crate::platform::SystemTrustStatus {
            split_dns_method: "off".into(),
            ..Default::default()
        };
        assert!(!healthy(&trust));
        trust.web_root_installed = true;
        assert!(healthy(&trust));
        trust.split_dns_method = "retrying".into();
        assert!(!healthy(&trust));
    }

    #[tokio::test]
    async fn doctor_fix_reports_the_worker_post_check_even_if_cached_status_was_healthy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let app = axum::Router::new().route(
            "/v1/certmesh/trust/reconcile",
            axum::routing::post(|| async {
                axum::Json(crate::platform::SystemTrustStatus {
                    web_root_installed: true,
                    split_dns_configured: true,
                    detail: "hosts fence repaired".into(),
                    ..Default::default()
                })
            }),
        );
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let mut info = HttpsInfoResponse {
            active: true,
            ..Default::default()
        };
        info.system_trust.web_root_installed = true;
        info.system_trust.split_dns_configured = true;
        assert_eq!(
            repair(&url, &mut info, true).await.expect("verified"),
            "hosts fence repaired"
        );
        task.abort();
    }

    #[tokio::test]
    async fn doctor_fix_unprivileged_reports_one_command_without_writing() {
        let mut info = HttpsInfoResponse {
            active: true,
            ..Default::default()
        };
        let url = "http://127.0.0.1:4567";
        let message = repair(url, &mut info, false).await.expect("guidance");
        assert!(message.ends_with("koi --url http://127.0.0.1:4567 doctor --fix"));
        assert_eq!(message.matches("doctor --fix").count(), 1);
        info.system_trust.web_root_installed = true;
        info.system_trust.split_dns_configured = true;
        assert_eq!(
            repair(url, &mut info, false).await.expect("healthy"),
            "no reported drift"
        );
        assert!(
            repair("http://example.invalid", &mut info, true)
                .await
                .is_err()
        );
        info.active = false;
        assert_eq!(
            repair(url, &mut info, true).await.expect("inactive"),
            "no active space"
        );
    }
}

#![allow(clippy::unwrap_used)]

use futures_util::StreamExt;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, header};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use koi::certmesh::{
    AdmitBatchRequest, AdmitBatchResponse, CertmeshService, FoundSpaceRequest, FoundSpaceResponse,
    InviteRequest, InviteResponse, JoinSpaceRequest, RemoveMemberRequest,
};
use koi::kernel::Kernel;
use koi::kernel::grant::CallerContext;
use koi::surfaces::http::{self, HttpProviders};
use koi_roster::RosterMode;
use koi_wire::{KoiClient, QueryOutput, QueryRequest, Source};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

async fn http_req(
    method: Method,
    url: &str,
    body: Option<Value>,
) -> (StatusCode, hyper::HeaderMap, Vec<u8>) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let mut b = Request::builder().method(method).uri(url);
    let payload = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(&v).unwrap())
        }
        None => Bytes::new(),
    };
    let resp = client
        .request(b.body(Full::new(payload)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

#[tokio::test]
async fn full_certmesh_ceremony_ui_pond_and_mcp_http_end_to_end() {
    let kernel_a = Kernel::new();
    let certmesh_a = CertmeshService::new(Arc::clone(&kernel_a), "founder-pc").unwrap();

    let kernel_b = Kernel::new();
    let certmesh_b = CertmeshService::new(Arc::clone(&kernel_b), "nas-box").unwrap();

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let providers_a = HttpProviders {
        certmesh: Some(Arc::clone(&certmesh_a)),
        ..HttpProviders::default()
    };

    let mgmt = http::bind_and_serve_with_providers(
        bind,
        Arc::clone(&kernel_a),
        providers_a.clone(),
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let pond = http::bind_and_serve_with_providers(
        bind,
        Arc::clone(&kernel_a),
        providers_a,
        CallerContext::pond_read_only(),
    )
    .await
    .unwrap();

    let base = format!("http://{}", mgmt.addr);
    let pond_base = format!("http://{}", pond.addr);
    let client = KoiClient::new(base.clone());

    // 1. Verify Night-Garden UI & mascot PNG + Pond read-only UI + CSP header.
    let (st, hdrs, html_bytes) = http_req(Method::GET, &format!("{base}/ui"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(hdrs.contains_key(header::CONTENT_SECURITY_POLICY));
    let html = String::from_utf8(html_bytes).unwrap();
    assert!(html.contains("Certmesh") && html.contains("/assets/koi.png"));

    assert_eq!(
        hdrs[header::CONTENT_SECURITY_POLICY],
        koi::surfaces::ui::ui_csp_header()
    );
    for server in [&base, &pond_base] {
        for (name, src) in koi::surfaces::ui::MODULES {
            let (status, headers, body) =
                http_req(Method::GET, &format!("{server}/assets/ui/{name}"), None).await;
            if server == &pond_base && matches!(*name, "operator.js" | "machines.js") {
                assert_eq!(status, StatusCode::NOT_FOUND);
            } else {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(
                    headers[header::CONTENT_TYPE],
                    "text/javascript; charset=utf-8"
                );
                assert_eq!(body, src.as_bytes());
            }
        }
        let (status, headers, body) =
            http_req(Method::GET, &format!("{server}/assets/styles.css"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "text/css; charset=utf-8");
        assert_eq!(body, koi::surfaces::ui::SHARED_CSS.as_bytes());
    }
    let (st, _, png_bytes) = http_req(Method::GET, &format!("{base}/assets/koi.png"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(png_bytes.starts_with(b"\x89PNG"));

    let (st, _, pond_html_bytes) = http_req(Method::GET, &format!("{pond_base}/ui"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        String::from_utf8(pond_html_bytes)
            .unwrap()
            .contains("Read-only LAN view")
    );

    // 2. Open live SSE watch on `knocks` before founding & inviting.
    let mut knocks_watch = client
        .watch(&QueryRequest {
            source: Source::Knocks,
            output: QueryOutput::Count,
            query: Default::default(),
        })
        .await
        .unwrap();
    let init_knocks = tokio::time::timeout(Duration::from_secs(2), knocks_watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(init_knocks.value, json!(0));

    // 3. Ceremony 1: Found a new private space over HTTP.
    let (st, _, body) = http_req(
        Method::POST,
        &format!("{base}/v1/certmesh/create"),
        Some(
            serde_json::to_value(FoundSpaceRequest {
                name: "Home Lab".into(),
                suffix: "home.internal".into(),
                mode: RosterMode::Automatic,
                recovery_words: None,
                machine_name: Some("founder-pc".into()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let founded: FoundSpaceResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(founded.recovery_words.len(), 24);
    assert_eq!(founded.epoch, 0);

    // 4. Ceremony 2: Open invite -> machine B creates JoinRequest -> knocks -> live watch emits 1!
    let (st, _, body) = http_req(
        Method::POST,
        &format!("{base}/v1/certmesh/invite"),
        Some(
            serde_json::to_value(InviteRequest {
                keeper_hints: vec!["192.168.1.10:5642".into()],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let invite: InviteResponse = serde_json::from_slice(&body).unwrap();
    assert!(invite.join_string.starts_with("koi-join:v1:"));

    let join_b = certmesh_b
        .join_space(JoinSpaceRequest {
            join_string: invite.join_string,
            machine_name: Some("nas-box".into()),
            address_hint: Some("192.168.1.20:5642".into()),
        })
        .unwrap();
    let req_id = join_b.request.request_id.clone();

    let (st, _, knock_body) = http_req(
        Method::POST,
        &format!("{base}/v1/certmesh/knock"),
        Some(serde_json::to_value(&join_b.request).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let knock_json: Value = serde_json::from_slice(&knock_body).unwrap();
    assert_eq!(knock_json["evidence_kind"], json!("invite"));

    let live_knock_count = tokio::time::timeout(Duration::from_secs(2), knocks_watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(live_knock_count.value, json!(1));

    // 5. Ceremony 3: Batch admit -> 2 machines listed, 1 link created, knocks clears to 0!
    let (st, _, admit_body) = http_req(
        Method::POST,
        &format!("{base}/v1/certmesh/admit"),
        Some(
            serde_json::to_value(AdmitBatchRequest {
                request_ids: vec![req_id],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let admitted: AdmitBatchResponse = serde_json::from_slice(&admit_body).unwrap();
    assert_eq!(admitted.admitted, 1);

    let cleared_knocks = tokio::time::timeout(Duration::from_secs(2), knocks_watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(cleared_knocks.value, json!(0));

    // Machine B adopts the proof chain and sees both machines!
    certmesh_b.apply_proof_chain(&admitted.proof_chain).unwrap();
    let b_machines = kernel_b
        .ask(
            &CallerContext::local_operator(),
            &QueryRequest::rows(Source::Machines),
        )
        .unwrap();
    assert_eq!(b_machines.value.as_array().unwrap().len(), 2);

    // 6. Ceremony 4: Preview removal -> Confirm removal -> link immediately deleted!
    let (st, _, preview_body) = http_req(
        Method::GET,
        &format!(
            "{base}/v1/certmesh/remove-preview/{}",
            join_b.machine_key_id
        ),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let preview: Value = serde_json::from_slice(&preview_body).unwrap();
    assert_eq!(preview["target_name"], json!("nas-box"));

    let (st, _, _) = http_req(
        Method::POST,
        &format!("{base}/v1/certmesh/remove"),
        Some(
            serde_json::to_value(RemoveMemberRequest {
                machine_key_id: join_b.machine_key_id.clone(),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let links_after = client
        .ask(&QueryRequest::rows(Source::Links))
        .await
        .unwrap();
    assert_eq!(links_after.value.as_array().unwrap().len(), 0);

    // 7. Pond MUST reject Certmesh & MCP endpoints with 403!
    let (st, _, _) = http_req(
        Method::POST,
        &format!("{pond_base}/v1/certmesh/invite"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = http_req(
        Method::POST,
        &format!("{pond_base}/v1/mcp"),
        Some(json!({"jsonrpc":"2.0","id":1,"method":"initialize"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 8. Management Streamable HTTP MCP works cleanly!
    let (st, _, mcp_body) = http_req(
        Method::POST,
        &format!("{base}/v1/mcp"),
        Some(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mcp_json: Value = serde_json::from_slice(&mcp_body).unwrap();
    assert_eq!(mcp_json["result"]["tools"].as_array().unwrap().len(), 9);

    mgmt.shutdown().await;
    pond.shutdown().await;
}

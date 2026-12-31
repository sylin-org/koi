//! The published examples are executable inputs to the daemon, not snapshots
//! produced by a second implementation of its endpoints.
#![allow(clippy::unwrap_used)]

#[path = "support/lan.rs"]
mod lan;
#[path = "support/yaml.rs"]
mod yaml;

use koi::{
    certmesh::{CertmeshNode, FoundSpaceRequest},
    kernel::{Kernel, grant::CallerContext},
    network::dns::DnsZone,
    surfaces::{
        http::{HttpProviders, bind_and_serve_with_providers},
        https::HttpsPondHandle,
    },
};
use koi_wire::{ClientError, KoiClient, member::Preface};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, path::Path, sync::Arc, time::Duration};

fn api() -> Value {
    yaml::parse(include_str!("../../../docs/spec/openapi-v1.yaml"))
}
fn resolve<'a>(doc: &'a Value, mut schema: &'a Value) -> &'a Value {
    while let Some(path) = schema.get("$ref").and_then(Value::as_str) {
        schema = doc
            .pointer(path.strip_prefix('#').unwrap())
            .unwrap_or_else(|| panic!("missing ref {path}"));
    }
    schema
}

fn check_type(tag: &str, v: &Value) -> bool {
    match tag {
        "string" => v.is_string(),
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "integer" => v.is_u64() || v.is_i64(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        other => panic!("unhandled schema type {other}"),
    }
}

// Validate the structural subset used by these HTTP fixtures. The real wire
// parser handles framing and canonical label / key ID checks for IPC.
fn accepts(doc: &Value, schema: &Value, v: &Value) -> bool {
    let s = resolve(doc, schema);
    assert!(s.is_object(), "missing schema for {v}");
    if let Some(alts) = s["oneOf"].as_array() {
        return alts.iter().filter(|alt| accepts(doc, alt, v)).count() == 1;
    }
    if s.get("const").is_some_and(|c| c != v)
        || s["enum"].as_array().is_some_and(|set| !set.contains(v))
    {
        return false;
    }
    if let Some(tag) = s["type"].as_str()
        && !check_type(tag, v)
    {
        return false;
    }
    if let Some(tags) = s["type"].as_array()
        && !tags.iter().any(|t| check_type(t.as_str().unwrap(), v))
    {
        return false;
    }
    match v {
        Value::Object(map) => {
            if let Some(keys) = s["required"].as_array()
                && keys.iter().any(|k| !map.contains_key(k.as_str().unwrap()))
            {
                return false;
            }
            map.iter().all(|(k, val)| match s["properties"].get(k) {
                Some(sub) => accepts(doc, sub, val),
                None if s["additionalProperties"].is_object() => {
                    accepts(doc, &s["additionalProperties"], val)
                }
                None => s["additionalProperties"] != false,
            })
        }
        Value::Array(items) => {
            s["maxItems"]
                .as_u64()
                .is_none_or(|limit| items.len() as u64 <= limit)
                && s["minItems"]
                    .as_u64()
                    .is_none_or(|min| items.len() as u64 >= min)
                && s.get("items")
                    .is_none_or(|sub| items.iter().all(|v| accepts(doc, sub, v)))
        }
        Value::Number(n) => {
            s["minimum"]
                .as_u64()
                .is_none_or(|min| n.as_u64().is_some_and(|i| i >= min))
                && s["maximum"]
                    .as_u64()
                    .is_none_or(|max| n.as_u64().is_some_and(|i| i <= max))
        }
        _ => true,
    }
}

fn check_refs(doc: &Value, node: &Value) {
    match node {
        Value::Object(map) => {
            resolve(doc, node);
            for child in map.values() {
                check_refs(doc, child)
            }
        }
        Value::Array(list) => {
            for child in list {
                check_refs(doc, child)
            }
        }
        _ => {}
    }
}

#[test]
fn every_router_operation_is_in_the_spec() {
    let doc = api();
    assert_eq!(doc["openapi"], "3.1.0");
    check_refs(&doc, &doc);
    let routes = include_str!("../src/surfaces/http/mod.rs")
        .split_whitespace()
        .collect::<String>();
    let mut actual = BTreeSet::new();
    for route in routes.split(".route(\"/v1/").skip(1) {
        let (path, methods) = route.split_once("\",").unwrap();
        let methods = methods.split("))").next().unwrap();
        for verb in ["get", "put", "delete", "post", "patch"] {
            if methods.contains(&format!("{verb}(")) {
                actual.insert((format!("/v1/{path}"), verb.to_owned()));
            }
        }
    }
    let mut documented = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (verb, op) in item.as_object().unwrap() {
            assert!(!op["x-koi-roles"].as_array().unwrap().is_empty());
            let success = match (path.as_str(), verb.as_str()) {
                ("/v1/machine/invalidate", "post") => "202",
                _ => "200",
            };
            assert!(
                op["responses"][success].is_object(),
                "{verb} {path} must document {success}"
            );
            documented.insert((path.clone(), verb.clone()));
        }
    }
    assert_eq!(actual, documented);
    let dns = &doc["components"]["schemas"]["DnsRecordSpec"];
    assert!(!accepts(
        &doc,
        dns,
        &json!({"name":"sample","rtype":"A","value":"192.0.2.1","ttl":60})
    ));
}

fn ipc(doc: &Value, case: &Value) {
    for valid in case["valid"].as_array().unwrap() {
        let line = valid["line"].as_str().unwrap();
        let parsed = Preface::parse(line).expect("valid preface");
        assert_eq!(parsed.line(), line);
        let schema = match parsed {
            Preface::Member { .. } => "MemberPreface",
            Preface::Connect { .. } => "ConnectPreface",
            Preface::Accept { .. } => continue,
        };
        assert_eq!(
            doc["components"]["schemas"][schema]["maxLength"],
            koi_wire::member::MAX_LINE_BYTES
        );
        assert_eq!(valid["ready"], format!("READY {line}"));
    }
    for invalid in case["invalid"].as_array().unwrap() {
        assert!(Preface::parse(invalid.as_str().unwrap()).is_none());
    }
}

async fn execute(doc: &Value, client: &KoiClient, step: &Value) -> Value {
    let path = step["path"].as_str().unwrap();
    let key = if path.starts_with("/v1/explain/") {
        "/v1/explain/{target}"
    } else {
        path
    };
    let method = step["method"].as_str().unwrap();
    let op = &doc["paths"][key][method.to_ascii_lowercase()];
    assert!(op.is_object(), "{method} {key}");
    assert_eq!(op.get("requestBody").is_some(), step.get("body").is_some());
    let payload = step.get("body").map(|body| {
        let schema = &op["requestBody"]["content"]["application/json"]["schema"];
        assert!(
            accepts(doc, schema, body),
            "invalid {method} {key} request {body}"
        );
        serde_json::to_vec(body).unwrap()
    });
    let (status, bytes) = match client.request_bytes(method, path, payload, None).await {
        Ok(bytes) => (200, bytes),
        Err(ClientError::Api { status, body }) => (status, body.into_bytes()),
        Err(error) => panic!("{key}: {error}"),
    };
    let response: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        u64::from(status),
        step["status"].as_u64().unwrap_or(200),
        "{path}: {response}"
    );
    let output = resolve(doc, &op["responses"][status.to_string()]);
    let schema = &output["content"]["application/json"]["schema"];
    assert!(
        accepts(doc, schema, &response),
        "invalid response {key} {status}: {response}"
    );
    if let Some(expected) = step["expect"].as_object() {
        for (pointer, value) in expected {
            assert_eq!(response.pointer(pointer), Some(value), "{path} {response}");
        }
    }
    if let Some(layers) = step["layers"].as_array() {
        for layer in layers {
            assert!(
                response["steps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["layer"] == layer[0]
                        && (layer[1].is_null() || s["status"] == layer[1])
                        && s["detail"]
                            .as_str()
                            .unwrap()
                            .contains(layer[2].as_str().unwrap())),
                "missing {layer} in {response}"
            );
        }
    }
    if path == "/v1/query"
        && let Some(rows) = response["value"].as_array()
    {
        let source = step["body"]["source"].as_str().unwrap();
        let row = &doc["components"]["schemas"]["Answer"]["x-row-schemas"][source];
        for v in rows {
            assert!(accepts(doc, row, v), "{source} {v}");
        }
    }
    response
}

async fn scenario(doc: &Value, case: &Value) {
    let kernel = Kernel::new();
    let _link = lan::fixture_lan(&kernel);
    let addr = "127.0.0.1:0".parse().unwrap();
    let dns = DnsZone::new("internal", kernel.clone());
    let mut providers = HttpProviders {
        udp: Some(koi::network::udp::UdpHub::new(kernel.clone())),
        dns_zone: Some(dns.clone()),
        ..Default::default()
    };
    let tmp = tempfile::tempdir().unwrap();
    if case["fault"] == "dns_persist" {
        let dir = koi::kernel::persist::StateDir::open(tmp.path()).unwrap();
        dns.attach_state_dir(Arc::new(dir)).unwrap();
        fs::create_dir(tmp.path().join("dns_records.json")).unwrap();
    }
    if case["scenario"] == "routes" {
        let dir = koi::kernel::persist::StateDir::open(tmp.path()).unwrap();
        let node = CertmeshNode::start(addr, "node", kernel.clone(), Some(Arc::new(dir))).unwrap();
        let found = node
            .found_space(FoundSpaceRequest {
                name: "fixture".into(),
                suffix: "internal".into(),
                machine_name: Some("node".into()),
                mode: koi_roster::RosterMode::Manual,
                recovery_words: None,
            })
            .unwrap();
        // Use real admission so later projections cannot erase a synthetic machine row.
        let key = koi_roster::KeyPair::generate().unwrap();
        let knock = koi_roster::JoinRequest::create(
            &koi_roster::SpacePin(found.pin),
            case["member"].as_str().unwrap().into(),
            &key,
            None,
            kernel.now_ms(),
            None,
        )
        .unwrap();
        let row = node.receive_knock(knock).unwrap();
        node.admit_batch(koi::certmesh::AdmitBatchRequest {
            request_ids: vec![row.request_id],
        })
        .unwrap();
        let https = HttpsPondHandle::new();
        https.arm(Some(addr), Some(addr), node.clone(), dns, kernel.clone());
        providers.https_pond = Some(https);
        providers.certmesh_node = Some(node);
    }
    let mgmt = bind_and_serve_with_providers(
        addr,
        kernel.clone(),
        providers.clone(),
        CallerContext::local_operator(),
    )
    .await
    .unwrap();
    let pond = bind_and_serve_with_providers(
        addr,
        kernel.clone(),
        providers.clone(),
        CallerContext::pond_read_only(),
    )
    .await
    .unwrap();
    let op = KoiClient::new(format!("http://{}", mgmt.addr));
    let guest = KoiClient::new(format!("http://{}", pond.addr));
    let steps = case["steps"].as_array().unwrap();
    assert!(!steps.is_empty());
    for step in steps {
        let before = kernel.store().revision();
        let client = if step["role"] == "pond" { &guest } else { &op };
        let result = execute(doc, client, step).await;
        if step["status"] == 500 {
            assert_eq!(kernel.store().revision(), before);
        }
        match step["revision"].as_str() {
            Some("same") => assert_eq!(result["revision"], before),
            Some("advance") => assert!(result["revision"].as_u64().unwrap() > before),
            other => assert!(other.is_none()),
        }
        if let Some(host) = step["settle"].as_str() {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !op
                    .explain(host)
                    .await
                    .unwrap()
                    .steps
                    .iter()
                    .any(|s| s.layer == "route")
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("missing route {host}"));
        }
    }
    if let Some(https) = providers.https_pond {
        https.shutdown().await;
    }
    if let Some(node) = providers.certmesh_node {
        node.shutdown().await;
    }
    mgmt.shutdown().await;
    pond.shutdown().await;
}

#[tokio::test]
async fn replay_every_published_fixture() {
    let doc = api();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/conformance");
    let mut seen = BTreeSet::new();
    for entry in fs::read_dir(directory).unwrap() {
        let file = entry.unwrap().path();
        assert_eq!(file.extension().unwrap(), "json");
        seen.insert(file.file_stem().unwrap().to_str().unwrap().to_owned());
        let case: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        match case["scenario"].as_str().unwrap() {
            "ipc" => ipc(&doc, &case),
            "http" | "routes" => scenario(&doc, &case).await,
            _ => panic!("unknown fixture {file:?}"),
        }
    }
    for key in [
        "replacement",
        "coverage",
        "batch",
        "member",
        "explain",
        "records",
        "persistence",
    ] {
        assert!(seen.contains(key));
    }
}

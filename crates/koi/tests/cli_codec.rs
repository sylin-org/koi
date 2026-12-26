use clap::Parser;
use koi::kernel::{
    Kernel,
    codec::{parse_shell_query, shell_cache, write_answer},
    grant::CallerContext,
};
use koi::surfaces::{cli::Cli, http};
use koi_wire::{QueryRequest, Source};
use linqr_codec::{CodecError, WireFormat, WireFraming};
use serde_json::{Value, json};
use std::sync::Arc;

fn tokens(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn all_tables_and_aliases_accept_shell_clauses() {
    for &source in Source::ALL {
        let query = parse_shell_query(source, &[], "operator", 0).expect("empty query");
        assert_eq!(query, Default::default());
        for name in [
            source.as_str().to_owned(),
            source.as_str().replace('_', "-"),
        ] {
            let cmd = shell_cache("operator")
                .codec()
                .parse(&format!("{name} take 2"))
                .expect("alias");
            assert_eq!(cmd.entity, source.as_str());
            for verb in ["ask", "watch"] {
                Cli::try_parse_from(["koi", verb, &name, "take", "2", "--format", "ndjson"])
                    .expect("clap");
            }
        }
    }
    for output in ["rows", "exists", "count", "count-services"] {
        Cli::try_parse_from(["koi", "ask", "services", "--output", output])
            .expect("existing output");
    }
}

#[test]
fn clauses_preserve_literals_and_analytics() {
    let q = parse_shell_query(Source::Endpoints,&tokens("where ready = false where service_name contains Api orderby service_name select service_name, port take 20"),"operator",0).expect("query");
    let v = json!(q);
    assert_eq!(v["filter"]["and"][0]["value"], false);
    assert_eq!(v["filter"]["and"][1]["op"], "icontains");
    assert_eq!(v["order_by"][0]["field"], "service_name");
    assert_eq!(v["select"], json!(["service_name", "port"]));
    assert_eq!(q.take, Some(20));
    let q = parse_shell_query(
        Source::Services,
        &tokens("groupby project aggregate count"),
        "operator",
        0,
    )
    .expect("grouped");
    assert_eq!(json!(q)["aggregate"]["count"]["op"], "count");
    assert_eq!(json!(q)["group_by"], json!(["project"]));
    let args = ["where", "name", "=", "my app"].map(str::to_owned);
    let q = parse_shell_query(Source::Services, &args, "operator", 0).expect("quoted argument");
    assert_eq!(json!(q)["filter"]["value"], "my app");
    let q = parse_shell_query(
        Source::Attention,
        &tokens("where severity = critical"),
        "operator",
        0,
    )
    .expect("severity");
    assert_eq!(json!(q)["filter"]["value"], "critical");
}

#[test]
fn typo_spans_and_restricted_catalogs() {
    let err = parse_shell_query(
        Source::Endpoints,
        &tokens("where reday = true"),
        "operator",
        0,
    )
    .expect_err("typo");
    let span = err.span().expect("byte range");
    assert_eq!((span.start, span.end), (6, 11));
    assert!(err.to_string().contains("ready"), "{err}");
    let err = parse_shell_query(Source::Endpoints, &tokens("select owner"), "pond:lan", 1)
        .expect_err("private");
    assert!(
        matches!(err, CodecError::UnknownField{valid_fields,..} if !valid_fields.iter().any(|s|s=="owner"))
    );
    assert!(parse_shell_query(Source::Machines, &[], "workload:app", 1).is_err());
}

#[test]
fn cache_reuse_requires_same_scope_and_epoch() {
    let cache = shell_cache("operator");
    let parse = |scope, epoch| {
        cache
            .scoped(scope, epoch)
            .parse_for("services", "take 17")
            .expect("cache")
    };
    let first = parse("operator:local", 9);
    assert!(Arc::ptr_eq(&first, &parse("operator:local", 9)));
    assert!(!Arc::ptr_eq(&first, &parse("agent:lan", 9)));
    assert!(!Arc::ptr_eq(&first, &parse("operator:local", 10)));
    assert!(cache.stats().hits >= 1);
}

#[test]
fn explicit_formats_preserve_record_boundaries_and_page_tokens() {
    let mut req = QueryRequest::rows(Source::Services);
    let render = |format, framing| {
        let mut bytes = vec![];
        write_answer(&req, json!([1, 2]), format, framing, &mut bytes).expect("encode");
        bytes
    };
    assert_eq!(render(WireFormat::Json, WireFraming::BareRows), b"[1,2]");
    assert_eq!(render(WireFormat::Ndjson, WireFraming::BareRows), b"1\n2\n");
    assert_eq!(
        render(WireFormat::Cbor, WireFraming::BareRows),
        [0x82, 1, 2]
    );
    assert_eq!(render(WireFormat::CborSeq, WireFraming::BareRows), [1, 2]);
    let data = render(WireFormat::Ndjson, WireFraming::TaggedAnswer);
    assert_eq!(
        serde_json::from_slice::<Value>(&data).expect("tagged"),
        json!({"kind":"rows","data":[1,2]})
    );
    req.query.page = true;
    let mut bytes = Vec::new();
    write_answer(
        &req,
        json!({"items":[],"next_cursor":"next","has_more":true}),
        WireFormat::Json,
        WireFraming::BareRows,
        &mut bytes,
    )
    .expect("page");
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).expect("json")["data"]["next_cursor"],
        "next"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_cli_keeps_default_envelope_and_writes_binary_without_newlines() {
    let server = http::bind_and_serve(
        "127.0.0.1:0".parse().expect("bind"),
        Kernel::new(),
        CallerContext::local_operator(),
    )
    .await
    .expect("server");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_koi"))
            .env_remove("KOI_DATA_DIR")
            .args([
                "--url",
                &format!("http://{}", server.addr),
                "ask",
                "services",
            ])
            .args(args)
            .output()
            .expect("cli");
        assert!(out.status.success(), "{out:?}");
        out.stdout
    };
    let envelope: Value = serde_json::from_slice(&run(&[])).expect("legacy answer");
    assert_eq!(envelope["value"], json!([]));
    assert!(envelope["revision"].is_number());
    assert_eq!(
        run(&["where", "ready", "=", "false", "--format", "cbor"]),
        [0x80]
    );
    assert_eq!(
        run(&[
            "groupby",
            "project",
            "aggregate",
            "count",
            "--format",
            "json"
        ]),
        b"[]"
    );
    let count: Value =
        serde_json::from_slice(&run(&["--output", "count-services"])).expect("count");
    assert_eq!(count["value"], 0);
    server.shutdown().await;
}

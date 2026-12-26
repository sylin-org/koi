//! Companion environment construction shared with the process wrapper.
use super::companion::{self, Result};
use super::*;
use crate::{kernel::persist::atomic_write_bytes, platform::ca_bundle};
use std::collections::BTreeMap;

pub(super) type Vars = BTreeMap<String, String>;

pub(super) async fn environment(url: &str, client: &KoiClient) -> Result<Vars> {
    let info = companion::api(client, "GET", "/v1/certmesh/https-info", None).await?;
    let machine = info["machine_name"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(platform::detect_local_hostname);
    let suffix = info["suffix"].as_str().unwrap_or("internal");
    let mut vars = Vars::from([
        ("KOI_URL".into(), url.trim_end_matches('/').into()),
        ("KOI_MACHINE".into(), machine),
        ("KOI_SUFFIX".into(), suffix.into()),
    ]);
    if info["web_root_available"] == true {
        let (root, bundle) = companion::roots(client).await?;
        let dir = StateDir::open(std::path::absolute(ca_bundle::data_dir()?.join("certs"))?)?;
        let root_path = dir.path("koi-web-root.pem");
        let path = dir.path("ca-bundle.pem");
        atomic_write_bytes(&root_path, &root)?;
        atomic_write_bytes(&path, &bundle)?;
        vars.insert(
            "NODE_EXTRA_CA_CERTS".into(),
            root_path.to_str().ok_or("invalid root path")?.into(),
        );
        for name in [
            "KOI_CA_BUNDLE",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
        ] {
            vars.insert(
                name.into(),
                path.to_str().ok_or("invalid bundle path")?.into(),
            );
        }
    }
    Ok(vars)
}

async fn resolve(client: &KoiClient, name: &str) -> Result<String> {
    let mut req = QueryRequest::rows(Source::Services);
    req.query = linqr_wire::WireQuery {
        filter: Some(linqr_wire::WireFilter::Predicate {
            field: "name".into(),
            op: linqr_wire::WireOp::Eq,
            value: Some(serde_json::Value::String(name.into())),
        }),
        take: Some(2),
        ..Default::default()
    };
    let answer = client.ask(&req).await?;
    if answer.coverage != koi_wire::Coverage::Available {
        return Err(format!("service {name} coverage unavailable: {:?}", answer.coverage).into());
    }
    let rows: Vec<koi_wire::ServiceRow> = serde_json::from_value(answer.value)?;
    match rows.as_slice() {
        [] => Err(format!("service {name} not found").into()),
        [row]
            if row.name == name && !row.primary_url.trim().is_empty() && row.endpoint_count > 0 =>
        {
            Ok(row.primary_url.clone())
        }
        [_] => Err(format!("service {name} has no concrete endpoint").into()),
        _ => Err(format!("ambiguous service {name}").into()),
    }
}

pub(super) async fn emit(
    url: &str,
    format: EnvFormat,
    resolve_specs: Vec<String>,
    svid: Option<String>,
    aud: Option<String>,
) -> Result<()> {
    let client = companion::local(url)?;
    let mut vars = environment(url, &client).await?;
    for spec in resolve_specs {
        let (svc, var) = spec.split_once('=').ok_or("expected SERVICE=VAR")?;
        if svc.is_empty()
            || var.is_empty()
            || var.starts_with(|c: char| c.is_ascii_digit())
            || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || var.to_ascii_uppercase().starts_with("KOI_")
            || vars.keys().any(|k| k.eq_ignore_ascii_case(var))
        {
            return Err("invalid or duplicate environment variable".into());
        }
        vars.insert(var.into(), resolve(&client, svc).await?);
    }
    if let Some(workload) = svid {
        let audience =
            aud.unwrap_or_else(|| format!("koi.{}.{}", vars["KOI_MACHINE"], vars["KOI_SUFFIX"]));
        let issued = companion::mint(&client, &workload, &audience, 300).await?;
        vars.insert(
            "KOI_JWT_SVID".into(),
            issued["token"].as_str().ok_or("missing JWT")?.into(),
        );
        vars.insert(
            "KOI_JWKS_URL".into(),
            format!("{}/.well-known/jwks.json", vars["KOI_URL"]),
        );
    }
    if matches!(format, EnvFormat::Json) {
        println!("{}", serde_json::to_string(&vars)?);
        return Ok(());
    }
    let mut output = String::new();
    for (key, value) in vars {
        if value.contains(['\r', '\n', '\0']) {
            return Err("invalid line break in environment value".into());
        }
        let line = match format {
            EnvFormat::Pwsh => format!("$env:{key} = '{}'", value.replace('\'', "''")),
            EnvFormat::Sh => format!("export {key}='{}'", value.replace('\'', r"'\''")),
            EnvFormat::Dotenv => format!(
                "{key}=\"{}\"",
                value
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('$', "\\$")
                    .replace('\x60', "\\\x60")
            ),
            EnvFormat::Json => unreachable!(),
        };
        output.push_str(&line);
        output.push('\n');
    }
    print!("{output}");
    Ok(())
}

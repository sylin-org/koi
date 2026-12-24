//! Read one trusted kubeconfig context. Never execute authentication plugins.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Default)]
pub struct Connection {
    pub url: String,
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
    pub ca: Option<Vec<u8>>,
    pub namespace: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Config {
    current_context: String,
    contexts: Vec<NamedContext>,
    clusters: Vec<NamedCluster>,
    #[serde(default)]
    users: Vec<NamedUser>,
}

#[derive(Deserialize)]
struct NamedContext {
    name: String,
    context: Context,
}
#[derive(Deserialize)]
struct Context {
    cluster: String,
    user: Option<String>,
    namespace: Option<String>,
}
#[derive(Deserialize)]
struct NamedCluster {
    name: String,
    cluster: Cluster,
}
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Cluster {
    server: String,
    certificate_authority: Option<PathBuf>,
    certificate_authority_data: Option<String>,
    #[serde(default)]
    insecure_skip_tls_verify: bool,
    tls_server_name: Option<String>,
    proxy_url: Option<String>,
}
#[derive(Deserialize)]
struct NamedUser {
    name: String,
    user: User,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    token: Option<String>,
    #[serde(rename = "tokenFile")]
    token_file: Option<PathBuf>,
}

fn unique<T>(mut items: impl Iterator<Item = T>) -> Result<T> {
    let item = items.next().ok_or("missing kubeconfig entry")?;
    if items.next().is_some() {
        return Err("duplicate kubeconfig entry".into());
    }
    Ok(item)
}

pub fn from_file(path: &Path) -> Result<Connection> {
    let bytes = fs::read(path)?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err("kubeconfig exceeds 4 MiB".into());
    }
    let cfg: Config = serde_yaml_ng::from_slice(&bytes)
        .map_err(|_| "unsupported kubeconfig or authentication method")?;
    let context = unique(
        cfg.contexts
            .into_iter()
            .filter(|c| c.name == cfg.current_context),
    )?
    .context;
    let cluster = unique(
        cfg.clusters
            .into_iter()
            .filter(|c| c.name == context.cluster),
    )?
    .cluster;
    if cluster.insecure_skip_tls_verify
        || cluster.tls_server_name.is_some()
        || cluster.proxy_url.is_some()
    {
        return Err("TLS verification overrides and proxy-url are unsupported".into());
    }
    let parent = path.parent().unwrap_or(Path::new("."));
    let ca = match (
        cluster.certificate_authority_data,
        cluster.certificate_authority,
    ) {
        (Some(data), None) => Some(STANDARD.decode(data.split_whitespace().collect::<String>())?),
        (None, Some(file)) => Some(fs::read(parent.join(file))?),
        (None, None) => None,
        _ => return Err("ambiguous kubeconfig trust paths".into()),
    };
    let mut conn = Connection {
        url: cluster.server,
        ca,
        namespace: context.namespace,
        ..Default::default()
    };
    if let Some(name) = context.user.filter(|s| !s.is_empty()) {
        let user = unique(cfg.users.into_iter().filter(|c| c.name == name))?.user;
        match (user.token, user.token_file) {
            (Some(token), None) if !token.trim().is_empty() => conn.token = Some(token),
            (None, Some(file)) => conn.token_file = Some(parent.join(file)),
            _ => return Err("expected one bearer token or tokenFile".into()),
        }
    }
    Ok(conn)
}

pub fn in_cluster(dir: &Path, host: &str, port: u16) -> Result<Connection> {
    let addr = std::net::SocketAddr::new(host.parse::<IpAddr>()?, port);
    Ok(Connection {
        url: format!("https://{addr}"),
        ca: Some(fs::read(dir.join("ca.crt"))?),
        token_file: Some(dir.join("token")),
        ..Default::default()
    })
}

pub fn validate(url: &str, has_ca: bool, credential: bool) -> Result<()> {
    let uri = url.parse::<hyper::Uri>().map_err(|_| "invalid API URL")?;
    let authority = uri.authority().ok_or("missing host")?;
    if authority.as_str().contains('@') || uri.query().is_some() || url.contains('#') {
        return Err("use an API base URL without userinfo, query or fragment".into());
    }
    let host = authority.host().trim_matches(['[', ']']);
    let local = host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    match uri.scheme_str() {
        Some("https") if has_ca => Ok(()),
        Some("http") if !has_ca && (!credential || local) => Ok(()),
        _ => Err("HTTPS requires a CA bundle. Bearer tokens over HTTP require loopback".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_trust_and_current_context_only() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config");
        fs::write(root.path().join("ca.crt"), "example").unwrap();
        let yaml = r#"current-context: current
contexts:
- name: current
  context: {cluster: chosen, user: reader, namespace: isolated}
clusters:
- name: chosen
  cluster: {server: "https://control", certificate-authority: ca.crt}
users:
- name: reader
  user: {tokenFile: token}
"#;
        fs::write(&path, yaml).unwrap();
        let conn = from_file(&path).unwrap();
        assert_eq!(conn.url, "https://control");
        assert_eq!(conn.namespace.as_deref(), Some("isolated"));
        assert_eq!(conn.ca.unwrap(), b"example");
        assert_eq!(conn.token_file.unwrap(), root.path().join("token"));
        fs::write(
            &path,
            yaml.replace(
                "certificate-authority: ca.crt",
                "certificate-authority-data: ZXhhbXBsZQ==",
            ),
        )
        .unwrap();
        assert_eq!(from_file(&path).unwrap().ca.unwrap(), b"example");
        for bad in [
            yaml.replace("tokenFile: token", "exec: {}"),
            yaml.replace(
                "certificate-authority: ca.crt",
                "insecure-skip-tls-verify: true",
            ),
        ] {
            fs::write(&path, bad).unwrap();
            assert!(from_file(&path).is_err());
        }
        assert!(validate("http://remote", false, true).is_err());
        assert!(validate("https://remote", false, true).is_err());
        assert!(validate("https://user@remote", true, true).is_err());
        assert!(validate("http://127.0.0.1:8001", false, true).is_ok());
        let pod = in_cluster(root.path(), "::1", 443).unwrap();
        assert_eq!(pod.url, "https://[::1]:443");
        assert_eq!(pod.token_file.unwrap(), root.path().join("token"));
    }
}

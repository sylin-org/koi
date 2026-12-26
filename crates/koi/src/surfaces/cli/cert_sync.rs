//! A single renewal loop owns each output pair. Never run hooks on a failed write.
use super::{
    SyncArgs,
    companion::{self, Result},
    run::interrupt,
};
use crate::certmesh::acme::renewal_id;
use rustls::{
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use serde_json::Value;
use std::{fs, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

const MIN_WAIT: u64 = 60;
const MAX_WAIT: u64 = 6 * 3600;

struct Leaf {
    id: Option<String>,
    fallback: i64,
    expires: i64,
}

fn inspect(chain: &str, key: &str, domain: &str, root: &[u8]) -> Option<Leaf> {
    let pair = rcgen::KeyPair::from_pem(key).ok()?;
    let chain_der = CertificateDer::pem_slice_iter(chain.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    let (der, issuers) = chain_der.split_first()?;
    let (_, leaf) = x509_parser::parse_x509_certificate(der).ok()?;
    if leaf.public_key().subject_public_key.data.as_ref() != pair.public_key_raw() {
        return None;
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(root).ok()?).ok()?;
    let verifier = WebPkiServerVerifier::builder_with_provider(
        roots.into(),
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .build()
    .ok()?;
    verifier
        .verify_server_cert(
            der,
            issuers,
            &ServerName::try_from(domain).ok()?,
            &[],
            UnixTime::now(),
        )
        .ok()?;
    let start = leaf.validity().not_before.timestamp();
    let expires = leaf.validity().not_after.timestamp();
    Some(Leaf {
        id: renewal_id(chain),
        fallback: start + (expires - start) * 2 / 3,
        expires,
    })
}

fn renewal(window: &Value, leaf: &Leaf) -> i64 {
    let parse = |field: &str| {
        OffsetDateTime::parse(window[field].as_str()?, &Rfc3339)
            .ok()
            .map(|t| t.unix_timestamp())
    };
    match (parse("start"), parse("end")) {
        (Some(start), Some(end)) if start < end && start < leaf.expires => start,
        _ => leaf.fallback,
    }
}

fn read(path: std::path::PathBuf) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidData
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

async fn check(url: &str, args: &SyncArgs) -> Result<Duration> {
    let client = companion::local(url)?;
    let name = &args.name;
    let domain = companion::cert_domain(&client, name).await?;
    let cert = read(args.out.join(format!("{name}.crt")))?;
    let key = read(args.out.join(format!("{name}.key")))?.map(Zeroizing::new);
    if let (Some(cert), Some(key)) = (cert, key) {
        let root = client
            .request_bytes("GET", "/v1/certmesh/web-root", None, None)
            .await?;
        if let Some(leaf) = inspect(&cert, &key, &domain, &root) {
            let info = match &leaf.id {
                Some(id) => {
                    companion::api(&client, "GET", &format!("/v1/acme/renewalInfo/{id}"), None)
                        .await
                        .unwrap_or_default()
                }
                None => Value::Null,
            };
            let wait = renewal(&info["suggestedWindow"], &leaf)
                - OffsetDateTime::now_utc().unix_timestamp();
            if wait > 0 {
                return Ok(Duration::from_secs((wait as u64).clamp(MIN_WAIT, MAX_WAIT)));
            }
        }
    }
    companion::issue(url, name, &args.out, args.short_lived).await?;
    tracing::info!(%name,"certificate rotated");
    if let Some(cmd) = &args.reload_cmd {
        reload(cmd).await;
    }
    // Re-read the new leaf's window after the minimum quiet period.
    Ok(Duration::from_secs(MIN_WAIT))
}

async fn reload(cmd: &str) {
    #[cfg(windows)]
    let mut shell = tokio::process::Command::new("cmd.exe");
    #[cfg(windows)]
    shell.args(["/D", "/C"]).raw_arg(cmd);
    #[cfg(not(windows))]
    let mut shell = tokio::process::Command::new("/bin/sh");
    #[cfg(not(windows))]
    shell.args(["-c", cmd]);
    shell.kill_on_drop(true).stdin(std::process::Stdio::null());
    match tokio::time::timeout(Duration::from_secs(60), shell.status()).await {
        Ok(Ok(status)) if status.success() => {
            tracing::info!(%status,"certificate reload completed")
        }
        Ok(Ok(status)) => tracing::warn!(%status,"certificate reload failed"),
        Ok(Err(error)) => tracing::warn!(%error,"could not start certificate reload"),
        Err(_) => tracing::warn!("certificate reload timed out"),
    }
}

pub(super) async fn run(url: &str, args: SyncArgs) -> Result<()> {
    companion::local(url)?;
    fs::create_dir_all(&args.out)?;
    let lock = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(args.out.join(format!(".{}.sync.lock", args.name)))?;
    lock.try_lock()
        .map_err(|_| "cannot lock certificate output for sync")?;
    if args.once {
        check(url, &args).await?;
        return Ok(());
    }
    tokio::select! {
        result=interrupt()=>result?,
        ()=async {
            loop{
                let wait=match check(url,&args).await {
                    Ok(wait)=>wait,
                    Err(error)=>{tracing::warn!(%error,"renewal check failed, retrying in one minute");Duration::from_secs(MIN_WAIT)}
                };
                tokio::time::sleep(wait).await;
            }
        }=>{}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_or_unavailable_windows_use_leaf_lifetime() {
        let leaf = Leaf {
            id: None,
            fallback: 300,
            expires: 450,
        };
        for window in [
            Value::Null,
            serde_json::json!({"start":"invalid"}),
            serde_json::json!({"start":"2030-01-01T00:00:00Z","end":"2030-01-02T00:00:00Z"}),
        ] {
            assert_eq!(renewal(&window, &leaf), 300);
        }
    }
}
